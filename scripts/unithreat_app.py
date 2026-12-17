#!/usr/bin/env python
"""UniThreat Windows launcher.

The launcher owns the local FastAPI server, selects a free local port, waits
until the API is genuinely reachable, and only then opens the browser control
page. A second launch reopens the first instance. Shutting down from the
browser stops this process and releases its port without terminal commands.

    python scripts/unithreat_app.py
"""
from __future__ import annotations

import ctypes
import logging
import os
import secrets
import sys
import threading
import time
import webbrowser
from dataclasses import replace
from logging.handlers import RotatingFileHandler
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from bootstrap import anchor_project_root
from src.app_runtime import (
    InstanceLock,
    app_data_dir,
    clear_runtime_state,
    find_running_instance,
    local_base_url,
    port_available,
    reserve_available_port,
    wait_for_health,
    write_runtime_state,
)
from src.config import load_config
from src.network import detect_local_network, resolve_auto_network


LOGGER = logging.getLogger("unithreat")


def _port_busy(host: str, port: int) -> bool:
    """Backward-compatible probe used by the launcher test suite."""
    return not port_available(host, port)


def _ensure_console_streams() -> None:
    """Keep windowed PyInstaller builds safe if library code writes to stdout."""
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")


def _configure_logging() -> Path:
    """Write a persistent rotating log so packaged startup failures are visible."""
    log_dir = app_data_dir() / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / "unithreat.log"
    LOGGER.setLevel(logging.INFO)
    LOGGER.propagate = False
    if not any(getattr(handler, "_unithreat_handler", False)
               for handler in LOGGER.handlers):
        handler = RotatingFileHandler(
            log_path, maxBytes=1_000_000, backupCount=3, encoding="utf-8")
        handler.setFormatter(logging.Formatter(
            "%(asctime)s %(levelname)s %(name)s: %(message)s"))
        handler._unithreat_handler = True  # type: ignore[attr-defined]
        LOGGER.addHandler(handler)
    return log_path


def _show_native_error(message: str, log_path: Path | None = None) -> None:
    """Show failures even when the browser could not be opened."""
    text = message
    if log_path is not None:
        text += f"\n\nDetails were written to:\n{log_path}"
    LOGGER.error(message)
    quiet = os.environ.get("UNITTHREAT_NO_BROWSER", "").strip() in (
        "1", "true", "yes")
    if os.name == "nt" and not quiet:
        try:
            ctypes.windll.user32.MessageBoxW(None, text, "UniThreat", 0x10)
            return
        except Exception:
            pass
    print(text, file=sys.stderr)


def _browser_enabled() -> bool:
    return os.environ.get("UNITTHREAT_NO_BROWSER", "").strip() not in (
        "1", "true", "yes")


def _open_browser(url: str) -> bool:
    try:
        return bool(webbrowser.open(url, new=2))
    except Exception:
        return False


def _server_address(server, fallback_host: str,
                    fallback_port: int) -> tuple[str, int]:
    """Read the actual bound address from uvicorn after startup."""
    for running_server in getattr(server, "servers", []) or []:
        for bound_socket in getattr(running_server, "sockets", []) or []:
            try:
                address = bound_socket.getsockname()
                return str(address[0]), int(address[1])
            except (OSError, TypeError, ValueError, IndexError):
                continue
    return str(fallback_host), int(fallback_port)


def run_launcher() -> int:
    _ensure_console_streams()
    try:
        log_path = _configure_logging()
    except Exception as exc:
        _show_native_error(
            "UniThreat could not initialise its local application data or "
            f"diagnostic log.\n\n{type(exc).__name__}: {exc}",
            None)
        return 1
    lock = InstanceLock()
    server = None
    server_thread = None
    reserved_port = None
    stop_watcher = threading.Event()
    access_token = secrets.token_urlsafe(32)

    try:
        root = anchor_project_root()
        config = load_config(root / "config.yaml")
        net = detect_local_network()
        if net is not None:
            config = resolve_auto_network(config, net)
        # The browser chooses the mode; never autostart a capture behind its back.
        config = replace(config, capture=replace(config.capture, autostart=False))

        if not lock.acquire():
            existing = find_running_instance(
                config.server.port, timeout=30.0,
                preferred_url=local_base_url(
                    config.server.host, config.server.port))
            if existing is not None:
                url = existing.get("url") or local_base_url(
                    config.server.host, existing["port"])
                url = url.rstrip("/") + "/control"
                LOGGER.info("Reopening existing UniThreat instance at %s", url)
                if _browser_enabled() and not _open_browser(url):
                    _show_native_error(
                        f"UniThreat is already running, but the browser could not "
                        f"be opened. Open this address manually:\n{url}", log_path)
                return 0
            # The first instance may have exited while we were waiting for it
            # to finish starting. Try the lock once more before reporting a
            # misleading "already running" condition.
            if not lock.acquire():
                _show_native_error(
                    "UniThreat is already running, but its local address could "
                    "not be found. Close the existing UniThreat process and "
                    "try again.",
                    log_path)
                return 1
            LOGGER.info("The previous UniThreat instance exited during startup")

        if getattr(sys, "frozen", False):
            try:
                from src.updater import clear_update_status, read_update_status
                previous_update = read_update_status()
                if previous_update:
                    clear_update_status()
                    if previous_update.get("status") == "failed":
                        _show_native_error(
                            "The last UniThreat update could not be completed."
                            "\n\n" + str(previous_update.get("message") or
                                          "No further details are available."),
                            log_path)
                    else:
                        LOGGER.info("Previous update completed successfully")
            except Exception:
                LOGGER.exception("Could not read the previous update status")

        if getattr(sys, "frozen", False):
            # Keep alert history and logs outside the temporary extraction folder.
            alerts_dir = app_data_dir() / "data" / "alerts"
            alerts_dir.mkdir(parents=True, exist_ok=True)
            config.alerts.persistence.path = str(alerts_dir / "alerts.db")

        # Bind the selected port before loading the application so no other
        # process can claim it between selection and Uvicorn startup. Uvicorn
        # receives this already-reserved socket below.
        reserved_port = reserve_available_port(
            config.server.host, config.server.port)
        if reserved_port.fallback_reason:
            LOGGER.warning(
                "Using local port %s: %s",
                reserved_port.port, reserved_port.fallback_reason)
        config.server.port = reserved_port.port
        write_runtime_state(
            reserved_port.port,
            url=local_base_url(config.server.host, reserved_port.port),
            token=access_token,
            state="starting",
            parent_pid=os.getppid())
        LOGGER.info(
            "UniThreat runtime record created for local port %s",
            reserved_port.port)

        import uvicorn
        from src.server.app import create_app

        holder: dict = {}

        def request_shutdown() -> None:
            running_server = holder.get("server")
            if running_server is not None:
                running_server.should_exit = True

        app = create_app(
            config, shutdown=request_shutdown, access_token=access_token)

        server = uvicorn.Server(uvicorn.Config(
            app, host=config.server.host, port=config.server.port,
            log_level="warning", access_log=False,
            timeout_graceful_shutdown=3,
        ))
        holder["server"] = server

        def watch_network() -> None:
            last = net.cidr if net else None
            while not stop_watcher.wait(10.0):
                current = detect_local_network()
                cidr = current.cidr if current else None
                if cidr and cidr != last:
                    last = cidr
                    try:
                        app.state.state.refresh_network()
                    except Exception:
                        LOGGER.exception("Automatic network refresh failed")

        threading.Thread(target=watch_network, name="ut-network-watch",
                         daemon=True).start()

        server_thread = threading.Thread(
            target=lambda: server.run(sockets=[reserved_port.sock]),
            name="ut-server", daemon=True)
        server_thread.start()
        deadline = time.time() + 30.0
        while time.time() < deadline and not server.started:
            if not server_thread.is_alive():
                raise RuntimeError("The UniThreat server stopped during startup.")
            time.sleep(0.05)
        if not server.started:
            raise RuntimeError("The UniThreat server did not become ready in 30 seconds.")

        bound_host, actual_port = _server_address(
            server, config.server.host, config.server.port)
        if actual_port <= 0:
            raise RuntimeError("The UniThreat server did not report its local port.")
        config.server.port = actual_port
        base_url = local_base_url(bound_host, actual_port)
        app.state.server_port = actual_port
        if not wait_for_health(base_url, timeout=10.0):
            raise RuntimeError(
                f"The UniThreat server started but {base_url} did not respond.")

        write_runtime_state(
            actual_port, url=base_url, token=access_token, state="ready",
            parent_pid=os.getppid())
        LOGGER.info("UniThreat is ready at %s", base_url)

        if _browser_enabled():
            if not _open_browser(base_url + "/control"):
                _show_native_error(
                    "UniThreat is running, but Windows could not open your "
                    f"browser. Open this address manually:\n{base_url}/control",
                    log_path)
        try:
            while server_thread.is_alive():
                server_thread.join(timeout=0.5)
        except KeyboardInterrupt:
            server.should_exit = True
            server_thread.join(timeout=15.0)
        return 0
    except Exception as exc:
        LOGGER.exception("UniThreat launcher failed")
        _show_native_error(
            "UniThreat could not start.\n\n"
            f"{type(exc).__name__}: {exc}\n\n"
            "If another application uses port 8000, UniThreat will normally "
            "switch to a free port automatically. The log below contains the "
            "full technical details.",
            log_path)
        if server is not None:
            server.should_exit = True
        if server_thread is not None:
            server_thread.join(timeout=5.0)
        return 1
    finally:
        stop_watcher.set()
        if reserved_port is not None:
            try:
                reserved_port.sock.close()
            except OSError:
                pass
        clear_runtime_state()
        lock.release()


if __name__ == "__main__":
    raise SystemExit(run_launcher())
