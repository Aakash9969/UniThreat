#!/usr/bin/env python
"""UniThreat launcher.

One click (desktop shortcut / UniThreat.vbs) starts a headless server and opens
the browser at ``/control``. Everything else — choosing demo or live capture,
starting/stopping it, monitoring, and shutting the app down — happens in the
browser. Shutting down from the browser stops the server in this process, which
releases the port; no terminal command is ever needed.

    python scripts/unithreat_app.py
"""
from __future__ import annotations

import os
import socket
import sys
import tempfile
import threading
import time
import webbrowser
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from bootstrap import anchor_project_root
from src.config import load_config
from src.network import detect_local_network, resolve_auto_network


def _port_busy(host: str, port: int) -> bool:
    probe_host = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    try:
        with socket.create_connection((probe_host, port), timeout=0.4):
            return True
    except OSError:
        return False


def _show_error_page(message: str, url: str) -> None:
    page = Path(tempfile.gettempdir()) / "unithreat-launcher.html"
    page.write_text(
        "<!doctype html><meta charset='utf-8'>"
        "<title>UniThreat</title>"
        "<style>body{background:#0a0e13;color:#d7e1ea;font:15px/1.6 "
        "'Segoe UI',sans-serif;display:grid;place-items:center;min-height:100vh;"
        "margin:0}div{max-width:440px;padding:28px;border:1px solid #1e2833;"
        "border-radius:12px;background:#10161d}h1{font-size:17px;letter-spacing:"
        "2px;color:#22d3ee;margin:0 0 12px}p{color:#9fb0c0}a{color:#22d3ee}"
        "</style><div><h1>UNITTHREAT</h1><p>" + message + "</p><p><a href='" +
        url + "'>Open the app</a></p></div>", encoding="utf-8")
    webbrowser.open(page.as_uri())


def run_launcher() -> int:
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w")

    root = anchor_project_root()
    config = load_config(root / "config.yaml")
    net = detect_local_network()
    if net is not None:
        config = resolve_auto_network(config, net)
    # The browser chooses the mode; never autostart a capture behind its back.
    config = replace(config, capture=replace(config.capture, autostart=False))

    if getattr(sys, "frozen", False):
        # A one-file exe extracts into a temp folder on every launch; keep the
        # alert history somewhere persistent instead.
        appdata = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / \
            "UniThreat"
        alerts_dir = appdata / "data" / "alerts"
        alerts_dir.mkdir(parents=True, exist_ok=True)
        config.alerts.persistence.path = str(alerts_dir / "alerts.db")

    host, port = config.server.host, config.server.port
    dashboard = f"http://127.0.0.1:{port}"
    if _port_busy(host, port):
        _show_error_page(
            "UniThreat is already running on port " + str(port) +
            ". Open the existing session below.", dashboard + "/control")
        return 1

    import uvicorn
    from src.server.app import create_app

    holder: dict = {}

    def request_shutdown() -> None:
        server = holder.get("server")
        if server is not None:
            server.should_exit = True

    app = create_app(config, shutdown=request_shutdown)

    def check_updates() -> None:
        from src.updater import check_for_update
        info = check_for_update()
        app.state.update_info = info.as_dict() if info else None

    threading.Thread(target=check_updates, name="ut-update-check",
                     daemon=True).start()

    server = uvicorn.Server(uvicorn.Config(
        app, host=host, port=port, log_level="warning", access_log=False,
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
                app.state.state.refresh_network()

    stop_watcher = threading.Event()
    threading.Thread(target=watch_network, name="ut-network-watch",
                     daemon=True).start()

    thread = threading.Thread(target=server.run, name="ut-server", daemon=True)
    thread.start()
    deadline = time.time() + 30.0
    while time.time() < deadline and not server.started:
        if not thread.is_alive():
            print("UniThreat server failed to start", file=sys.stderr)
            stop_watcher.set()
            return 1
        time.sleep(0.05)
    if not server.started:
        print("UniThreat server did not become ready in 30 seconds",
              file=sys.stderr)
        server.should_exit = True
        thread.join(timeout=10.0)
        stop_watcher.set()
        return 1

    webbrowser.open(dashboard + "/control")
    try:
        while thread.is_alive():
            thread.join(timeout=0.5)
    except KeyboardInterrupt:
        server.should_exit = True
        thread.join(timeout=15.0)
    finally:
        stop_watcher.set()
    return 0


if __name__ == "__main__":
    raise SystemExit(run_launcher())
