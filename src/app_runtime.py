"""Runtime helpers for the Windows application launcher.

The launcher must behave like a normal installed application even when another
program already owns the preferred port. It also needs a small, user-scoped
runtime record so a second launch can reopen the first instance instead of
starting a broken second copy.
"""
from __future__ import annotations

import ctypes
import ipaddress
import json
import os
import socket
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from urllib.parse import urlsplit
from pathlib import Path
from typing import Optional

APP_NAME = "UniThreat"
APP_ID = "unithreat"
APP_MUTEX_NAME = r"Local\UniThreatApp"
FALLBACK_PORTS = tuple(range(8765, 8805))
WINDOWS_ERROR_ALREADY_EXISTS = 183


def local_base_url(host: str, port: int) -> str:
    """Return a browser-compatible URL for a local listener."""
    bind_host = host or "127.0.0.1"
    if bind_host in ("0.0.0.0", "::"):
        bind_host = "127.0.0.1" if bind_host == "0.0.0.0" else "::1"
    if ":" in bind_host and not bind_host.startswith("["):
        bind_host = f"[{bind_host}]"
    return f"http://{bind_host}:{int(port)}"


def _safe_runtime_url(value: Optional[str], port: int) -> bool:
    """Reject runtime records that point the launcher at a remote URL."""
    if not isinstance(value, str):
        return False
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        parsed_port = parsed.port
    except ValueError:
        return False
    if parsed.scheme != "http" or not hostname:
        return False
    if parsed_port != int(port):
        return False
    if hostname.lower() == "localhost":
        return True
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        return False
    return not address.is_global


@dataclass(frozen=True)
class PortDecision:
    """The local HTTP port selected for this launcher process."""

    port: int
    reused_existing: bool = False
    fallback_reason: Optional[str] = None
    url: Optional[str] = None

    @property
    def base_url(self) -> str:
        return self.url or local_base_url("127.0.0.1", self.port)


@dataclass
class ReservedPort:
    """A bound socket that remains reserved until Uvicorn takes ownership."""

    sock: socket.socket
    port: int
    fallback_reason: Optional[str] = None


def app_data_dir() -> Path:
    """Return the persistent per-user application-data directory."""
    if os.name == "nt":
        root = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    else:
        root = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    path = Path(root) / APP_NAME
    path.mkdir(parents=True, exist_ok=True)
    return path


def runtime_state_path() -> Path:
    return app_data_dir() / "runtime.json"


def write_runtime_state(port: int, pid: Optional[int] = None,
                        url: Optional[str] = None,
                        token: Optional[str] = None,
                        state: str = "ready",
                        parent_pid: Optional[int] = None) -> Path:
    """Persist the active local endpoint for single-instance discovery."""
    path = runtime_state_path()
    payload = {
        "app": APP_ID,
        "pid": int(pid or os.getpid()),
        "parent_pid": int(parent_pid if parent_pid is not None else os.getppid()),
        "port": int(port),
        "url": url or local_base_url("127.0.0.1", int(port)),
        "token": token,
        "state": state,
        "updated": time.time(),
    }
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    temporary.replace(path)
    return path


def read_runtime_state() -> Optional[dict]:
    path = runtime_state_path()
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return None
    if not isinstance(payload, dict) or payload.get("app") != APP_ID:
        return None
    try:
        payload["port"] = int(payload["port"])
        payload["pid"] = int(payload["pid"])
        if payload["pid"] <= 0:
            return None
        if payload.get("parent_pid") is not None:
            payload["parent_pid"] = int(payload["parent_pid"])
            if payload["parent_pid"] <= 0:
                payload["parent_pid"] = None
        if payload.get("url") is not None and not _safe_runtime_url(
                payload["url"], payload["port"]):
            payload["url"] = None
        if payload.get("token") is not None and not isinstance(payload["token"], str):
            return None
    except (KeyError, TypeError, ValueError):
        return None
    return payload


def clear_runtime_state() -> None:
    """Remove the runtime record only when it belongs to this process."""
    state = read_runtime_state()
    if state and int(state.get("pid") or 0) != os.getpid():
        return
    try:
        runtime_state_path().unlink(missing_ok=True)
    except OSError:
        pass


def _can_bind(host: str, family: int, port: int) -> bool:
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            sock.bind((host, int(port)))
        return True
    except OSError:
        return False


def port_available(host: str, port: int) -> bool:
    """Return True when the launcher can bind the requested local endpoint.

    Windows permits a specific address to coexist with a wildcard listener on
    the same port. Check the wildcard address first so an unrelated service
    bound to ``0.0.0.0:8000`` is still treated as a conflict, rather than
    silently sharing the port with it.
    """
    bind_host = host or "127.0.0.1"
    family = socket.AF_INET6 if ":" in bind_host else socket.AF_INET
    wildcard = "::" if family == socket.AF_INET6 else "0.0.0.0"
    if wildcard != bind_host and not _can_bind(wildcard, family, int(port)):
        return False
    return _can_bind(bind_host, family, int(port))


def reserve_available_port(host: str, preferred_port: int,
                           fallback_ports: tuple[int, ...] = FALLBACK_PORTS
                           ) -> ReservedPort:
    """Atomically bind a local port and keep it reserved for Uvicorn.

    Probing a port and binding it later leaves a race in which another process
    can claim the selected port while the model is loading. This function binds
    the winning candidate immediately and returns the still-open socket, so the
    server receives the exact reservation that was selected.
    """
    bind_host = host or "127.0.0.1"
    family = socket.AF_INET6 if ":" in bind_host else socket.AF_INET
    candidates: list[int] = []
    for candidate in (int(preferred_port), *fallback_ports):
        if candidate not in candidates:
            candidates.append(candidate)
    if 0 not in candidates:
        candidates.append(0)

    preferred_failed = False
    for candidate in candidates:
        # A wildcard listener can coexist with a specific Windows bind unless
        # it is checked explicitly. The final bind still uses exclusive address
        # use, so a competing specific listener cannot win after this probe.
        if candidate != 0 and not port_available(bind_host, candidate):
            if candidate == int(preferred_port):
                preferred_failed = True
            continue
        sock = socket.socket(family, socket.SOCK_STREAM)
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            sock.bind((bind_host, candidate))
        except OSError:
            sock.close()
            if candidate == int(preferred_port):
                preferred_failed = True
            continue
        actual_port = int(sock.getsockname()[1])
        reason = None
        if preferred_failed and actual_port != int(preferred_port):
            reason = (
                f"port {preferred_port} is already used by another application")
        elif candidate == 0:
            reason = (
                f"ports {preferred_port} and the fallback range were unavailable; "
                "the operating system assigned a port")
        return ReservedPort(sock=sock, port=actual_port, fallback_reason=reason)

    raise OSError(
        f"could not reserve a local TCP port on {bind_host}; "
        f"preferred port was {preferred_port}")


def probe_unithreat(port: int, timeout: float = 0.7,
                    token: Optional[str] = None,
                    base_url: Optional[str] = None) -> Optional[dict]:
    """Return app status only when the endpoint really belongs to UniThreat."""
    root = (base_url or local_base_url("127.0.0.1", int(port))).rstrip("/")
    url = root + "/api/app/status"
    headers = {"Accept": "application/json"}
    if token:
        headers["X-UniThreat-Token"] = token
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            if response.status != 200:
                return None
            payload = json.load(response)
    except (OSError, ValueError, urllib.error.URLError):
        return None
    if not isinstance(payload, dict) or payload.get("app") != APP_ID:
        return None
    return payload


def find_running_instance(preferred_port: int, timeout: float = 0.0,
                          preferred_url: Optional[str] = None) -> Optional[dict]:
    """Find an existing UniThreat process using its saved or preferred port.

    The runtime record is re-read on every poll so a fallback port written
    after this function starts is still discovered.
    """
    deadline = time.monotonic() + max(0.0, float(timeout))
    while True:
        candidates: list[tuple[int, Optional[str], Optional[str]]] = []
        state = read_runtime_state()
        if state:
            candidates.append((
                int(state["port"]), state.get("token"), state.get("url")))
        candidates.append((int(preferred_port), None, preferred_url))
        seen: set[tuple[int, Optional[str], Optional[str]]] = set()
        for candidate in candidates:
            if candidate in seen:
                continue
            seen.add(candidate)
            port, token, base_url = candidate
            status = probe_unithreat(port, token=token, base_url=base_url)
            if status is not None:
                return {
                    "port": port,
                    "url": base_url or local_base_url("127.0.0.1", port),
                    "token": token,
                    "status": status,
                }
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.1)


def choose_port(host: str, preferred_port: int,
                fallback_ports: tuple[int, ...] = FALLBACK_PORTS) -> PortDecision:
    """Choose a reachable port without ever taking over another application.

    An existing UniThreat instance is reopened. If the preferred port belongs
    to an unrelated service, a dedicated fallback range is used. An operating
    system-assigned port is the final safety net.
    """
    preferred_url = local_base_url(host, preferred_port)
    existing = find_running_instance(
        preferred_port, preferred_url=preferred_url)
    if existing is not None:
        return PortDecision(
            existing["port"], reused_existing=True,
            fallback_reason="an existing UniThreat instance is running",
            url=existing.get("url"))

    if port_available(host, preferred_port):
        return PortDecision(preferred_port)

    for candidate in fallback_ports:
        if candidate != preferred_port and port_available(host, candidate):
            return PortDecision(
                candidate,
                fallback_reason=(
                    f"port {preferred_port} is already used by another application"
                ),
            )

    if fallback_ports:
        fallback_range = f"{fallback_ports[0]}-{fallback_ports[-1]}"
    else:
        fallback_range = "the fallback range"
    # Port 0 asks the operating system to assign the port while Uvicorn binds
    # it, avoiding the race caused by reserving and immediately releasing a
    # temporary socket here.
    return PortDecision(
        0,
        fallback_reason=(
            f"ports {preferred_port} and {fallback_range} were unavailable; "
            "the operating system will assign a port"
        ),
    )


def wait_for_health(base_url: str, timeout: float = 15.0) -> bool:
    """Wait until the local API answers before opening the user's browser."""
    deadline = time.monotonic() + timeout
    health_url = base_url.rstrip("/") + "/health"
    while time.monotonic() < deadline:
        try:
            request = urllib.request.Request(
                health_url, headers={"Accept": "application/json"})
            with urllib.request.urlopen(request, timeout=1.0) as response:
                if response.status == 200:
                    payload = json.load(response)
                    if isinstance(payload, dict) and payload.get("status") == "ok":
                        return True
        except (OSError, ValueError, urllib.error.URLError):
            pass
        time.sleep(0.1)
    return False


def is_installed_build() -> bool:
    """Return True for a PyInstaller onedir installation (not a portable EXE)."""
    meipass = getattr(sys, "_MEIPASS", "")
    return bool(getattr(sys, "frozen", False) and
                Path(meipass).name.lower() == "_internal")


class InstanceLock:
    """A per-user single-instance lock shared with the Windows installer."""

    def __init__(self, name: str = APP_MUTEX_NAME):
        self.name = name
        self._handle = None
        self._path: Optional[Path] = None

    def acquire(self) -> bool:
        if os.name == "nt":
            from ctypes import wintypes

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CreateMutexW.argtypes = [
                wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
            kernel32.CreateMutexW.restype = wintypes.HANDLE
            ctypes.set_last_error(0)
            handle = kernel32.CreateMutexW(None, True, self.name)
            if not handle:
                raise ctypes.WinError(ctypes.get_last_error())
            already_exists = (
                ctypes.get_last_error() == WINDOWS_ERROR_ALREADY_EXISTS)
            if already_exists:
                kernel32.CloseHandle(handle)
                return False
            self._handle = handle
            return True

        self._path = app_data_dir() / "instance.lock"
        try:
            descriptor = os.open(
                self._path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            return False
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(str(os.getpid()))
        return True

    def release(self) -> None:
        if os.name == "nt" and self._handle is not None:
            from ctypes import wintypes

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.ReleaseMutex.argtypes = [wintypes.HANDLE]
            kernel32.ReleaseMutex.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL
            kernel32.ReleaseMutex(self._handle)
            kernel32.CloseHandle(self._handle)
            self._handle = None
        elif self._path is not None:
            try:
                self._path.unlink(missing_ok=True)
            except OSError:
                pass
            self._path = None
