"""Reliable local endpoint selection for the Windows launcher."""
from __future__ import annotations

import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from src.app_runtime import (
    InstanceLock,
    choose_port,
    local_base_url,
    port_available,
    read_runtime_state,
    reserve_available_port,
    wait_for_health,
    write_runtime_state,
)


class _UniThreatHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/api/app/status":
            body = json.dumps({"app": "unithreat", "port": 1}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/health":
            body = json.dumps({"status": "ok"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_error(404)

    def log_message(self, format, *args):
        pass


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_choose_port_uses_safe_fallback_when_preferred_is_occupied(
        tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    preferred = _free_port()
    fallback = _free_port()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied:
        occupied.bind(("127.0.0.1", preferred))
        occupied.listen(1)
        decision = choose_port(
            "127.0.0.1", preferred, fallback_ports=(fallback,))
    assert decision.port == fallback
    assert decision.reused_existing is False
    assert "already used" in (decision.fallback_reason or "")


def test_reserve_available_port_holds_the_selected_port():
    preferred = _free_port()
    fallback = _free_port()
    reserved = reserve_available_port(
        "127.0.0.1", preferred, fallback_ports=(fallback,))
    try:
        assert reserved.port == preferred
        assert reserved.fallback_reason is None
        # The reservation remains bound until Uvicorn takes ownership, so a
        # competing process cannot win the selection-to-startup race.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as competitor:
            with pytest.raises(OSError):
                competitor.bind(("127.0.0.1", preferred))
    finally:
        reserved.sock.close()


def test_reserve_available_port_uses_fallback_without_a_release_race():
    preferred = _free_port()
    fallback = _free_port()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied:
        occupied.bind(("127.0.0.1", preferred))
        occupied.listen(1)
        reserved = reserve_available_port(
            "127.0.0.1", preferred, fallback_ports=(fallback,))
    try:
        assert reserved.port == fallback
        assert "already used" in (reserved.fallback_reason or "")
    finally:
        reserved.sock.close()


def test_choose_port_reopens_existing_unithreat(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    server = ThreadingHTTPServer(("127.0.0.1", 0), _UniThreatHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = int(server.server_address[1])
        decision = choose_port("127.0.0.1", port, fallback_ports=())
        assert decision.port == port
        assert decision.reused_existing is True
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_wait_for_health_requires_a_real_response(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    server = ThreadingHTTPServer(("127.0.0.1", 0), _UniThreatHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = int(server.server_address[1])
        assert wait_for_health(f"http://127.0.0.1:{port}", timeout=3.0) is True
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_port_available_rejects_an_occupied_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied:
        occupied.bind(("127.0.0.1", 0))
        occupied.listen(1)
        port = int(occupied.getsockname()[1])
        assert port_available("127.0.0.1", port) is False
    assert port_available("127.0.0.1", port) is True


def test_port_available_rejects_a_wildcard_listener():
    """A 0.0.0.0 listener must not be mistaken for a free loopback port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied:
        occupied.bind(("0.0.0.0", 0))
        occupied.listen(1)
        port = int(occupied.getsockname()[1])
        assert port_available("127.0.0.1", port) is False


def test_reserved_port_rejects_a_wildcard_listener():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied:
        occupied.bind(("0.0.0.0", 0))
        occupied.listen(1)
        port = int(occupied.getsockname()[1])
        reserved = reserve_available_port(
            "127.0.0.1", port, fallback_ports=())
    try:
        assert reserved.port != port
        assert "already used" in (reserved.fallback_reason or "")
    finally:
        reserved.sock.close()


def test_runtime_state_keeps_endpoint_and_token(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    path = write_runtime_state(
        8765, url="http://127.0.0.1:8765", token="secret", state="starting",
        parent_pid=4321)
    assert path.exists()
    state = read_runtime_state()
    assert state is not None
    assert state["port"] == 8765
    assert state["url"] == "http://127.0.0.1:8765"
    assert state["token"] == "secret"
    assert state["state"] == "starting"
    assert state["parent_pid"] == 4321


def test_local_base_url_handles_wildcards_and_ipv6():
    assert local_base_url("0.0.0.0", 8000) == "http://127.0.0.1:8000"
    assert local_base_url("::1", 8000) == "http://[::1]:8000"


def test_runtime_state_rejects_a_remote_endpoint(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    for remote_url in (
            "https://attacker.example:8765",
            "http://8.8.8.8:8765"):
        path = write_runtime_state(
            8765, url=remote_url, token="secret")
        assert path.exists()
        state = read_runtime_state()
        assert state is not None
        assert state["url"] is None


def test_instance_lock_allows_only_one_owner(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    first = InstanceLock("Local\\UniThreatTestLock")
    second = InstanceLock("Local\\UniThreatTestLock")
    assert first.acquire() is True
    assert second.acquire() is False
    first.release()
    assert second.acquire() is True
    second.release()
