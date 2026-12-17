"""App lifecycle: browser-driven start and shutdown that really frees the port."""
from __future__ import annotations

import socket
import sys
import threading
import time
import urllib.request
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from scapy.all import IP, TCP, wrpcap

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from unithreat_app import (  # noqa: E402
    _browser_enabled,
    _ensure_console_streams,
    _port_busy,
)

from src.config import AlertPersistenceConfig, Config, ReplayConfig  # noqa: E402
from src.server.app import create_app  # noqa: E402


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def quiet_config(tmp_path) -> Config:
    cfg = Config()
    cfg.capture.autostart = False
    cfg.detection.model_path = str(tmp_path / "missing.joblib")
    cfg.alerts.persistence = AlertPersistenceConfig(
        enabled=True, path=str(tmp_path / "alerts.db"))
    return cfg


def make_pcap(tmp_path) -> str:
    pkt = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1000, dport=80)
    pkt.time = 1735689600
    path = tmp_path / "demo.pcap"
    wrpcap(str(path), [pkt])
    return str(path)


def test_port_probe():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.listen(1)
        assert _port_busy("127.0.0.1", port) is True
    assert _port_busy("127.0.0.1", port) is False


def test_windowed_build_gets_safe_console_streams(monkeypatch):
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)
    _ensure_console_streams()
    assert sys.stdout is not None
    assert sys.stderr is not None


def test_browser_can_be_suppressed_for_automated_launches(monkeypatch):
    monkeypatch.delenv("UNITTHREAT_NO_BROWSER", raising=False)
    assert _browser_enabled() is True
    monkeypatch.setenv("UNITTHREAT_NO_BROWSER", "1")
    assert _browser_enabled() is False


def test_start_endpoint_switches_mode(tmp_path):
    pcap = make_pcap(tmp_path)
    cfg = quiet_config(tmp_path)
    cfg.capture.replay = ReplayConfig(pcap_path=pcap, speed=0.0, loop=True)
    with TestClient(create_app(cfg)) as client:
        app_status = client.get("/api/app/status").json()
        assert app_status["app"] == "unithreat"
        assert app_status["port"] == cfg.server.port
        r = client.post("/api/app/start", json={"mode": "replay", "pcap": pcap})
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["mode"] == "replay"
        assert body["pcap"] == pcap
        assert body["direction"] == "any"
        assert body["running"] is True
        assert client.get("/api/config").json()["capture"]["backend"] == "replay"


def test_start_endpoint_validates_input(tmp_path):
    cfg = quiet_config(tmp_path)
    with TestClient(create_app(cfg)) as client:
        assert client.post("/api/app/start", json={"mode": "bogus"}).status_code == 400
        assert client.post("/api/app/start", json={"mode": "replay"}).status_code == 400
        missing = client.post("/api/app/start",
                              json={"mode": "replay", "pcap": "nope.pcap"})
        assert missing.status_code == 400
        assert "not found" in missing.json()["detail"]


def test_shutdown_without_shortcut_is_rejected(tmp_path):
    cfg = quiet_config(tmp_path)
    with TestClient(create_app(cfg)) as client:
        r = client.post("/api/app/shutdown")
        assert r.status_code == 409


def test_shutdown_closes_dashboard_sockets(tmp_path):
    cfg = quiet_config(tmp_path)
    called = []
    with TestClient(create_app(cfg, shutdown=lambda: called.append(True))) as client:
        with client.websocket_connect("/ws") as ws:
            assert ws.receive_json()["type"] == "snapshot"
            assert client.post("/api/app/shutdown").status_code == 200
            assert ws.receive_json()["type"] == "server_shutdown"
    assert called == [True]


def test_browser_shutdown_frees_the_port(tmp_path):
    """The core promise: one click in the browser releases the listening port."""
    import uvicorn

    port = free_port()
    cfg = quiet_config(tmp_path)
    cfg.server.host = "127.0.0.1"
    cfg.server.port = port

    holder: dict = {}
    app = create_app(cfg, shutdown=lambda: setattr(holder.get("server"),
                                                   "should_exit", True))
    server = uvicorn.Server(uvicorn.Config(
        app, host="127.0.0.1", port=port, log_level="warning", access_log=False))
    holder["server"] = server
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.time() + 15
        while time.time() < deadline and not server.started:
            time.sleep(0.05)
        assert server.started
        with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/health", timeout=2) as res:
            assert res.status == 200

        request = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/app/shutdown",
            data=b"", method="POST")
        with urllib.request.urlopen(request, timeout=2) as res:
            assert res.status == 200
        thread.join(timeout=15)
        assert not thread.is_alive()
    finally:
        server.should_exit = True
        thread.join(timeout=15)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as check:
        check.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        check.bind(("127.0.0.1", port))
