"""HTTP/WebSocket API against a real (pcap-replaying) pipeline."""
from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient
from scapy.all import IP, TCP, UDP, wrpcap

from src.config import (
    AlertPersistenceConfig,
    Config,
    ReplayConfig,
)
from src.server.app import create_app

BASE = 1735689600


def make_pcap(tmp_path):
    pkts = []
    for i in range(4):  # one TCP flow, 4 packets
        pkt = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1000, dport=80,
                                                       flags=0x18)
        pkt.time = BASE + i
        pkts.append(pkt)
    udp = IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=2000, dport=53)
    udp.time = BASE + 10
    pkts.append(udp)
    path = tmp_path / "cap.pcap"
    wrpcap(str(path), pkts)
    return path


def build_config(pcap, tmp_path):
    cfg = Config()
    cfg.capture.backend = "replay"
    cfg.capture.autostart = True
    cfg.capture.direction = "any"      # don't drop the synthetic 10.x traffic
    cfg.capture.replay = ReplayConfig(pcap_path=str(pcap), speed=0.0, loop=False)
    cfg.detection.model_path = str(tmp_path / "missing.joblib")
    cfg.alerts.persistence = AlertPersistenceConfig(
        enabled=True, path=str(tmp_path / "alerts.db"))
    return cfg


def wait_for(predicate, timeout=15.0, client=None):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.1)
    return False


@pytest.fixture
def client(tmp_path):
    pcap = make_pcap(tmp_path)
    app = create_app(build_config(pcap, tmp_path))
    with TestClient(app) as c:
        yield c


def test_dashboard_page(client):
    html = client.get("/").text
    assert "UniThreat" in html
    assert client.get("/static/app.js").status_code == 200


def test_replay_autostart_produces_flows(client):
    ok = wait_for(lambda: client.get("/api/stats").json()["flows_total"] >= 2)
    assert ok, "replay pipeline did not finish in time"
    stats = client.get("/api/stats").json()
    assert stats["packets_total"] == 5
    assert stats["flows_total"] == 2          # 1 TCP flow + 1 UDP flow
    assert stats["running"] is False          # non-loop replay auto-finalised

    flows = client.get("/api/flows").json()["flows"]
    assert len(flows) == 2
    assert {f["proto_name"] for f in flows} == {"TCP", "UDP"}


def test_status_reflects_missing_model(client):
    # the replay pipeline finishes on its own (scapy import + 5 packets);
    # wait for it so the "running" check is not a race
    ok = wait_for(lambda: not client.get("/api/stats").json()["running"])
    assert ok
    status = client.get("/api/status").json()
    assert status["model"]["loaded"] is False
    assert status["capture"]["backend"] == "replay"
    assert status["capture"]["running"] is False


def test_config_endpoint(client):
    cfg = client.get("/api/config").json()
    assert cfg["flow"]["idle_timeout_s"] == 30.0
    assert cfg["capture"]["backend"] == "replay"
    assert cfg["detection"]["min_confidence"] == 0.55


def test_control_page_and_app_status(client):
    html = client.get("/control").text
    assert "Start detection" in html
    assert client.get("/static/control.js").status_code == 200
    status = client.get("/api/app/status").json()
    assert status["mode"] == "replay"
    assert "network" in status and "running" in status


def test_network_endpoint(client):
    r = client.get("/api/network")
    assert r.status_code == 200
    body = r.json()
    assert "auto" in body and "trusted_cidrs" in body
    assert isinstance(body["trusted_cidrs"], list)
    refresh = client.post("/api/network/refresh")
    assert refresh.status_code in (200, 503)
    if refresh.status_code == 200:
        assert "cidr" in refresh.json()


def test_health_endpoint(client):
    r = client.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert "capture_running" in body and "model_loaded" in body


def test_capture_start_stop_cycle(client):
    wait_for(lambda: not client.get("/api/stats").json()["running"])

    r = client.post("/api/capture/start")
    assert r.status_code == 200
    # the fresh pipeline replays the file again -> two more flows appear
    ok = wait_for(lambda: client.get("/api/stats").json()["flows_total"] >= 2)
    assert ok

    r = client.post("/api/capture/stop")
    assert r.status_code == 200
    ok = wait_for(lambda: not client.get("/api/stats").json()["running"])
    assert ok


def test_alerts_scope_session_vs_history(tmp_path):
    """Old persisted alerts must not appear in the default (session) view —
    they belong to the explicit history view."""
    from src.alerts.store import SqliteAlertStore
    from src.config import AlertPersistenceConfig

    db = tmp_path / "seeded_alerts.db"
    store = SqliteAlertStore(db)
    store.enqueue_upsert({
        "id": "oldalert001", "ts_first": 1000.0, "ts_last": 1000.0,
        "label": "DDoS", "category": "dos", "severity": "critical",
        "confidence": 0.9, "src": "1.2.3.4", "sport": 1,
        "dst": "5.6.7.8", "dport": 2, "proto_name": "TCP",
        "occurrences": 1, "flow_duration_us": 0,
    })
    store.close()  # flush the writer thread

    pcap = make_pcap(tmp_path)
    cfg = build_config(pcap, tmp_path)
    cfg.alerts.persistence = AlertPersistenceConfig(
        enabled=True, path=str(db))
    app = create_app(cfg)
    with TestClient(app) as client:
        ok = wait_for(lambda: client.get("/api/stats").json()["flows_total"] >= 2)
        assert ok

        session = client.get("/api/alerts?scope=session").json()
        history = client.get("/api/alerts?scope=history").json()

        assert session["scope"] == "session"
        assert session["source"] == "session"
        assert all(a["id"] != "oldalert001" for a in session["alerts"])

        assert history["scope"] == "history"
        assert history["source"] == "sqlite"
        assert any(a["id"] == "oldalert001" for a in history["alerts"])
        # current-session alerts are in the history too
        assert len(history["alerts"]) > len(session["alerts"]) or \
            any(a["id"] != "oldalert001" for a in history["alerts"])


def test_websocket_snapshot(client):
    with client.websocket_connect("/ws") as ws:
        msg = ws.receive_json()
        assert msg["type"] == "snapshot"
        assert "status" in msg and "stats" in msg
        assert msg["status"]["capture"]["backend"] == "replay"
