"""Local API protection against cross-origin access and DNS rebinding."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from src.config import AlertPersistenceConfig, Config
from src.server.app import TOKEN_HEADER, create_app


def secure_app(tmp_path) -> tuple[Config, str]:
    config = Config()
    config.capture.autostart = False
    config.detection.model_path = str(tmp_path / "missing.joblib")
    config.alerts.persistence = AlertPersistenceConfig(
        enabled=False, path=str(tmp_path / "alerts.db"))
    return config, "test-token-123"


def test_control_page_contains_token_and_api_requires_it(tmp_path):
    config, token = secure_app(tmp_path)
    with TestClient(create_app(config, access_token=token),
                    base_url="http://127.0.0.1:8765") as client:
        assert client.get("/api/app/status").status_code == 401
        page = client.get("/control")
        assert page.status_code == 200
        assert token in page.text
        assert "__UNITTHREAT_TOKEN__" not in page.text

        authorized = client.get(
            "/api/app/status", headers={TOKEN_HEADER: token})
        assert authorized.status_code == 200
        assert authorized.json()["app"] == "unithreat"

        # The dashboard downloads CSV through fetch so it can send the token
        # header; a direct navigation without that header must be rejected.
        assert client.get("/api/alerts/export.csv").status_code == 401
        export = client.get(
            "/api/alerts/export.csv", headers={TOKEN_HEADER: token})
        assert export.status_code == 200
        assert export.headers["content-type"].startswith("text/csv")


def test_api_rejects_cross_origin_and_invalid_host(tmp_path):
    config, token = secure_app(tmp_path)
    with TestClient(create_app(config, access_token=token),
                    base_url="http://127.0.0.1:8765") as client:
        hostile = client.get(
            "/api/app/status",
            headers={TOKEN_HEADER: token, "Origin": "https://evil.example"})
        assert hostile.status_code == 403

        rebound = client.get(
            "/api/app/status",
            headers={TOKEN_HEADER: token, "Host": "attacker.example"})
        assert rebound.status_code == 403


def test_health_is_public_but_still_rejects_foreign_host(tmp_path):
    config, token = secure_app(tmp_path)
    with TestClient(create_app(config, access_token=token),
                    base_url="http://127.0.0.1:8765") as client:
        assert client.get("/health").status_code == 200
        assert client.get(
            "/health", headers={"Host": "attacker.example"}).status_code == 403


def test_websocket_requires_token_and_same_origin(tmp_path):
    config, token = secure_app(tmp_path)
    with TestClient(create_app(config, access_token=token),
                    base_url="http://127.0.0.1:8765") as client:
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("/ws"):
                pass

        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect(
                    f"/ws?token={token}",
                    headers={"Origin": "https://evil.example"}):
                pass

        with client.websocket_connect(
                f"/ws?token={token}",
                headers={
                    "Host": "127.0.0.1:8765",
                    "Origin": "http://127.0.0.1:8765",
                }) as websocket:
            assert websocket.receive_json()["type"] == "snapshot"
