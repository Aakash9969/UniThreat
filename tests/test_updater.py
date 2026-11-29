"""GitHub-release update checks and self-update endpoints."""
from __future__ import annotations

from fastapi.testclient import TestClient

from src import __version__
from src.server.app import create_app
from src.updater import (
    UpdateInfo, check_for_update, is_newer, prepare_replacement, version_tuple,
)


def test_version_compare():
    assert version_tuple("v0.2.0") == (0, 2, 0)
    assert is_newer("0.3.0", "0.2.0") is True
    assert is_newer("0.2.0", "0.2.0") is False
    assert is_newer("0.1.9", "0.2.0") is False


def test_check_for_update_reads_latest_asset(monkeypatch):
    payload = {
        "tag_name": "v9.9.9",
        "html_url": "https://github.com/Aakash9969/UniThreat/releases/tag/v9.9.9",
        "assets": [{
            "name": "UniThreat.exe",
            "size": 52_428_800,
            "browser_download_url": "https://example.invalid/UniThreat.exe",
        }],
    }
    monkeypatch.setattr("src.updater._fetch_json", lambda url, timeout: payload)
    info = check_for_update()
    assert info is not None
    assert info.version == "9.9.9"
    assert info.size_mb == 50.0
    assert info.download_url.endswith("UniThreat.exe")


def test_check_for_update_reads_release_list(monkeypatch):
    payload = [{
        "tag_name": "v9.9.9", "draft": False, "prerelease": False,
        "assets": [{"name": "UniThreat.exe", "size": 1000,
                    "browser_download_url": "https://example.invalid/u.exe"}],
    }]
    monkeypatch.setattr("src.updater._fetch_json", lambda url, timeout: payload)
    info = check_for_update()
    assert info is not None and info.version == "9.9.9"


def test_check_for_update_ignores_older_or_missing_asset(monkeypatch):
    monkeypatch.setattr("src.updater._fetch_json", lambda url, timeout: {
        "tag_name": "v0.0.1", "assets": []})
    assert check_for_update() is None
    monkeypatch.setattr("src.updater._fetch_json", lambda url, timeout: {
        "tag_name": "v9.9.9", "assets": []})
    assert check_for_update() is None


def test_replacement_script_waits_and_relaunches(tmp_path):
    new = tmp_path / "new.exe"
    current = tmp_path / "UniThreat.exe"
    script = prepare_replacement(new, current, 4242)
    text = script.read_text(encoding="utf-8")
    assert "4242" in text
    assert str(new) in text and str(current) in text
    assert "Start-Process" in text


def test_update_endpoints(tmp_path):
    from src.config import AlertPersistenceConfig, Config
    cfg = Config()
    cfg.capture.autostart = False
    cfg.detection.model_path = str(tmp_path / "missing.joblib")
    cfg.alerts.persistence = AlertPersistenceConfig(
        enabled=True, path=str(tmp_path / "alerts.db"))

    app = create_app(cfg)
    fake = UpdateInfo("9.9.9", "v9.9.9", "https://example.invalid/x.exe",
                      "https://example.invalid/release", 50.0, "notes")
    with TestClient(app) as client:
        body = client.get("/api/app/update").json()
        assert body["current"] == __version__
        assert body["update"] is None

        import src.server.app as app_module
        original = app_module.check_for_update
        app_module.check_for_update = lambda: fake
        try:
            body = client.post("/api/app/update/check").json()
            assert body["update"]["version"] == "9.9.9"
            # running from source must never self-update
            assert client.post("/api/app/update/install").status_code == 409
        finally:
            app_module.check_for_update = original
