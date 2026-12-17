"""GitHub-release update checks and self-update endpoints."""
from __future__ import annotations

import hashlib
import io
import os
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src import __version__
from src.server.app import create_app
from src.updater import (
    UpdateInfo, check_for_update, clear_update_status, download_update,
    is_newer, launch_replacement, prepare_installer_update, prepare_replacement,
    read_update_status,
    update_result_path, version_tuple, write_update_status,
)

DIGEST = "a" * 64


class _Response:
    def __init__(self, payload: bytes):
        self._stream = io.BytesIO(payload)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return False

    def read(self, size: int = -1) -> bytes:
        return self._stream.read(size)


def _asset(name: str, size: int = 1000, digest: str = DIGEST) -> dict:
    return {
        "name": name,
        "size": size,
        "digest": f"sha256:{digest}",
        "browser_download_url": f"https://example.invalid/{name}",
    }


def test_version_compare():
    assert version_tuple("v0.2.0") == (0, 2, 0)
    assert is_newer("0.3.0", "0.2.0") is True
    assert is_newer("0.2.0", "0.2.0") is False
    assert is_newer("0.1.9", "0.2.0") is False
    assert is_newer("release-9.9.9", "0.2.0") is False


def test_check_for_update_reads_latest_asset(monkeypatch):
    payload = {
        "tag_name": "v9.9.9",
        "html_url": "https://github.com/Aakash9969/UniThreat/releases/tag/v9.9.9",
        "assets": [_asset("UniThreat.exe", size=52_428_800)],
    }
    monkeypatch.setattr("src.updater._fetch_json", lambda url, timeout: payload)
    info = check_for_update()
    assert info is not None
    assert info.version == "9.9.9"
    assert info.size_mb == 50.0
    assert info.download_url.endswith("UniThreat.exe")
    assert info.digest == DIGEST


def test_check_for_update_reads_release_list(monkeypatch):
    payload = [{
        "tag_name": "v9.9.9", "draft": False, "prerelease": False,
        "assets": [_asset("UniThreat.exe")],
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


def test_check_for_update_finds_latest_release_with_required_asset(monkeypatch):
    payload = [
        {
            "tag_name": "v10.0.0", "draft": False, "prerelease": False,
            "assets": [],
        },
        {
            "tag_name": "v9.9.9", "draft": False, "prerelease": False,
            "assets": [_asset("UniThreat.exe")],
        },
    ]
    monkeypatch.setattr("src.updater._fetch_json", lambda url, timeout: payload)
    info = check_for_update()
    assert info is not None
    assert info.version == "9.9.9"


def test_replacement_script_verifies_hash_and_relaunches(tmp_path):
    new = tmp_path / "new.exe"
    current = tmp_path / "UniThreat.exe"
    new.write_bytes(b"verified update")
    script = prepare_replacement(new, current, 4242, "9.9.9", parent_pid=4343)
    text = script.read_text(encoding="utf-8-sig")
    assert "4242" in text and "4343" in text
    assert str(new) in text and str(current) in text
    assert hashlib.sha256(new.read_bytes()).hexdigest() in text
    assert "Get-Sha256Hex" in text
    assert "ComputeHash" in text
    assert "Get-FileHash" not in text
    assert "[System.IO.File]::Replace" in text
    assert ".previous" in text
    assert "Remove-Item" in text
    assert "Start-Process" in text
    assert "update-status.json" in text


@pytest.mark.skipif(os.name != "nt", reason="Windows process creation required")
def test_launch_replacement_executes_the_detached_script(tmp_path):
    marker = tmp_path / "marker.txt"
    script = tmp_path / "update.ps1"
    script.write_text(
        f"Set-Content -LiteralPath '{marker}' -Value 'started'\n",
        encoding="utf-8-sig")
    launch_replacement(script)
    deadline = time.time() + 15
    while time.time() < deadline and not marker.exists():
        time.sleep(0.1)
    assert marker.exists()
    assert marker.read_text(encoding="utf-8-sig").strip() == "started"


def test_installed_build_prefers_the_setup_installer(monkeypatch):
    payload = [{
        "tag_name": "v9.9.9", "draft": False, "prerelease": False,
        "assets": [
            _asset("UniThreat.exe"),
            _asset("UniThreat-Setup-v9.9.9.exe", size=2000),
        ],
    }]
    monkeypatch.setattr("src.updater._fetch_json", lambda url, timeout: payload)
    installed = check_for_update(prefer_installer=True)
    portable = check_for_update(prefer_installer=False)
    assert installed is not None
    assert installed.asset_name == "UniThreat-Setup-v9.9.9.exe"
    assert portable is not None
    assert portable.asset_name == "UniThreat.exe"


def test_installer_update_script_backs_up_installs_and_relaunches(tmp_path):
    setup = tmp_path / "UniThreat-Setup-v9.9.9.exe"
    current = tmp_path / "UniThreat.exe"
    setup.write_bytes(b"installer")
    script = prepare_installer_update(setup, current, 4242, "9.9.9")
    text = script.read_text(encoding="utf-8-sig")
    assert "4242" in text
    assert str(setup) in text and str(current) in text
    assert hashlib.sha256(setup.read_bytes()).hexdigest() in text
    assert "Get-Sha256Hex" in text
    assert "ComputeHash" in text
    assert "Get-FileHash" not in text
    assert "/VERYSILENT" in text
    assert "/DIR=" in text
    assert "previous-install" in text
    assert "ProductVersion" in text
    assert "Automatic rollback failed" in text
    assert "Remove-Item" in text
    assert "Start-Process" in text


def test_download_update_verifies_digest_in_private_directory(tmp_path, monkeypatch):
    payload = b"x" * 1_000_000
    digest = hashlib.sha256(payload).hexdigest()
    work_dir = tmp_path / "private-update"
    work_dir.mkdir()

    def fake_mkdtemp(prefix):
        return str(work_dir)

    monkeypatch.setattr("src.updater.tempfile.mkdtemp", fake_mkdtemp)
    monkeypatch.setattr(
        "src.updater.urllib.request.urlopen",
        lambda *args, **kwargs: _Response(payload))
    info = UpdateInfo(
        "9.9.9", "v9.9.9", "https://example.invalid/UniThreat.exe",
        "https://example.invalid/release", 1.0, "notes",
        digest=digest, size_bytes=len(payload))
    downloaded = download_update(info)
    assert downloaded.parent == work_dir
    assert downloaded.read_bytes() == payload


def test_download_update_rejects_bad_digest_and_cleans_up(tmp_path, monkeypatch):
    payload = b"x" * 1_000_000
    work_dir = tmp_path / "private-update"
    work_dir.mkdir()

    def fake_mkdtemp(prefix):
        return str(work_dir)

    monkeypatch.setattr("src.updater.tempfile.mkdtemp", fake_mkdtemp)
    monkeypatch.setattr(
        "src.updater.urllib.request.urlopen",
        lambda *args, **kwargs: _Response(payload))
    info = UpdateInfo(
        "9.9.9", "v9.9.9", "https://example.invalid/UniThreat.exe",
        "https://example.invalid/release", 1.0, "notes",
        digest="b" * 64, size_bytes=len(payload))
    with pytest.raises(IOError, match="SHA-256"):
        download_update(info)
    assert not work_dir.exists()


def test_update_status_is_persisted_and_cleared(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    path = write_update_status("failed", "9.9.9", "installer failed")
    assert path.exists()
    status = read_update_status()
    assert status is not None
    assert status["status"] == "failed"
    assert status["message"] == "installer failed"
    durable = update_result_path()
    assert durable.exists()
    clear_update_status()
    assert read_update_status() is None
    assert durable.exists()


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
        assert body["update_state"]["status"] == "idle"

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


def test_frozen_update_install_runs_in_background(tmp_path, monkeypatch):
    from src.config import AlertPersistenceConfig, Config
    cfg = Config()
    cfg.capture.autostart = False
    cfg.detection.model_path = str(tmp_path / "missing.joblib")
    cfg.alerts.persistence = AlertPersistenceConfig(
        enabled=False, path=str(tmp_path / "alerts.db"))

    shutdown_calls = []
    launched = []
    prepared = {}
    fake = UpdateInfo(
        "9.9.9", "v9.9.9", "https://example.invalid/x.exe",
        "https://example.invalid/release", 50.0, "notes", digest=DIGEST)
    downloaded = tmp_path / "downloaded.exe"
    downloaded.write_bytes(b"update")
    script = tmp_path / "replace.ps1"
    script.write_text("exit 0", encoding="utf-8")

    import src.server.app as app_module
    monkeypatch.setattr(app_module, "is_frozen", lambda: True)
    monkeypatch.setattr(app_module, "check_for_update", lambda: fake)
    monkeypatch.setattr(app_module, "download_update", lambda info: downloaded)
    def fake_prepare(*args, **kwargs):
        prepared.update(kwargs)
        return script

    monkeypatch.setattr(
        app_module, "prepare_replacement", fake_prepare)
    monkeypatch.setattr(
        app_module, "launch_replacement", lambda path: launched.append(path))

    app = create_app(cfg, shutdown=lambda: shutdown_calls.append(True))
    with TestClient(app) as client:
        response = client.post("/api/app/update/install")
        assert response.status_code == 202
        assert response.json()["version"] == "9.9.9"

        deadline = time.time() + 5
        status = None
        while time.time() < deadline:
            status = client.get("/api/app/update").json()["update_state"]
            if status["status"] in ("restarting", "failed"):
                break
            time.sleep(0.05)
        assert status is not None
        assert status["status"] == "restarting"
        assert launched == [script]
        assert prepared["parent_pid"] > 0
        assert shutdown_calls == [True]
