"""The public Windows download must be a real installer, not only a portable EXE."""
from __future__ import annotations

from pathlib import Path
import importlib.util

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / "packaging" / "UniThreat.iss").read_text(encoding="utf-8")
WORKFLOW = (ROOT / ".github" / "workflows" / "release.yml").read_text(
    encoding="utf-8")

_spec = importlib.util.spec_from_file_location(
    "build_windows_test", ROOT / "scripts" / "build_windows.py")
_build_windows = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(_build_windows)


def test_installer_has_install_uninstall_and_shortcut_behaviour():
    assert "OutputBaseFilename=UniThreat-Setup-v{#AppVersion}" in SCRIPT
    assert "DefaultDirName={localappdata}\\Programs\\UniThreat" in SCRIPT
    assert "PrivilegesRequired=lowest" in SCRIPT
    assert "AppMutex=Local\\UniThreatApp" in SCRIPT
    assert "CloseApplications=yes" in SCRIPT
    assert "[Icons]" in SCRIPT
    assert "{group}\\Uninstall {#MyAppName}" in SCRIPT
    assert "{autodesktop}\\{#MyAppName}" in SCRIPT
    assert "[Run]" in SCRIPT
    assert "postinstall" in SCRIPT


def test_installer_uses_the_application_icon_and_real_bundle():
    assert (ROOT / "packaging" / "unithreat.ico").read_bytes()[:4] == b"\x00\x00\x01\x00"
    assert 'Source: "..\\build\\app\\UniThreat\\*"' in SCRIPT


def test_build_pipeline_creates_portable_and_installed_builds():
    script = (ROOT / "scripts" / "build_windows.py").read_text(encoding="utf-8")
    assert '"--onefile"' in script
    assert '"--onedir"' in script
    assert '"--version-file"' in script
    assert '"--icon"' in script
    assert "src/server/static" in script
    assert "SHA256SUMS.txt" in script


def test_checksum_manifest_covers_both_release_artifacts(tmp_path, monkeypatch):
    from src import __version__

    monkeypatch.setattr(_build_windows, "DIST", tmp_path)
    (tmp_path / "UniThreat.exe").write_bytes(b"portable")
    installer = f"UniThreat-Setup-v{__version__}.exe"
    (tmp_path / installer).write_bytes(b"installer")
    _build_windows.write_checksums([])
    manifest = (tmp_path / "SHA256SUMS.txt").read_text(encoding="utf-8")
    assert "UniThreat.exe" in manifest
    assert installer in manifest

    _build_windows.write_checksums(
        [tmp_path / "UniThreat.exe"], include_release_paths=False)
    portable_only = (tmp_path / "SHA256SUMS.txt").read_text(encoding="utf-8")
    assert "UniThreat.exe" in portable_only
    assert installer not in portable_only


def test_release_workflow_uses_current_actions_and_verifies_uninstall():
    assert "actions/checkout@v7" in WORKFLOW
    assert "actions/setup-python@v7" in WORKFLOW
    assert "softprops/action-gh-release@v3" in WORKFLOW
    assert "in-place upgrade" in WORKFLOW
    assert "smoke_windows_update.py" in WORKFLOW
    assert "Upgraded application smoke test failed" in WORKFLOW
    assert "Uninstaller left the executable behind" in WORKFLOW
    assert "Uninstaller left its registry entry behind" in WORKFLOW
