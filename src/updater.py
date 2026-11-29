"""GitHub-release based self-update for the packaged Windows app.

The launcher asks GitHub for the latest release once at startup. If it is newer
than the running version, the browser start page offers "Update now": the new
exe is downloaded, a tiny detached PowerShell script waits for this process to
exit, replaces the exe and relaunches it. Source checkouts never self-update.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Optional

from src import __version__

REPO = "Aakash9969/UniThreat"
ASSET_NAME = "UniThreat.exe"
API_RELEASES = f"https://api.github.com/repos/{REPO}/releases?per_page=5"
_HEADERS = {"User-Agent": "UniThreat-Updater", "Accept": "application/vnd.github+json"}
LAST_ERROR: Optional[str] = None


def _ssl_context():
    """Frozen Python has no reliable system CA store; use bundled certifi."""
    try:
        import ssl
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        return None


@dataclass(frozen=True)
class UpdateInfo:
    version: str
    tag: str
    download_url: str
    page_url: str
    size_mb: float
    notes: str

    def as_dict(self) -> dict:
        return asdict(self)


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def version_tuple(value: str) -> tuple[int, ...]:
    parts = []
    for piece in value.lstrip("v").split("."):
        match = "".join(ch for ch in piece if ch.isdigit())
        parts.append(int(match) if match else 0)
    return tuple(parts)


def is_newer(remote: str, current: str = __version__) -> bool:
    return version_tuple(remote) > version_tuple(current)


def _fetch_json(url: str, timeout: float) -> dict:
    global LAST_ERROR
    request = urllib.request.Request(url, headers=_HEADERS)
    context = _ssl_context()
    kwargs = {"context": context} if context is not None else {}
    with urllib.request.urlopen(request, timeout=timeout, **kwargs) as response:
        return json.load(response)


def check_for_update(timeout: float = 5.0) -> Optional[UpdateInfo]:
    """Return the latest release when it is newer, otherwise None."""
    global LAST_ERROR
    try:
        payload = _fetch_json(API_RELEASES, timeout)
        LAST_ERROR = None
    except Exception as exc:
        LAST_ERROR = str(exc)
        return None
    releases = payload if isinstance(payload, list) else [payload]
    release = next((r for r in releases
                    if not r.get("draft") and not r.get("prerelease")), None)
    if release is None:
        return None
    tag = str(release.get("tag_name") or "")
    version = tag.lstrip("v")
    if not version or not is_newer(version):
        return None
    asset = next((a for a in release.get("assets", [])
                  if a.get("name") == ASSET_NAME), None)
    if asset is None:
        return None
    return UpdateInfo(
        version=version,
        tag=tag,
        download_url=str(asset.get("browser_download_url") or ""),
        page_url=str(release.get("html_url") or ""),
        size_mb=round(int(asset.get("size") or 0) / 1_048_576, 1),
        notes=str(release.get("body") or "")[:600],
    )


def download_update(info: UpdateInfo, timeout: float = 120.0) -> Path:
    """Download the new exe into a temp folder and return its path."""
    if not info.download_url:
        raise ValueError("release has no download URL")
    request = urllib.request.Request(info.download_url, headers={
        "User-Agent": "UniThreat-Updater",
        "Accept": "application/octet-stream",
    })
    target = Path(tempfile.gettempdir()) / "UniThreat-new.exe"
    context = _ssl_context()
    kwargs = {"context": context} if context is not None else {}
    with urllib.request.urlopen(request, timeout=timeout, **kwargs) as response, \
            open(target, "wb") as out:
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            out.write(chunk)
    if target.stat().st_size < 1_000_000:
        raise IOError("downloaded update is unexpectedly small")
    return target


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def prepare_replacement(new_exe: Path, current_exe: Path, pid: int) -> Path:
    """Write a detached script that replaces the exe once this process exits."""
    script = Path(tempfile.gettempdir()) / "unithreat-replace.ps1"
    script.write_text(
        "$ErrorActionPreference = 'SilentlyContinue'\n"
        f"$targetPid = {int(pid)}\n"
        "while (Get-Process -Id $targetPid -ErrorAction SilentlyContinue) "
        "{ Start-Sleep -Milliseconds 250 }\n"
        "Start-Sleep -Milliseconds 700\n"
        f"for ($i = 0; $i -lt 20; $i++) {{\n"
        f"  Copy-Item -LiteralPath {_ps_quote(str(new_exe))} "
        f"-Destination {_ps_quote(str(current_exe))} -Force\n"
        "  if ($?) { break }\n"
        "  Start-Sleep -Milliseconds 500\n"
        "}\n"
        f"Start-Process -FilePath {_ps_quote(str(current_exe))}\n",
        encoding="utf-8",
    )
    return script


def launch_replacement(script: Path) -> None:
    if sys.platform != "win32":
        raise RuntimeError("self-update is supported on Windows only")
    flags = getattr(subprocess, "DETACHED_PROCESS", 0) | \
        getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    subprocess.Popen(
        ["powershell", "-NoProfile", "-WindowStyle", "Hidden",
         "-ExecutionPolicy", "Bypass", "-File", str(script)],
        creationflags=flags,
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
