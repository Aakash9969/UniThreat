"""GitHub-release based self-update for the packaged Windows app.

The launcher asks GitHub for the latest release once at startup. If it is newer
than the running version, the browser start page offers "Update now". Portable
builds replace their EXE; installed builds run the matching Setup installer so
the complete application directory is updated. Source checkouts never
self-update.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Optional

from src import __version__
from src.app_runtime import app_data_dir, is_installed_build

REPO = "Aakash9969/UniThreat"
ASSET_NAME = "UniThreat.exe"
CHECKSUM_ASSET_NAME = "SHA256SUMS.txt"
INSTALLER_ASSET_PREFIX = "UniThreat-Setup-v"
API_RELEASES = f"https://api.github.com/repos/{REPO}/releases?per_page=10"
_HEADERS = {"User-Agent": "UniThreat-Updater", "Accept": "application/vnd.github+json"}
_DIGEST_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_VERSION_PATTERN = re.compile(r"^\d+(?:\.\d+){1,3}$")
_MIN_UPDATE_SIZE = 1_000_000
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
    asset_name: str = ASSET_NAME
    digest: Optional[str] = None
    size_bytes: int = 0

    def as_dict(self) -> dict:
        return asdict(self)


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def version_tuple(value: str) -> tuple[int, ...]:
    """Parse a strict numeric release version such as ``v0.3.1``."""
    cleaned = str(value or "").strip().lstrip("vV")
    if not _VERSION_PATTERN.fullmatch(cleaned):
        raise ValueError(f"invalid release version: {value!r}")
    return tuple(int(part) for part in cleaned.split("."))


def is_newer(remote: str, current: str = __version__) -> bool:
    try:
        return version_tuple(remote) > version_tuple(current)
    except ValueError:
        return False


def _normalise_digest(value: Optional[str]) -> Optional[str]:
    candidate = str(value or "").strip().lower()
    if candidate.startswith("sha256:"):
        candidate = candidate[7:]
    return candidate if _DIGEST_PATTERN.fullmatch(candidate) else None


def _fetch_json(url: str, timeout: float) -> Any:
    request = urllib.request.Request(url, headers=_HEADERS)
    context = _ssl_context()
    kwargs = {"context": context} if context is not None else {}
    with urllib.request.urlopen(request, timeout=timeout, **kwargs) as response:
        return json.load(response)


def _fetch_text(url: str, timeout: float) -> str:
    request = urllib.request.Request(url, headers={
        "User-Agent": "UniThreat-Updater",
        "Accept": "text/plain",
    })
    context = _ssl_context()
    kwargs = {"context": context} if context is not None else {}
    with urllib.request.urlopen(request, timeout=timeout, **kwargs) as response:
        return response.read().decode("utf-8", errors="replace")


def _digest_from_manifest(release: dict, asset_name: str,
                          timeout: float) -> Optional[str]:
    """Resolve a missing API digest from the release checksum manifest."""
    manifest_asset = next(
        (asset for asset in release.get("assets", [])
         if asset.get("name") == CHECKSUM_ASSET_NAME),
        None,
    )
    if manifest_asset is None:
        return None
    manifest_url = str(manifest_asset.get("browser_download_url") or "")
    if not manifest_url:
        return None
    try:
        manifest = _fetch_text(manifest_url, timeout)
    except Exception:
        return None
    for line in manifest.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2:
            continue
        digest, filename = parts
        filename = filename.lstrip("*").strip()
        if filename == asset_name:
            return _normalise_digest(digest)
    return None


def _release_digest(release: dict, asset: dict,
                    timeout: float) -> Optional[str]:
    digest = _normalise_digest(asset.get("digest"))
    if digest:
        return digest
    return _digest_from_manifest(
        release, str(asset.get("name") or ""), timeout)


def check_for_update(timeout: float = 5.0,
                     prefer_installer: Optional[bool] = None) -> Optional[UpdateInfo]:
    """Return the newest compatible release, or ``None`` when up to date.

    Installed builds update through the Inno Setup installer so the whole
    application directory is updated. Portable builds continue to replace their
    single EXE in place. Every candidate is considered, not only the first
    release returned by GitHub.
    """
    global LAST_ERROR
    try:
        payload = _fetch_json(API_RELEASES, timeout)
        LAST_ERROR = None
    except Exception as exc:
        LAST_ERROR = str(exc)
        return None
    releases = payload if isinstance(payload, list) else [payload]
    installed = is_installed_build() if prefer_installer is None else prefer_installer
    candidates: list[tuple[tuple[int, ...], UpdateInfo]] = []
    for release in releases:
        if not isinstance(release, dict):
            continue
        if release.get("draft") or release.get("prerelease"):
            continue
        tag = str(release.get("tag_name") or "")
        version = tag.lstrip("vV")
        if not version or not is_newer(version):
            continue
        assets = release.get("assets", [])
        if installed:
            installer_name = f"{INSTALLER_ASSET_PREFIX}{version}.exe"
            asset = next(
                (item for item in assets if item.get("name") == installer_name),
                None,
            )
        else:
            asset = next(
                (item for item in assets if item.get("name") == ASSET_NAME),
                None,
            )
        if asset is None:
            continue
        download_url = str(asset.get("browser_download_url") or "")
        if not download_url:
            continue
        digest = _release_digest(release, asset, timeout)
        if digest is None:
            # Never offer an artifact that cannot be verified before execution.
            LAST_ERROR = (
                f"Release {tag} does not provide a verifiable SHA-256 digest")
            continue
        LAST_ERROR = None
        size_bytes = int(asset.get("size") or 0)
        candidates.append((version_tuple(version), UpdateInfo(
            version=version,
            tag=tag,
            download_url=download_url,
            page_url=str(release.get("html_url") or ""),
            size_mb=round(size_bytes / 1_048_576, 1),
            notes=str(release.get("body") or "")[:600],
            asset_name=str(asset.get("name") or ASSET_NAME),
            digest=digest,
            size_bytes=size_bytes,
        )))
    if not candidates:
        return None
    return max(candidates, key=lambda candidate: candidate[0])[1]


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download_update(info: UpdateInfo, timeout: float = 120.0) -> Path:
    """Download and verify a release asset inside a private temp directory."""
    if not info.download_url:
        raise ValueError("release has no download URL")
    expected_digest = _normalise_digest(info.digest)
    if expected_digest is None:
        raise ValueError("release asset does not provide a SHA-256 digest")

    safe_version = "".join(
        character for character in info.version
        if character.isalnum() or character in ".-_")
    work_dir = Path(tempfile.mkdtemp(
        prefix=f"unithreat-update-{safe_version}-"))
    asset_name = Path(info.asset_name).name or "UniThreat-update.exe"
    target = work_dir / asset_name
    partial = target.with_suffix(target.suffix + ".part")
    request = urllib.request.Request(info.download_url, headers={
        "User-Agent": "UniThreat-Updater",
        "Accept": "application/octet-stream",
    })
    context = _ssl_context()
    kwargs = {"context": context} if context is not None else {}
    digest = hashlib.sha256()
    try:
        with urllib.request.urlopen(request, timeout=timeout, **kwargs) as response, \
                open(partial, "wb") as out:
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                out.write(chunk)
                digest.update(chunk)
        actual_digest = digest.hexdigest()
        if actual_digest != expected_digest:
            raise IOError(
                "downloaded update failed SHA-256 verification "
                f"(expected {expected_digest}, got {actual_digest})")
        if info.size_bytes and partial.stat().st_size != info.size_bytes:
            raise IOError("downloaded update size does not match the release")
        if partial.stat().st_size < _MIN_UPDATE_SIZE:
            raise IOError("downloaded update is unexpectedly small")
        os.replace(partial, target)
        return target
    except Exception:
        shutil.rmtree(work_dir, ignore_errors=True)
        raise


def cleanup_update_artifacts(path: Path) -> None:
    """Remove an abandoned private update directory."""
    try:
        if path.is_dir():
            shutil.rmtree(path, ignore_errors=True)
        else:
            path.unlink(missing_ok=True)
    except OSError:
        pass


def update_status_path() -> Path:
    return app_data_dir() / "update-status.json"


def update_result_path() -> Path:
    """Return the durable last-update result used for diagnostics."""
    return app_data_dir() / "update-result.json"


def write_update_status(status: str, version: str = "", message: str = "") -> Path:
    """Persist the outcome of a detached update for the next app launch."""
    path = update_status_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "status": str(status),
        "version": str(version),
        "message": str(message),
        "updated": time.time(),
    }
    for target in (path, update_result_path()):
        temporary = target.with_suffix(".tmp")
        temporary.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(temporary, target)
    return path


def read_update_status() -> Optional[dict]:
    path = update_status_path()
    try:
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, TypeError):
        return None
    return payload if isinstance(payload, dict) else None


def clear_update_status() -> None:
    try:
        update_status_path().unlink(missing_ok=True)
    except OSError:
        pass


def _ps_quote(value: str) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def _powershell_hash_function() -> str:
    """Return a module-independent SHA-256 helper for detached scripts.

    ``Get-FileHash`` is unavailable in some stripped Windows PowerShell
    environments. The .NET cryptography API is present in both Windows
    PowerShell and PowerShell Core and has no module-loading dependency.
    """
    return (
        "function Get-Sha256Hex {\n"
        "  param([string]$Path)\n"
        "  $stream = [System.IO.File]::OpenRead($Path)\n"
        "  try {\n"
        "    $sha = [System.Security.Cryptography.SHA256]::Create()\n"
        "    try { $bytes = $sha.ComputeHash($stream) } "
        "finally { $sha.Dispose() }\n"
        "  } finally { $stream.Dispose() }\n"
        "  return ([System.BitConverter]::ToString($bytes)).Replace('-', '')\n"
        "}\n"
    )


def _powershell_status_writer(status_path: Path, version: str,
                             result_path: Optional[Path] = None) -> str:
    result_path = result_path or update_result_path()
    return (
        "function Write-UpdateStatus {\n"
        "  param([string]$Status, [string]$Message)\n"
        "  $payload = @{ status = $Status; version = " +
        _ps_quote(version) +
        "; message = $Message; updated = (Get-Date).ToString('o') } "
        "| ConvertTo-Json -Compress\n"
        "  try { Set-Content -LiteralPath " +
        _ps_quote(str(status_path)) +
        " -Value $payload -Encoding UTF8 } catch { }\n"
        "  try { Set-Content -LiteralPath " +
        _ps_quote(str(result_path)) +
        " -Value $payload -Encoding UTF8 } catch { }\n"
        "}\n"
    )


def prepare_replacement(new_exe: Path, current_exe: Path, pid: int,
                       version: str = "", parent_pid: Optional[int] = None
                       ) -> Path:
    """Write a detached, verified script that replaces the portable EXE.

    A PyInstaller one-file build has a parent bootloader process in addition to
    the Python child. The parent can keep the executable image locked while it
    removes its temporary extraction directory, so the script waits for both
    processes and retries the verified replacement while retaining the staged
    file.
    """
    new_exe = Path(new_exe)
    current_exe = Path(current_exe)
    work_dir = new_exe.parent
    script = work_dir / f"replace-{int(pid)}-{uuid.uuid4().hex}.ps1"
    staged_exe = current_exe.with_name(current_exe.name + ".new")
    backup_exe = current_exe.with_name(current_exe.name + ".previous")
    expected_hash = file_sha256(new_exe)
    status_path = update_status_path()
    script.write_text(
        "$ErrorActionPreference = 'Stop'\n"
        f"$targetPid = {int(pid)}\n"
        f"$parentPid = {int(parent_pid or 0)}\n"
        f"$currentExe = {_ps_quote(str(current_exe))}\n"
        f"$newExe = {_ps_quote(str(new_exe))}\n"
        f"$stagedExe = {_ps_quote(str(staged_exe))}\n"
        f"$backupExe = {_ps_quote(str(backup_exe))}\n"
        f"$workDir = {_ps_quote(str(work_dir))}\n"
        f"$expectedHash = {_ps_quote(expected_hash)}\n"
        + _powershell_hash_function() +
        _powershell_status_writer(status_path, version) +
        "$success = $false\n"
        "$failureMessage = 'The update could not be completed.'\n"
        "try {\n"
        "  $processIds = @($targetPid)\n"
        "  if ($parentPid -gt 0 -and $parentPid -ne $targetPid) { "
        "$processIds += $parentPid }\n"
        "  foreach ($processId in $processIds) {\n"
        "    for ($i = 0; $i -lt 240; $i++) {\n"
        "      if (-not (Get-Process -Id $processId "
        "-ErrorAction SilentlyContinue)) { break }\n"
        "      Start-Sleep -Milliseconds 250\n"
        "    }\n"
        "    if (Get-Process -Id $processId -ErrorAction SilentlyContinue) { "
        "throw \"The UniThreat process $processId did not exit in time.\" }\n"
        "  }\n"
        "  Copy-Item -LiteralPath $newExe -Destination $stagedExe -Force\n"
        "  $actualHash = Get-Sha256Hex $stagedExe\n"
        "  if ($actualHash -ine $expectedHash) { "
        "throw 'The replacement executable failed SHA-256 verification.' }\n"
        "  for ($i = 0; $i -lt 120; $i++) {\n"
        "    try {\n"
        "      Remove-Item -LiteralPath $backupExe -Force "
        "-ErrorAction SilentlyContinue\n"
        "      if (Test-Path -LiteralPath $currentExe) {\n"
        "        [System.IO.File]::Replace($stagedExe, $currentExe, "
        "$backupExe, $true)\n"
        "      } else {\n"
        "        [System.IO.File]::Move($stagedExe, $currentExe)\n"
        "      }\n"
        "      break\n"
        "    } catch {\n"
        "      if ($i -ge 119) { throw }\n"
        "      Start-Sleep -Milliseconds 500\n"
        "    }\n"
        "  }\n"
        "  $actualHash = Get-Sha256Hex $currentExe\n"
        "  if ($actualHash -ine $expectedHash) { "
        "throw 'The installed executable failed SHA-256 verification.' }\n"
        "  Remove-Item -LiteralPath $backupExe -Force "
        "-ErrorAction SilentlyContinue\n"
        "  $success = $true\n"
        "  Write-UpdateStatus 'success' 'The update was installed successfully.'\n"
        "} catch {\n"
        "  $failureMessage = $_.Exception.Message\n"
        "  if (Test-Path -LiteralPath $backupExe) {\n"
        "    try {\n"
        "      Remove-Item -LiteralPath $currentExe -Force "
        "-ErrorAction SilentlyContinue\n"
        "      [System.IO.File]::Move($backupExe, $currentExe)\n"
        "    } catch {\n"
        "      $failureMessage = $failureMessage + ' Automatic rollback failed: ' "
        "+ $_.Exception.Message\n"
        "    }\n"
        "  }\n"
        "} finally {\n"
        "  Remove-Item -LiteralPath $stagedExe -Force "
        "-ErrorAction SilentlyContinue\n"
        "  Remove-Item -LiteralPath $newExe -Force -ErrorAction SilentlyContinue\n"
        "}\n"
        "if (-not $success) {\n"
        "  if (Test-Path -LiteralPath $currentExe) { "
        "$suffix = 'The previous version was kept.' } else { "
        "$suffix = 'The application could not be restored automatically.' }\n"
        "  Write-UpdateStatus 'failed' ($failureMessage + ' ' + $suffix)\n"
        "}\n"
        "try {\n"
        "  if (Test-Path -LiteralPath $currentExe) { "
        "Start-Process -FilePath $currentExe }\n"
        "} catch { }\n"
        "Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue\n"
        "Start-Sleep -Milliseconds 100\n"
        "Remove-Item -LiteralPath $workDir -Recurse -Force "
        "-ErrorAction SilentlyContinue\n",
        encoding="utf-8-sig",
    )
    return script


def prepare_installer_update(new_setup: Path, current_exe: Path,
                             pid: int, version: str = "") -> Path:
    """Write a detached script that safely installs a new release over an app.

    Inno Setup can remove the old files before copying the new ones. The script
    therefore keeps a complete backup of the current installation, restores it
    if Setup fails or installs an unexpected version, and verifies the installed
    executable's version metadata before reporting success.
    """
    new_setup = Path(new_setup)
    current_exe = Path(current_exe)
    work_dir = new_setup.parent
    script = work_dir / f"install-update-{int(pid)}-{uuid.uuid4().hex}.ps1"
    expected_hash = file_sha256(new_setup)
    status_path = update_status_path()
    script.write_text(
        "$ErrorActionPreference = 'Stop'\n"
        f"$targetPid = {int(pid)}\n"
        f"$currentExe = {_ps_quote(str(current_exe))}\n"
        f"$installDir = {_ps_quote(str(current_exe.parent))}\n"
        f"$newSetup = {_ps_quote(str(new_setup))}\n"
        f"$workDir = {_ps_quote(str(work_dir))}\n"
        f"$backupDir = {_ps_quote(str(work_dir / 'previous-install'))}\n"
        f"$expectedHash = {_ps_quote(expected_hash)}\n"
        f"$targetVersion = {_ps_quote(version)}\n"
        + _powershell_hash_function() +
        _powershell_status_writer(status_path, version) +
        "$success = $false\n"
        "$backupReady = $false\n"
        "$restored = $false\n"
        "$keepBackup = $false\n"
        "$failureMessage = 'The update could not be completed.'\n"
        "try {\n"
        "  for ($i = 0; $i -lt 240; $i++) {\n"
        "    if (-not (Get-Process -Id $targetPid -ErrorAction SilentlyContinue)) "
        "{ break }\n"
        "    Start-Sleep -Milliseconds 250\n"
        "  }\n"
        "  if (Get-Process -Id $targetPid -ErrorAction SilentlyContinue) { "
        "throw 'The running UniThreat process did not exit in time.' }\n"
        "  if (-not (Test-Path -LiteralPath $currentExe)) { "
        "throw 'The current UniThreat executable is missing.' }\n"
        "  $oldExeHash = Get-Sha256Hex $currentExe\n"
        "  Remove-Item -LiteralPath $backupDir -Recurse -Force "
        "-ErrorAction SilentlyContinue\n"
        "  Copy-Item -LiteralPath $installDir -Destination $backupDir "
        "-Recurse -Force\n"
        "  $backupExe = Join-Path $backupDir "
        f"{_ps_quote(current_exe.name)}\n"
        "  if (-not (Test-Path -LiteralPath $backupExe)) { "
        "throw 'The previous installation could not be backed up.' }\n"
        "  $backupHash = Get-Sha256Hex $backupExe\n"
        "  if ($backupHash -ine $oldExeHash) { "
        "throw 'The previous installation backup failed verification.' }\n"
        "  $backupReady = $true\n"
        "  $actualHash = Get-Sha256Hex $newSetup\n"
        "  if ($actualHash -ine $expectedHash) { "
        "throw 'The update installer failed SHA-256 verification.' }\n"
        "  $setupArguments = '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART "
        "/SP- /DIR=\"' + $installDir + '\" /MERGETASKS=!desktopicon'\n"
        "  $setup = Start-Process -FilePath $newSetup "
        "-ArgumentList $setupArguments -Wait -PassThru\n"
        "  if ($setup.ExitCode -ne 0) { "
        "throw \"The update installer exited with code $($setup.ExitCode).\" }\n"
        "  if (-not (Test-Path -LiteralPath $currentExe)) { "
        "throw 'The updated UniThreat executable is missing.' }\n"
        "  if ($targetVersion) {\n"
        "    $installedVersion = (Get-Item -LiteralPath $currentExe).VersionInfo."
        "ProductVersion\n"
        "    if ($installedVersion -ne $targetVersion) { "
        "throw \"The installed version is $installedVersion, expected "
        "$targetVersion.\" }\n"
        "  }\n"
        "  $success = $true\n"
        "  Write-UpdateStatus 'success' 'The update was installed successfully.'\n"
        "} catch {\n"
        "  $failureMessage = $_.Exception.Message\n"
        "  if ($backupReady) {\n"
        "    try {\n"
        "      Remove-Item -LiteralPath $installDir -Recurse -Force\n"
        "      Copy-Item -LiteralPath $backupDir -Destination $installDir "
        "-Recurse -Force\n"
        "      $restoredHash = Get-Sha256Hex $currentExe\n"
        "      if ($restoredHash -ine $oldExeHash) { "
        "throw 'The restored executable failed SHA-256 verification.' }\n"
        "      $restored = $true\n"
        "    } catch {\n"
        "      $failureMessage = $failureMessage + ' Automatic rollback failed: ' "
        "+ $_.Exception.Message\n"
        "      $keepBackup = $true\n"
        "    }\n"
        "  }\n"
        "} finally {\n"
        "  Remove-Item -LiteralPath $newSetup -Force -ErrorAction SilentlyContinue\n"
        "}\n"
        "if (-not $success) {\n"
        "  if ($restored) { "
        "$suffix = 'The previous installation was restored and reopened.' } "
        "elseif (Test-Path -LiteralPath $currentExe) { "
        "$suffix = 'The previous installation was kept and reopened.' } else { "
        "$suffix = 'The previous installation could not be restored automatically.' }\n"
        "  if ($keepBackup) { "
        "$suffix = $suffix + ' A recovery backup was kept at ' + $backupDir + '.' }\n"
        "  Write-UpdateStatus 'failed' ($failureMessage + ' ' + $suffix)\n"
        "}\n"
        "$canRelaunch = $success -or $restored\n"
        "if (-not $canRelaunch -and (Test-Path -LiteralPath $currentExe)) {\n"
        "  try { $currentHash = Get-Sha256Hex $currentExe } "
        "catch { $currentHash = '' }\n"
        "  $canRelaunch = ($currentHash -eq $oldExeHash)\n"
        "}\n"
        "if ($canRelaunch) {\n"
        "  try { Start-Process -FilePath $currentExe } catch { }\n"
        "}\n"
        "Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue\n"
        "if (-not $keepBackup) {\n"
        "  Remove-Item -LiteralPath $backupDir -Recurse -Force "
        "-ErrorAction SilentlyContinue\n"
        "  Start-Sleep -Milliseconds 100\n"
        "  Remove-Item -LiteralPath $workDir -Recurse -Force "
        "-ErrorAction SilentlyContinue\n"
        "}\n",
        encoding="utf-8-sig",
    )
    return script


def launch_replacement(script: Path) -> None:
    if sys.platform != "win32":
        raise RuntimeError("self-update is supported on Windows only")
    # Windows PowerShell exits without executing -File when launched with
    # DETACHED_PROCESS. CREATE_NO_WINDOW still gives it a private hidden
    # console, while CREATE_NEW_PROCESS_GROUP keeps it independent of the
    # application's console and process group.
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | \
        getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    powershell = system_root / "System32" / "WindowsPowerShell" / "v1.0" / \
        "powershell.exe"
    executable = str(powershell) if powershell.is_file() else "powershell"
    subprocess.Popen(
        [executable, "-NoProfile", "-WindowStyle", "Hidden",
         "-ExecutionPolicy", "Bypass", "-File", str(script)],
        creationflags=flags,
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
