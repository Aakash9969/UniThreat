#!/usr/bin/env python
"""Exercise a real packaged Windows self-update transaction.

The test starts the packaged application, launches the detached updater,
shuts the application down through its authenticated browser API, and waits
for the verified replacement or installer to complete and relaunch the app.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src import __version__  # noqa: E402
from src.updater import (  # noqa: E402
    file_sha256,
    launch_replacement,
    prepare_installer_update,
    prepare_replacement,
)


def _runtime_path(local_root: Path) -> Path:
    return local_root / "UniThreat" / "runtime.json"


def _status_path(local_root: Path) -> Path:
    return local_root / "UniThreat" / "update-result.json"


def _read_json(path: Path) -> dict | None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, TypeError):
        return None
    return payload if isinstance(payload, dict) else None


def _wait_runtime(local_root: Path, previous_pid: int = 0,
                  timeout: float = 120.0) -> dict:
    deadline = time.monotonic() + timeout
    path = _runtime_path(local_root)
    while time.monotonic() < deadline:
        state = _read_json(path)
        if (state and state.get("state") == "ready"
                and int(state.get("pid") or 0) > 0
                and int(state.get("pid") or 0) != previous_pid):
            return state
        time.sleep(0.1)
    raise RuntimeError("packaged application did not become ready")


def _wait_update_status(local_root: Path, timeout: float = 180.0) -> dict:
    deadline = time.monotonic() + timeout
    path = _status_path(local_root)
    while time.monotonic() < deadline:
        status = _read_json(path)
        if status and status.get("status") in ("success", "failed"):
            return status
        time.sleep(0.1)
    raise RuntimeError("detached updater did not report an outcome")


def _shutdown(state: dict) -> None:
    token = str(state.get("token") or "")
    url = str(state.get("url") or "").rstrip("/")
    request = urllib.request.Request(
        url + "/api/app/shutdown", data=b"", method="POST",
        headers={"X-UniThreat-Token": token})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            response.read()
    except Exception:
        # The updater may already have closed the endpoint while shutting down.
        pass


def _pid_exists(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name != "nt":
        try:
            os.kill(pid, 0)
        except OSError:
            return False
        return True
    result = subprocess.run(
        ["tasklist", "/FI", f"PID eq {int(pid)}", "/FO", "CSV", "/NH"],
        capture_output=True, text=True, timeout=10, check=False)
    return f'"{pid}"' in result.stdout


def _wait_pid_exit(pid: int, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and _pid_exists(pid):
        time.sleep(0.1)


def _stop_pid(pid: int) -> None:
    if os.name != "nt" or pid <= 0:
        return
    subprocess.run(
        ["taskkill", "/PID", str(pid), "/T", "/F"],
        capture_output=True, text=True, timeout=20, check=False)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("--mode", choices=("portable", "installed"),
                        default="portable")
    parser.add_argument("--setup", type=Path,
                        help="installer asset for installed mode")
    parser.add_argument("--timeout", type=float, default=240.0)
    args = parser.parse_args()

    if os.name != "nt":
        raise SystemExit("Windows update smoke tests require Windows")
    source_executable = args.executable.resolve()
    if not source_executable.is_file():
        raise SystemExit(f"executable not found: {source_executable}")
    if args.mode == "installed" and (args.setup is None or
                                     not args.setup.is_file()):
        raise SystemExit("installed mode requires --setup")

    with tempfile.TemporaryDirectory(
            prefix="unithreat-update-smoke-",
            ignore_cleanup_errors=True) as temp:
        root = Path(temp)
        local_root = root / "LocalAppData"
        local_root.mkdir()
        work_dir = root / "update"
        work_dir.mkdir()
        os.environ["LOCALAPPDATA"] = str(local_root)
        os.environ["UNITTHREAT_NO_BROWSER"] = "1"

        if args.mode == "portable":
            current_exe = root / "portable" / "UniThreat.exe"
            current_exe.parent.mkdir()
            shutil.copy2(source_executable, current_exe)
            new_exe = work_dir / "UniThreat.exe"
            shutil.copy2(source_executable, new_exe)
            expected_hash = file_sha256(new_exe)
        else:
            current_exe = source_executable
            new_exe = work_dir / f"UniThreat-Setup-v{__version__}.exe"
            shutil.copy2(args.setup, new_exe)

        process = subprocess.Popen(
            [str(current_exe)], env=os.environ.copy(),
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        relaunched_pid = 0
        original_pid = 0
        try:
            state = _wait_runtime(local_root, timeout=args.timeout)
            original_pid = int(state["pid"])
            parent_pid = int(state.get("parent_pid") or 0)
            if args.mode == "portable":
                script = prepare_replacement(
                    new_exe, current_exe, original_pid, __version__,
                    parent_pid=parent_pid)
            else:
                script = prepare_installer_update(
                    new_exe, current_exe, original_pid, __version__)
            launch_replacement(script)
            _shutdown(state)

            status = _wait_update_status(local_root, timeout=args.timeout)
            if status.get("status") != "success":
                raise RuntimeError(
                    "self-update failed: " + str(status.get("message") or status))

            relaunched = _wait_runtime(
                local_root, previous_pid=original_pid, timeout=args.timeout)
            relaunched_pid = int(relaunched["pid"])
            if args.mode == "portable":
                actual = file_sha256(current_exe)
                if actual != expected_hash:
                    raise RuntimeError("portable executable digest changed")
            elif not current_exe.is_file():
                raise RuntimeError("installed executable is missing after update")
            _shutdown(relaunched)
            _wait_pid_exit(relaunched_pid)
            if args.mode == "portable":
                _wait_pid_exit(int(relaunched.get("parent_pid") or 0))
            time.sleep(0.2)
            print(
                f"packaged {args.mode} self-update passed at {relaunched['url']}")
            return 0
        finally:
            try:
                status = _read_json(_status_path(local_root))
                if status and status.get("status") == "failed":
                    message = str(status.get("message") or status)
                    print("updater status:", message, file=sys.stderr)
                    print(f"::error title=Self-update failed::{message}")
            except Exception:
                pass
            # A failed updater deliberately reopens the previous application.
            # Stop that relaunched process before the temporary directory is
            # removed so Windows can release its executable and log handles.
            runtime = _read_json(_runtime_path(local_root))
            if runtime is None:
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline and runtime is None:
                    time.sleep(0.1)
                    runtime = _read_json(_runtime_path(local_root))
            if runtime:
                runtime_pid = int(runtime.get("pid") or 0)
                if runtime_pid and runtime_pid != original_pid:
                    if args.mode == "portable":
                        _stop_pid(int(runtime.get("parent_pid") or 0))
                    _stop_pid(runtime_pid)
            if relaunched_pid:
                _stop_pid(relaunched_pid)
            if process.poll() is None:
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    _stop_pid(process.pid)


if __name__ == "__main__":
    raise SystemExit(main())
