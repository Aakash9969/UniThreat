#!/usr/bin/env python
"""Smoke-test a packaged UniThreat executable under a real port conflict."""
from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path


def request_json(url: str, method: str = "GET", payload: dict | None = None,
                 timeout: float = 3.0, token: str | None = None):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    if token:
        headers["X-UniThreat-Token"] = token
    request = urllib.request.Request(
        url, data=data, method=method, headers=headers)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


def port_is_free(port: int) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("0.0.0.0", port))
        return True
    except OSError:
        return False


def process_image_matches(pid: int, executable: Path) -> bool:
    """Avoid killing an unrelated process if a recorded PID was reused."""
    if os.name != "nt":
        return True
    try:
        result = subprocess.run(
            ["tasklist", "/FI", f"PID eq {int(pid)}", "/FO", "CSV", "/NH"],
            capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return False
    expected = executable.name.lower()
    return expected in result.stdout.lower()


def terminate_process_tree(process: subprocess.Popen) -> None:
    """Terminate a launcher and any one-file bootstrap child it owns."""
    if process.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/PID", str(process.pid), "/T", "/F"],
            capture_output=True, text=True, timeout=15, check=False)
    else:
        process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass


def wait_for_pid_exit(pid: int, executable: Path, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline and process_image_matches(pid, executable):
        time.sleep(0.1)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("--conflict-port", type=int, default=8000)
    parser.add_argument("--timeout", type=float, default=120.0)
    args = parser.parse_args()

    if not args.executable.is_file():
        raise SystemExit(f"executable not found: {args.executable}")

    with tempfile.TemporaryDirectory(prefix="unithreat-smoke-") as temporary:
        root = Path(temporary)
        local_app_data = root / "LocalAppData"
        local_app_data.mkdir(parents=True)

        conflict = None
        process = None
        second = None
        active_pid = 0
        port = 0
        try:
            conflict = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                conflict.bind(("0.0.0.0", args.conflict_port))
                conflict.listen(1)
            except OSError:
                # The preferred port may already be occupied on the test
                # machine; that is exactly the condition this test must survive.
                conflict.close()
                conflict = None

            environment = os.environ.copy()
            environment["LOCALAPPDATA"] = str(local_app_data)
            environment["UNITTHREAT_NO_BROWSER"] = "1"
            process = subprocess.Popen(
                [str(args.executable)], cwd=str(root), env=environment,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            state_path = local_app_data / "UniThreat" / "runtime.json"
            deadline = time.time() + args.timeout
            state = None
            # PyInstaller's onefile parent can exit before the real child
            # finishes extracting and starting, so do not use the parent's exit
            # status as the readiness signal.
            while time.time() < deadline:
                try:
                    candidate = json.loads(state_path.read_text(encoding="utf-8"))
                    if candidate.get("app") == "unithreat":
                        active_pid = int(candidate.get("pid") or 0)
                        if (candidate.get("port")
                                and candidate.get("state") == "ready"
                                and candidate.get("token")):
                            state = candidate
                            break
                except (OSError, ValueError, TypeError):
                    pass
                time.sleep(0.25)

            if state is None:
                log = local_app_data / "UniThreat" / "logs" / "unithreat.log"
                details = log.read_text(encoding="utf-8") if log.exists() else "(no log)"
                raise SystemExit(f"app did not become ready\n{details}")

            active_pid = int(state.get("pid") or 0)
            access_token = state.get("token")
            port = int(state["port"])
            base_url = str(state.get("url") or f"http://127.0.0.1:{port}").rstrip("/")
            if port == args.conflict_port:
                raise SystemExit("app reused the occupied preferred port")

            health = request_json(f"{base_url}/health")
            if health.get("status") != "ok":
                raise RuntimeError(f"unexpected health response: {health}")

            # Verify the browser path: the control page supplies the per-launch
            # token used by the page's API helper.
            with urllib.request.urlopen(f"{base_url}/control", timeout=5.0) as page:
                page_body = page.read().decode("utf-8", errors="replace")
            if not access_token or access_token not in page_body:
                raise RuntimeError("control page did not include the local API token")
            if "__UNITTHREAT_TOKEN__" in page_body:
                raise RuntimeError("control page contains an unresolved API token")
            browser_status = request_json(
                f"{base_url}/api/app/status", token=access_token)
            if browser_status.get("app") != "unithreat":
                raise RuntimeError(f"unexpected browser status response: {browser_status}")
            export_request = urllib.request.Request(
                f"{base_url}/api/alerts/export.csv",
                headers={"X-UniThreat-Token": access_token})
            with urllib.request.urlopen(export_request, timeout=5.0) as export:
                export_content_type = export.headers.get("Content-Type", "")
                export.read(64)
            if not export_content_type.startswith("text/csv"):
                raise RuntimeError(
                    f"unexpected alert export content type: {export_content_type}")

            # A second launch must reopen the running app instead of starting a
            # competing server or producing a browser error page.
            second = subprocess.Popen(
                [str(args.executable)], cwd=str(root), env=environment,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                second.wait(timeout=30)
            except subprocess.TimeoutExpired:
                terminate_process_tree(second)
                raise RuntimeError("second launch did not exit")
            if second.returncode != 0:
                raise RuntimeError(
                    f"second launch failed with exit code {second.returncode}")

            started = request_json(
                f"{base_url}/api/app/start", method="POST",
                payload={"mode": "replay", "pcap": "data/demo/demo_traffic.pcap"},
                timeout=20.0, token=access_token)
            if not started.get("running"):
                raise RuntimeError(f"demo did not start: {started}")

            model = request_json(
                f"{base_url}/api/model", token=access_token)
            if not model.get("loaded"):
                raise RuntimeError(f"model did not load: {model}")

            request_json(f"{base_url}/api/app/shutdown",
                         method="POST", timeout=10.0, token=access_token)
            deadline = time.time() + 20.0
            while time.time() < deadline and not port_is_free(port):
                time.sleep(0.2)
            if not port_is_free(port):
                raise RuntimeError(f"port {port} was not released after shutdown")
        finally:
            if conflict is not None:
                conflict.close()
            if active_pid and process_image_matches(active_pid, args.executable):
                try:
                    os.kill(active_pid, signal.SIGTERM)
                except (OSError, ProcessLookupError):
                    pass
                wait_for_pid_exit(active_pid, args.executable)
            if second is not None:
                terminate_process_tree(second)
            if process is not None:
                terminate_process_tree(process)
            # Wait for the real application process to release the SQLite
            # alert database before the temporary directory is removed.
            if active_pid:
                wait_for_pid_exit(active_pid, args.executable)
            time.sleep(0.5)

        print(f"packaged smoke test passed on fallback port {port}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
