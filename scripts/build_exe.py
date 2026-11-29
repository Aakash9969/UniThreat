#!/usr/bin/env python
"""Build the single-file Windows app: dist/UniThreat.exe."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

HIDDEN = [
    "uvicorn.protocols.http.httptools_impl",
    "uvicorn.protocols.websockets.websockets_impl",
    "xgboost", "xgboost.sklearn",
    "sklearn.ensemble", "sklearn.tree", "sklearn.impute",
    "scapy.all", "scapy.layers.inet", "scapy.utils", "certifi",
]


def main() -> int:
    sep = os.pathsep
    data = [
        (ROOT / "config.yaml", "."),
        (ROOT / "models" / "latest_model.joblib", "models"),
        (ROOT / "data" / "demo" / "demo_traffic.pcap", "data/demo"),
    ]
    for source, _ in data:
        if not source.is_file():
            print(f"missing bundle input: {source}", file=sys.stderr)
            return 1

    cmd = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
           "--onefile", "--windowed", "--name", "UniThreat",
           "--distpath", str(ROOT / "dist"),
           "--workpath", str(ROOT / "build"),
           "--specpath", str(ROOT)]
    for source, target in data:
        cmd += ["--add-data", f"{source}{sep}{target}"]
    for module in HIDDEN:
        cmd += ["--hidden-import", module]
    # joblib loads the XGBClassifier dynamically; its DLL must be bundled too
    cmd += ["--collect-binaries", "xgboost", "--collect-data", "xgboost",
            "--collect-data", "certifi"]
    cmd.append(str(ROOT / "scripts" / "unithreat_app.py"))

    result = subprocess.run(cmd, cwd=ROOT)
    if result.returncode:
        return result.returncode
    exe = ROOT / "dist" / "UniThreat.exe"
    print(f"built {exe} ({exe.stat().st_size / 1_048_576:.1f} MB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
