#!/usr/bin/env python
"""Build the UniThreat portable EXE and the real Windows installer.

The portable EXE remains available for advanced users. The installer is the
recommended download: it creates Start-menu and optional desktop shortcuts,
registers an uninstaller, and launches an onedir build that starts quickly.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src import __version__

DIST = ROOT / "dist"
BUILD = ROOT / "build"
PACKAGING = ROOT / "packaging"
ICON = PACKAGING / "unithreat.ico"

HIDDEN_IMPORTS = [
    "uvicorn.protocols.http.httptools_impl",
    "uvicorn.protocols.websockets.websockets_impl",
    "xgboost", "xgboost.sklearn",
    "sklearn.ensemble", "sklearn.tree", "sklearn.impute",
    "scapy.all", "scapy.layers.inet", "scapy.utils", "certifi",
]


def _bundle_data() -> list[tuple[Path, str]]:
    return [
        (ROOT / "config.yaml", "."),
        (ROOT / "models" / "latest_model.joblib", "models"),
        (ROOT / "data" / "demo" / "demo_traffic.pcap", "data/demo"),
        (ROOT / "src" / "server" / "static", "src/server/static"),
    ]


def _version_parts() -> tuple[int, int, int, int]:
    values = [int(part) for part in __version__.split(".")[:3]]
    while len(values) < 3:
        values.append(0)
    return values[0], values[1], values[2], 0


def _write_version_file() -> Path:
    major, minor, patch, build = _version_parts()
    path = BUILD / "version_info.txt"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "VSVersionInfo(\n"
        "  ffi=FixedFileInfo(\n"
        f"    filevers=({major}, {minor}, {patch}, {build}),\n"
        f"    prodvers=({major}, {minor}, {patch}, {build}),\n"
        "    mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0,\n"
        f"    date=(0, 0)\n"
        "  ),\n"
        "  kids=[\n"
        "    StringFileInfo([\n"
        "      StringTable('040904B0', [\n"
        "        StringStruct('CompanyName', 'Aakash9969'),\n"
        "        StringStruct('FileDescription', 'UniThreat Network Sensor'),\n"
        "        StringStruct('FileVersion', '" + __version__ + "'),\n"
        "        StringStruct('InternalName', 'UniThreat'),\n"
        "        StringStruct('LegalCopyright', 'Copyright (c) 2026 Aakash9969'),\n"
        "        StringStruct('OriginalFilename', 'UniThreat.exe'),\n"
        "        StringStruct('ProductName', 'UniThreat'),\n"
        "        StringStruct('ProductVersion', '" + __version__ + "'),\n"
        "      ])\n"
        "    ]),\n"
        "    VarFileInfo([VarStruct('Translation', [1033, 1200])])\n"
        "  ]\n"
        ")\n",
        encoding="utf-8",
    )
    return path


def _validate_inputs() -> None:
    missing = [str(source) for source, _ in _bundle_data() if not source.exists()]
    if not ICON.is_file():
        missing.append(str(ICON))
    if missing:
        raise SystemExit("Missing build inputs:\n  " + "\n  ".join(missing))


def _pyinstaller_command(mode: str, version_file: Path) -> list[str]:
    separator = os.pathsep
    command = [
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
        "--windowed", "--name", "UniThreat",
        "--icon", str(ICON),
        "--version-file", str(version_file),
    ]
    if mode == "portable":
        command += [
            "--onefile", "--distpath", str(DIST),
            "--workpath", str(BUILD / "pyinstaller-portable"),
            "--specpath", str(BUILD / "spec"),
        ]
    else:
        command += [
            "--onedir", "--distpath", str(BUILD / "app"),
            "--workpath", str(BUILD / "pyinstaller-onedir"),
            "--specpath", str(BUILD / "spec"),
        ]
    for source, target in _bundle_data():
        command += ["--add-data", f"{source}{separator}{target}"]
    for module in HIDDEN_IMPORTS:
        command += ["--hidden-import", module]
    command += [
        "--collect-binaries", "xgboost", "--collect-data", "xgboost",
        "--collect-data", "certifi",
        str(ROOT / "scripts" / "unithreat_app.py"),
    ]
    return command


def build_portable() -> Path:
    version_file = _write_version_file()
    command = _pyinstaller_command("portable", version_file)
    result = subprocess.run(command, cwd=ROOT)
    if result.returncode:
        raise SystemExit(result.returncode)
    executable = DIST / "UniThreat.exe"
    print(f"built {executable} ({executable.stat().st_size / 1_048_576:.1f} MB)")
    return executable


def build_onedir() -> Path:
    version_file = _write_version_file()
    command = _pyinstaller_command("onedir", version_file)
    result = subprocess.run(command, cwd=ROOT)
    if result.returncode:
        raise SystemExit(result.returncode)
    executable = BUILD / "app" / "UniThreat" / "UniThreat.exe"
    if not executable.is_file():
        raise SystemExit(f"PyInstaller did not create {executable}")
    print(f"built {executable}")
    return executable


def find_iscc() -> str | None:
    candidates = [
        os.environ.get("ISCC_PATH"),
        shutil.which("ISCC"),
        shutil.which("iscc"),
        r"C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
        r"C:\Program Files\Inno Setup 6\ISCC.exe",
        r"C:\Program Files (x86)\Inno Setup 7\ISCC.exe",
        r"C:\Program Files\Inno Setup 7\ISCC.exe",
        str(Path(os.environ.get("LOCALAPPDATA", "")) /
            "Programs" / "Inno Setup 6" / "ISCC.exe"),
    ]
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return candidate
    return None


def build_installer() -> Path:
    iscc = find_iscc()
    if iscc is None:
        raise SystemExit(
            "Inno Setup 6 was not found. Install it from "
            "https://jrsoftware.org/isdl.php or set ISCC_PATH.")
    script = PACKAGING / "UniThreat.iss"
    result = subprocess.run(
        [iscc, f"/DAppVersion={__version__}", str(script)], cwd=ROOT)
    if result.returncode:
        raise SystemExit(result.returncode)
    installer = DIST / f"UniThreat-Setup-v{__version__}.exe"
    if not installer.is_file():
        raise SystemExit(f"Inno Setup did not create {installer}")
    print(f"built {installer} ({installer.stat().st_size / 1_048_576:.1f} MB)")
    return installer


def release_artifact_paths() -> list[Path]:
    """Return the complete public artifact set for the current version."""
    return [
        DIST / "UniThreat.exe",
        DIST / f"UniThreat-Setup-v{__version__}.exe",
    ]


def write_checksums(paths: list[Path], include_release_paths: bool = True) -> None:
    """Write one manifest covering every release artifact that exists."""
    candidates: list[Path] = []
    seen: set[str] = set()
    release_paths = release_artifact_paths() if include_release_paths else []
    for path in release_paths + list(paths):
        key = path.name.lower()
        if key in seen:
            continue
        seen.add(key)
        candidates.append(path)
    lines = []
    for path in candidates:
        if not path.is_file():
            continue
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        lines.append(f"{digest.hexdigest()}  {path.name}")
    (DIST / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--portable", action="store_true",
                        help="build only the portable UniThreat.exe")
    parser.add_argument("--installer", action="store_true",
                        help="build only the Windows Setup installer")
    parser.add_argument("--all", action="store_true",
                        help="build both distributions (default)")
    args = parser.parse_args()
    build_all = args.all or not (args.portable or args.installer)

    DIST.mkdir(parents=True, exist_ok=True)
    _validate_inputs()
    outputs: list[Path] = []
    if build_all or args.portable:
        outputs.append(build_portable())
    if build_all or args.installer:
        build_onedir()
        outputs.append(build_installer())
    write_checksums(outputs)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
