#!/usr/bin/env python
"""Build the portable Windows executable: dist/UniThreat.exe.

Kept as a small compatibility entry point. The full Windows build pipeline is
implemented in scripts/build_windows.py.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from build_windows import build_portable, write_checksums  # noqa: E402


if __name__ == "__main__":
    executable = build_portable()
    write_checksums([executable], include_release_paths=False)
    raise SystemExit(0)
