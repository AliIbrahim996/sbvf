#!/usr/bin/env python3
"""Bundle the pure-Python static scanner (``sbvf/``) into a single zip for the
in-browser (Pyodide) live demo.

The zip is deterministic: entries are sorted and every timestamp is pinned, so an
unchanged tree always produces byte-identical output (stable caching, clean diffs
in CI logs). Tests, caches and compiled files are excluded — only what the static
``scan_path`` entry point needs to import ships to the browser.

Usage: ``python scripts/zip_engine.py <output.zip>``
"""
from __future__ import annotations

import os
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXCLUDE_DIRS = {"__pycache__", "tests"}


def collect() -> list[tuple[str, str]]:
    files: list[tuple[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(os.path.join(ROOT, "sbvf")):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIRS]
        for name in filenames:
            if name.endswith((".pyc", ".pyo")):
                continue
            full = os.path.join(dirpath, name)
            arc = os.path.relpath(full, ROOT).replace(os.sep, "/")
            files.append((full, arc))
    files.sort(key=lambda t: t[1])
    return files


def main(out: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    files = collect()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for full, arc in files:
            info = zipfile.ZipInfo(arc, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            with open(full, "rb") as fh:
                zf.writestr(info, fh.read())
    print(f"wrote {out} ({os.path.getsize(out)} bytes, {len(files)} files)")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: python scripts/zip_engine.py <output.zip>", file=sys.stderr)
        raise SystemExit(2)
    main(sys.argv[1])
