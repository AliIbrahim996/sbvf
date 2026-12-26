#!/usr/bin/env bash
# Build the deployable Provenra site into _site/.
#
# This is the single source of truth for the Pages build: CI (pages.yml) and a
# local preview run the very same script, so what you see locally is what ships.
# It:
#   1. copies the static site (site/) into _site/
#   2. bundles the stdlib-only static scanner as _site/demo/sbvf.zip
#   3. vendors a pinned, SHA256-verified Pyodide core runtime into _site/vendor/
#      (so the live demo fetches WebAssembly from our own origin — never a CDN)
#
# Nothing here is committed: _site/, site/demo/sbvf.zip and site/vendor/ are all
# generated and git-ignored.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/_site"
PYODIDE_VER="0.27.7"                                                     # embeds CPython 3.12
PYODIDE_SHA256="9bc8f127db6c590b191b9aee754022cb41b1a36c7bac233776c11c5ecb541be8"
PYODIDE_URL="https://github.com/pyodide/pyodide/releases/download/${PYODIDE_VER}/pyodide-core-${PYODIDE_VER}.tar.bz2"

PY="${PYTHON:-python3}"

echo "==> staging site/ -> _site/"
rm -rf "$OUT"
mkdir -p "$OUT"
cp -R "$ROOT/site/." "$OUT/"
rm -f "$OUT/demo/sbvf.zip"            # never ship a stale local zip

echo "==> bundling the static engine -> _site/demo/sbvf.zip"
"$PY" "$ROOT/scripts/zip_engine.py" "$OUT/demo/sbvf.zip"

# Refresh the public advisory board's snapshot at DEPLOY time so the page itself
# never calls an external host. A failure (offline / rate-limited) is non-fatal:
# the committed site/data/advisories.json was already staged and is kept as-is.
echo "==> refreshing advisory snapshot -> _site/data/advisories.json"
if "$PY" "$ROOT/scripts/fetch_advisories.py" "$OUT/data/advisories.json"; then
  :
else
  echo "    (advisory fetch failed; keeping the committed snapshot)"
  echo "::warning::advisory fetch failed; serving the committed site/data/advisories.json snapshot"
fi

echo "==> vendoring Pyodide ${PYODIDE_VER} (pinned + verified)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
curl -fsSL -o "$TMP/core.tar.bz2" "$PYODIDE_URL"
echo "${PYODIDE_SHA256}  ${TMP}/core.tar.bz2" | sha256sum -c -
mkdir -p "$OUT/vendor"
tar xjf "$TMP/core.tar.bz2" -C "$OUT/vendor"     # -> _site/vendor/pyodide/...

echo "==> built $OUT"
ls -la "$OUT/vendor/pyodide" | head
