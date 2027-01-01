#!/usr/bin/env python3
"""Generate CycloneDX SBOMs for a provenra release.

Writes two CycloneDX 1.6 JSON files into the output directory:

* ``provenra-<version>.cdx.json`` — the Python distribution: ``provenra`` as the
  root component plus the dependency tree resolved from installing it with **all**
  extras (``provenra[all]``). The base package is stdlib-only, so without the
  extras this SBOM would be almost empty; the extra versions recorded are whatever
  the ``--env`` venv resolved at release time.
* ``provenra-dashboard-<version>.cdx.json`` — the Next.js dashboard's production
  npm dependencies (via ``@cyclonedx/cyclonedx-npm``, ``--omit dev``).

Run this with a Python that has ``cyclonedx-bom`` installed, kept in its **own**
venv so the tool itself is never listed as a component. Point ``--env`` at a
*separate* venv that has ``provenra[all]`` installed::

    python scripts/make_sbom.py --env <provenra-venv> --frontend frontend \
        --out sbom --version 1.2.3

It exits non-zero if either SBOM is missing an expected component, the provenra
root version does not match ``--version``, or venv bootstrap tooling leaked into
the component list — so a broken SBOM stops a release before anything is tagged.
The generated files are release artifacts and are not committed to the repo.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

# Pinned CycloneDX SBOM generator for npm (the built-in `npm sbom` command only
# exists from npm 10.10, so we don't rely on it).
CYCLONEDX_NPM = "@cyclonedx/cyclonedx-npm@4.0.2"
# Tooling that a venv always carries but which is not part of the shipped product.
BOOTSTRAP = {"pip", "setuptools", "wheel"}
# Extras we expect a full install to resolve (proves [all] pulled each layer in).
EXPECT_PY = ("psycopg", "openai", "anthropic", "tree-sitter-php")
# Dashboard packages that must appear (proves the npm tree was captured).
EXPECT_NPM = ("next", "react")


def _run(cmd, cwd=None):
    """Run *cmd*, returning stdout; raise with captured stderr on failure."""
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if proc.returncode != 0:
        sys.exit(f"make_sbom: command failed ({proc.returncode}): "
                 f"{' '.join(cmd)}\n{proc.stderr.strip()}")
    return proc.stdout


def _component_names(doc):
    names = {c.get("name") for c in doc.get("components", [])}
    root = doc.get("metadata", {}).get("component", {})
    if root.get("name"):
        names.add(root["name"])
    return names


def python_sbom(env_dir):
    """Build the Python SBOM from the provenra[all] venv at *env_dir*.

    cyclonedx-py runs under *this* interpreter (the tool venv). Its ``environment``
    output has no root component and includes venv bootstrap tooling, so we promote
    ``provenra`` to the SBOM's root component, drop pip/setuptools/wheel, and prune
    the dependency graph to match."""
    raw = _run([sys.executable, "-m", "cyclonedx_py", "environment",
                str(env_dir), "--of", "json"])
    doc = json.loads(raw)
    comps = doc.get("components", [])
    removed_refs = {c.get("bom-ref") for c in comps if c.get("name") in BOOTSTRAP}

    root = None
    kept = []
    for c in comps:
        if c.get("name") == "provenra":
            root = c
        elif c.get("name") in BOOTSTRAP:
            continue
        else:
            kept.append(c)
    if root is None:
        sys.exit("make_sbom: provenra not found in the environment SBOM "
                 "(is it installed in --env?)")

    root.setdefault("type", "application")
    root["purl"] = f"pkg:pypi/provenra@{root.get('version', '')}"
    doc.setdefault("metadata", {})["component"] = root
    doc["components"] = kept

    # Prune the dependency graph: drop bootstrap entries and references to them.
    deps = []
    for d in doc.get("dependencies", []):
        if d.get("ref") in removed_refs:
            continue
        if "dependsOn" in d:
            d["dependsOn"] = [r for r in d["dependsOn"] if r not in removed_refs]
        deps.append(d)
    doc["dependencies"] = deps
    return doc, root


def npm_sbom(frontend_dir, out_path, version):
    """Build the dashboard SBOM (production deps only) with cyclonedx-npm.

    Reads package-lock.json only (``--package-lock-only``), so it does not need an
    installed node_modules tree. The npm package's own name/version
    (``sbvf-frontend 0.1.0``) is not the release identity, so we rewrite the root
    component to ``provenra-dashboard`` at the release version (leaving its bom-ref
    so the dependency graph still resolves, and dropping the purl since the app is
    not published to npm), then write the file back."""
    npx = shutil.which("npx") or shutil.which("npx.cmd")
    if not npx:
        sys.exit("make_sbom: npx not found on PATH")
    _run([npx, "--yes", CYCLONEDX_NPM, "--omit", "dev", "--package-lock-only",
          "--output-format", "JSON", "--output-file", str(out_path)],
         cwd=str(frontend_dir))
    doc = json.loads(out_path.read_text(encoding="utf-8"))
    root = doc.setdefault("metadata", {}).setdefault("component", {})
    root["name"] = "provenra-dashboard"
    root["version"] = version
    root.pop("purl", None)
    out_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return doc


def main():
    ap = argparse.ArgumentParser(description="Generate release SBOMs (CycloneDX).")
    ap.add_argument("--env", required=True,
                    help="venv directory with provenra[all] installed")
    ap.add_argument("--frontend", required=True, help="the Next.js app directory")
    ap.add_argument("--out", required=True, help="output directory for the SBOMs")
    ap.add_argument("--version", required=True, help="the release version (X.Y.Z)")
    args = ap.parse_args()

    # Resolve to absolute: npm_sbom runs cyclonedx-npm with cwd=frontend, so a
    # relative --out would otherwise land under frontend/.
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)

    py_doc, root = python_sbom(args.env)
    if root.get("version") != args.version:
        sys.exit(f"make_sbom: provenra version {root.get('version')!r} "
                 f"!= --version {args.version!r}")
    leaked = BOOTSTRAP & {c.get("name") for c in py_doc.get("components", [])}
    if leaked:
        sys.exit(f"make_sbom: venv bootstrap leaked into the SBOM: {sorted(leaked)}")
    missing = [n for n in EXPECT_PY if n not in _component_names(py_doc)]
    if missing:
        sys.exit(f"make_sbom: python SBOM missing expected components: {missing}")
    py_path = out / f"provenra-{args.version}.cdx.json"
    py_path.write_text(json.dumps(py_doc, indent=2), encoding="utf-8")

    npm_path = out / f"provenra-dashboard-{args.version}.cdx.json"
    npm_doc = npm_sbom(Path(args.frontend), npm_path, args.version)
    if npm_doc.get("metadata", {}).get("component", {}).get("version") != args.version:
        sys.exit("make_sbom: dashboard SBOM version was not set correctly")
    missing = [n for n in EXPECT_NPM if n not in _component_names(npm_doc)]
    if missing:
        sys.exit(f"make_sbom: dashboard SBOM missing expected components: {missing}")

    print(f"wrote {py_path} ({len(py_doc.get('components', []))} components)")
    print(f"wrote {npm_path} ({len(npm_doc.get('components', []))} components)")


if __name__ == "__main__":
    main()
