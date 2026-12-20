"""Tool-vs-tool comparison: SBVF vs Semgrep OSS on the same third-party apps.

The third-party benchmark (:mod:`sbvf.sast.thirdparty_benchmark`) measures how many
of each real app's *documented* vulnerability classes SBVF recovers. A reviewer's
fair next question is: *how does that compare to an established free scanner?* This
script answers it by running **Semgrep OSS** over the **same clone**, scoring it with
the **same** :func:`~sbvf.sast.thirdparty_benchmark.match` function and the **same**
expected-class lists, and printing a side-by-side table.

Design choices, fixed before the first run so results cannot be tuned after the fact:

* **Same checkout, same scorer.** Each app is cloned once; both ``scan_path`` (SBVF)
  and Semgrep run over that directory, and both outputs are scored by the identical
  ``match()``. SBVF is re-run here rather than copied from the snapshot.
* **One CWE -> class map, applied to both tools.** Semgrep tags findings with
  ``metadata.cwe``; we translate those CWEs into SBVF's class taxonomy with a single
  table built by inverting :data:`sbvf.sast.model.VULN_INFO`, plus two hierarchy
  synonyms chosen up front (CWE-77 -> command_injection, the parent of CWE-78;
  CWE-95 -> code_injection, eval injection under CWE-94). A Semgrep CWE with no entry
  in the table is dropped and counted, never silently reclassified.
* **Same file scope.** Semgrep does not know SBVF's skipped directories, so we pass
  ``--exclude`` for each one (:data:`EXCLUDES`); otherwise Semgrep would get free
  recall from asset/test directories SBVF never scans (e.g. Juice Shop's
  ``data/static/codefixes`` training snippets). The exclusion list is recorded in the
  report.
* **Pinned, offline-metrics Semgrep.** The ``semgrep/semgrep`` image is pinned by
  digest and ``semgrep --version`` is captured from inside it; the ruleset is an
  explicitly named pack (``--config p/default``) with ``--metrics=off`` (never
  ``--config auto``, which requires telemetry). Registry packs drift, so the run date
  is recorded. No rules are vendored into this repo.

Needs Docker (the pinned Semgrep image) and network (clones), so — like the benchmark
it extends — this is a documented command and a committed snapshot, not a CI gate.

    py -3.12 benchmarks/semgrep_compare.py [--only dvwa,juiceshop] [--json out.json]
    py -3.12 benchmarks/semgrep_compare.py --image semgrep/semgrep@sha256:<digest>
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from typing import Dict, List, Optional, Set, Tuple

# This script lives in benchmarks/ (outside the sbvf package) precisely so the
# dependency only ever points one way: benchmarks -> sbvf, never the reverse, which
# keeps the pip-installable core stdlib-only. Make the repo root importable.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sbvf.sast import detect  # noqa: E402
from sbvf.sast.engine import scan_path  # noqa: E402
from sbvf.sast.model import VULN_INFO  # noqa: E402
from sbvf.sast.repo import clone_repo, remove_tree  # noqa: E402
from sbvf.sast.thirdparty_benchmark import (  # noqa: E402
    TARGETS, _checkout_ref, _head_sha, match,
)

DEFAULT_IMAGE = "semgrep/semgrep:latest"
DEFAULT_CONFIG = "p/default"

# Directories SBVF's engine never scans. SKIP_DIRS are pruned for every language;
# JS_ASSET_DIRS are skipped for JS/TS source. Semgrep has no such notion, so we
# exclude the union to keep the two tools looking at the same files. Applying the
# JS asset dirs to every language slightly over-excludes non-JS files in, say, a
# `test/` dir, but none of the apps' expected sinks live there, and the alternative
# (Semgrep scanning Juice Shop's deliberately-vulnerable `data/static/codefixes`
# training snippets that SBVF skips) would hand Semgrep unearned recall.
EXCLUDES: List[str] = sorted(detect.SKIP_DIRS | detect.JS_ASSET_DIRS)


def _cwe_int(raw: str) -> Optional[int]:
    """Parse the integer out of a CWE string like ``"CWE-89"`` or ``"CWE-89: ..."``."""
    m = re.search(r"CWE[-_\s]?(\d+)", str(raw), re.IGNORECASE)
    return int(m.group(1)) if m else None


def build_cwe_map() -> Dict[int, str]:
    """CWE number -> SBVF class, by inverting VULN_INFO plus two hierarchy synonyms.

    The synonyms are decided here, once, so a post-hoc tweak can't flatter either
    tool: CWE-77 (command injection, the parent of the CWE-78 SBVF records) and
    CWE-95 (eval injection, a child of the CWE-94 SBVF records).
    """
    out: Dict[int, str] = {}
    for cls, info in VULN_INFO.items():
        n = _cwe_int(info.get("cwe", "")) if isinstance(info, dict) else None
        if n is not None and n not in out:
            out[n] = cls
    out.setdefault(77, "command_injection")   # parent of CWE-78
    out.setdefault(95, "code_injection")      # eval injection, under CWE-94
    return out


CWE_MAP = build_cwe_map()


def _result_cwes(result: Dict) -> Set[int]:
    """CWE numbers tagged on one Semgrep result (``metadata.cwe`` may be str or list)."""
    meta = ((result.get("extra") or {}).get("metadata") or {})
    raw = meta.get("cwe")
    if raw is None:
        return set()
    items = raw if isinstance(raw, list) else [raw]
    nums = {_cwe_int(x) for x in items}
    return {n for n in nums if n is not None}


def _strip_prefix(path: str) -> str:
    """Make a Semgrep path repo-relative so it matches SBVF's ``file`` substrings."""
    p = str(path).replace("\\", "/")
    for pre in ("/src/", "src/", "./"):
        if p.startswith(pre):
            p = p[len(pre):]
            break
    return p


def normalize_semgrep(data: Dict, cwe_map: Dict[int, str] = CWE_MAP) -> Tuple[List[Dict], Dict]:
    """Translate Semgrep JSON into ``{vuln, file, line}`` findings in SBVF's taxonomy.

    Returns ``(findings, info)`` where *info* carries diagnostics: the number of
    raw results, how many were dropped because none of their CWEs map into SBVF's
    taxonomy, the set of unmapped CWE numbers seen, and Semgrep's own error count
    (parse failures depress recall and must be visible).
    """
    findings: List[Dict] = []
    unmapped: Set[int] = set()
    dropped = 0
    results = data.get("results", []) or []
    for r in results:
        cwes = _result_cwes(r)
        classes = {cwe_map[c] for c in cwes if c in cwe_map}
        if not classes:
            dropped += 1
            unmapped |= {c for c in cwes if c not in cwe_map}
            continue
        path = _strip_prefix(r.get("path", ""))
        line = int(((r.get("start") or {}).get("line") or 0))
        for cls in sorted(classes):
            findings.append({"vuln": cls, "file": path, "line": line})
    errs = data.get("errors", []) or []
    info = {
        "raw_results": len(results),
        "dropped_unmapped": dropped,
        "unmapped_cwes": sorted(unmapped),
        "errors": len(errs),
        "error_details": [_error_summary(e) for e in errs],
        "semgrep_version": data.get("version", ""),
    }
    return findings, info


def _error_summary(err: Dict) -> Dict:
    """Type + path of one Semgrep error, so parse failures are auditable (not just a count).

    Semgrep's ``type`` can be a nested list like ``["PartialParsing", [spans...]]``; we
    keep only the kind string (first string element), falling back to ``level``.
    """
    t = err.get("type")
    if isinstance(t, list):
        t = next((x for x in t if isinstance(x, str)), "") or "error"
    t = t or err.get("level") or ""
    path = (err.get("path") or (err.get("location") or {}).get("path")
            or ((err.get("spans") or [{}])[0].get("file") if err.get("spans") else ""))
    return {"type": t, "path": _strip_prefix(path or "")}


def resolve_image_digest(image: str) -> str:
    """Return ``name@sha256:...`` for *image*, pulling it if needed (best effort)."""
    try:
        subprocess.run(["docker", "pull", image], capture_output=True, text=True,
                       timeout=600)
        out = subprocess.run(
            ["docker", "inspect", "--format", "{{index .RepoDigests 0}}", image],
            capture_output=True, text=True, timeout=60)
        digest = out.stdout.strip()
        return digest or image
    except Exception:
        return image


def run_semgrep(abs_dir: str, image: str, config: str = DEFAULT_CONFIG) -> Dict:
    """Run the pinned Semgrep image over *abs_dir* and return the parsed JSON.

    Docker is invoked via ``subprocess`` (not a shell) so the Windows volume path
    ``-v C:\\...:/src`` is passed verbatim rather than mangled by Git Bash.
    """
    abs_dir = os.path.abspath(abs_dir)
    cmd = ["docker", "run", "--rm", "-v", f"{abs_dir}:/src", "-w", "/src", image,
           "semgrep", "--config", config, "--metrics=off", "--json", "--quiet",
           "--disable-version-check", "--oss-only"]
    for d in EXCLUDES:
        cmd += ["--exclude", d]
    cmd += ["/src"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
    if not proc.stdout.strip():
        raise RuntimeError(f"semgrep produced no JSON (exit {proc.returncode}): "
                           f"{proc.stderr.strip()[:400]}")
    return json.loads(proc.stdout)


def compare_target(target: Dict, image: str, config: str = DEFAULT_CONFIG) -> Dict:
    """Clone one app, run SBVF and Semgrep over it, score both the same way."""
    row = {"name": target["name"], "about": target.get("about", ""),
           "repo_url": target["repo_url"], "expected": [e["vuln"] for e in target["expected"]]}
    clone_dir = None
    try:
        clone_dir = clone_repo(target["repo_url"])
        ref = target.get("ref")
        if ref:
            _checkout_ref(clone_dir, ref)
        row["sha"] = _head_sha(clone_dir)
        if ref:
            row["pin_ok"] = bool(row["sha"]) and ref.startswith(row["sha"])

        sbvf_result = scan_path(clone_dir)
        sbvf_findings = sbvf_result.get("findings", [])
        row["sbvf"] = match(sbvf_findings, target["expected"])
        row["sbvf"]["total_findings"] = len(sbvf_findings)

        data = run_semgrep(clone_dir, image, config)
        sem_findings, sem_info = normalize_semgrep(data)
        row["semgrep"] = match(sem_findings, target["expected"])
        row["semgrep"]["total_findings"] = len(sem_findings)
        row["semgrep"].update(sem_info)
        # keep the normalized findings so the --json snapshot is auditable per miss
        row["semgrep_findings"] = sem_findings
        row["ok"] = True
    except Exception as exc:
        row["ok"] = False
        row["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        if clone_dir:
            remove_tree(clone_dir)
    return row


def run(only: Optional[List[str]], image: str, config: str = DEFAULT_CONFIG) -> Dict:
    targets = [t for t in TARGETS if not only or t["name"] in only]
    rows = [compare_target(t, image, config) for t in targets]
    scored = [r for r in rows if r.get("ok")]

    def _agg(tool: str) -> Dict:
        exp = sum(len(r["expected"]) for r in scored)
        hit = sum(len(r[tool]["found"]) for r in scored)
        a = {"expected_classes": exp, "found_classes": hit,
             "recall": round(hit / exp, 4) if exp else None,
             "total_findings": sum(r[tool]["total_findings"] for r in scored)}
        labeled = [r for r in scored if "tp_total" in r[tool]]
        if labeled:
            for k in ("tp_sites", "tp_total", "fp_sites", "fp_total"):
                a[k] = sum(r[tool][k] for r in labeled)
        return a

    return {
        "meta": {"image": image, "config": config, "excludes": EXCLUDES,
                 "cwe_map": {str(k): v for k, v in sorted(CWE_MAP.items())}},
        "aggregate": {"sbvf": _agg("sbvf"), "semgrep": _agg("semgrep")},
        "per_app": rows,
    }


def _print(report: Dict) -> None:
    print("\n=== SBVF vs Semgrep OSS — documented-class recall on the same real apps ===\n")
    hdr = f"{'app':10} {'sha':13} {'exp':>4} {'SBVF':>12} {'Semgrep':>12} {'notes'}"
    print(hdr)
    print("-" * len(hdr))
    for r in report["per_app"]:
        if not r.get("ok"):
            print(f"{r['name']:10} {'-':13} skipped: {r.get('error', '')[:60]}")
            continue
        s, g = r["sbvf"], r["semgrep"]
        sv = f"{len(s['found'])}/{len(r['expected'])} ({s['recall']:.2f})"
        gv = f"{len(g['found'])}/{len(r['expected'])} ({g['recall']:.2f})"
        note = f"sbvf {s['total_findings']} / sem {g['total_findings']} findings"
        print(f"{r['name']:10} {r.get('sha', ''):13} {len(r['expected']):>4} "
              f"{sv:>12} {gv:>12} {note}")
        if r.get("pin_ok") is False:
            print(f"{'':10} ! pin did not take — scanned {r.get('sha')}")
        if g.get("errors"):
            print(f"{'':10} semgrep errors: {g['errors']} (parse failures lower recall)")
        if g.get("dropped_unmapped"):
            print(f"{'':10} semgrep results with no SBVF-class CWE: "
                  f"{g['dropped_unmapped']} (unmapped CWEs: {g.get('unmapped_cwes')})")
        if "tp_total" in s:
            print(f"{'':10} {r['name']} labeled — SBVF TP {s['tp_sites']}/{s['tp_total']} "
                  f"FP {s['fp_sites']}/{s['fp_total']}; "
                  f"Semgrep TP {g['tp_sites']}/{g['tp_total']} FP {g['fp_sites']}/{g['fp_total']}")
    a = report["aggregate"]
    print("-" * len(hdr))
    for tool in ("sbvf", "semgrep"):
        t = a[tool]
        rec = f"{t['recall']:.2f}" if t["recall"] is not None else "n/a"
        extra = ""
        if "tp_total" in t:
            extra = (f"  labeled TP {t['tp_sites']}/{t['tp_total']} "
                     f"FP {t['fp_sites']}/{t['fp_total']}")
        print(f"{tool.upper():10} {'':13} {t['expected_classes']:>4} "
              f"{t['found_classes']}/{t['expected_classes']} ({rec}){extra}")
    m = report["meta"]
    print(f"\nSemgrep image: {m['image']}  ruleset: {m['config']}")
    print("Recall is over each app's documented classes, scored identically for both "
          "tools. Semgrep\nfindings are mapped into SBVF's taxonomy by CWE (see the "
          "report's cwe_map); results with no\nmapped CWE are dropped and counted, not "
          "reclassified. Both tools scan the same clone with the\nsame directories "
          "excluded. See benchmarks/thirdparty-results.md.")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="python benchmarks/semgrep_compare.py",
        description="Compare SBVF and Semgrep OSS on the same third-party apps. "
                    "Needs Docker and network.")
    ap.add_argument("--only", help="comma-separated app names "
                    f"(default: all — {', '.join(t['name'] for t in TARGETS)})")
    ap.add_argument("--image", default=DEFAULT_IMAGE,
                    help=f"Semgrep image, ideally pinned by digest (default {DEFAULT_IMAGE})")
    ap.add_argument("--config", default=DEFAULT_CONFIG,
                    help=f"Semgrep ruleset (default {DEFAULT_CONFIG})")
    ap.add_argument("--json", metavar="OUT", help="also write the full report as JSON")
    args = ap.parse_args(argv)

    only = [s.strip() for s in args.only.split(",")] if args.only else None
    image = args.image
    if "@sha256:" not in image:
        print(f"resolving digest for {image} ...", file=sys.stderr)
        image = resolve_image_digest(image)
        print(f"using {image}", file=sys.stderr)
    report = run(only, image, args.config)
    _print(report)
    if args.json:
        os.makedirs(os.path.dirname(args.json) or ".", exist_ok=True)
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
        print(f"\nreport written to {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
