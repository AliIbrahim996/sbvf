"""Third-party SAST benchmark: scan known-vulnerable *external* apps.

The in-repo benchmark (:mod:`sbvf.sast.benchmark`) is self-graded — it scores the
analyzer against samples this project wrote and labelled. A buyer will not accept
that as proof. This harness instead scans **real, third-party vulnerable apps** at
a pinned commit and reports how many of their *documented* vulnerability classes
SBVF recovers.

What it measures, honestly:
  * **documented-class recall** — of the vulnerability classes a given app is known
    to contain, how many SBVF reports at least one finding for;
  * **true/false positives on self-labeling apps** — DVWA and Juice Shop mark their
    own vulnerable code (DVWA ships a fixed ``impossible.php`` beside each vulnerable
    ``low/medium/high.php``; Juice Shop annotates vulnerable lines with
    ``vuln-code-snippet``). For those apps we count true positives on the files the
    app marks vulnerable and false positives on its fixed versions — the reviewer's
    "TP on the vulnerable commit, FP on the fixed commit" ask, on a third party;
  * **total findings** — a rough noise signal.

It does **not** claim precision on the unlabelled apps (DVNA/DSVW): their code is
not exhaustively labelled, so a finding with no matching documented class may be a
real, undocumented bug rather than a false positive. Full precision needs manual
triage.

Each app is shallow-cloned (reusing :func:`sbvf.sast.repo.clone_repo`), scanned
with :func:`sbvf.sast.engine.scan_path`, then deleted. Cloning needs network, so
this is a documented command and a committed results snapshot — not a CI gate.

    py -3.12 -m sbvf.sast.thirdparty_benchmark [--only dvna,dsvw] [--json out.json]
"""
from __future__ import annotations

import argparse
import json
import subprocess
from typing import Dict, List, Optional

from .engine import scan_path
from .repo import clone_repo, remove_tree

# Documented vulnerability classes per app. Keys are model.VULN_INFO classes. An
# optional file_hint narrows a class to findings whose path contains the substring.
# Sources: each app's own documentation and the SBVF scan write-ups.
TARGETS: List[Dict] = [
    {
        "name": "dvna",
        "repo_url": "https://github.com/appsecco/dvna",
        "ref": "9ba473add536f66ac9007966acb2a775dd31277a",   # pinned for reproducibility
        "about": "Damn Vulnerable NodeJS Application (Express + EJS)",
        # DVNA's documented OWASP-mapped flaws that SBVF's static classes cover.
        "expected": [
            {"vuln": "sqli"},
            {"vuln": "command_injection"},
            {"vuln": "code_injection"},            # math.js eval / node-serialize RCE
            {"vuln": "open_redirect"},
            {"vuln": "xss"},                       # EJS <%- %> unescaped output
        ],
    },
    {
        "name": "dsvw",
        "repo_url": "https://github.com/stamparm/DSVW",
        "ref": "9ca3c9acf3defa0a6148d40e5f5cebeb5dcbb908",   # pinned for reproducibility
        "about": "Damn Small Vulnerable Web (single-file Python app)",
        "expected": [
            {"vuln": "sqli"},
            {"vuln": "command_injection"},
            {"vuln": "code_injection"},
            {"vuln": "path_traversal"},
            {"vuln": "xss"},
            {"vuln": "open_redirect"},
        ],
    },
    {
        "name": "dvwa",
        "repo_url": "https://github.com/digininja/DVWA",
        # Pinned so the committed snapshot is reproducible; DVWA moves faster than
        # DVNA/DSVW. benchmark_target records the resolved HEAD sha regardless.
        "ref": "5c41a21910ff71d9aabfa356193c2fb9af035661",
        "about": "Damn Vulnerable Web Application (PHP) — per-module low/medium/high "
                 "vs the fixed 'impossible' version",
        # DVWA labels its own code: vulnerabilities/<module>/source/{low,medium,high}.php
        # are the vulnerable versions; impossible.php is the fixed one. All five
        # documented classes are scored — a class SBVF cannot find on DVWA is a miss,
        # whatever the cause. Three modules put the sink in the leveled source file
        # itself (shell_exec, mysqli_query, header("location:" ...)), so they are
        # scored per level for a true/false-positive count. The other two (file
        # inclusion, reflected XSS) put the sink in the module's index.php — fi
        # index.php does `include($file)` and xss_r index.php echoes `{$html}` via
        # dvwaHtmlEcho() — while the leveled fragment only assigns the tainted value;
        # SBVF's per-file taint does not bridge the two, so it reports neither. Those
        # are scored as module-wide class recall (found if a finding of that class
        # appears anywhere in the module), which here means missed. The cross-file
        # limitation and the absent PHP open-redirect sink are recorded as follow-ups
        # in benchmarks/thirdparty-results.md.
        "expected": [
            {"vuln": "command_injection",
             "vuln_paths": ["vulnerabilities/exec/source/low.php",
                            "vulnerabilities/exec/source/medium.php",
                            "vulnerabilities/exec/source/high.php"],
             "fixed_paths": ["vulnerabilities/exec/source/impossible.php"]},
            {"vuln": "sqli",
             "vuln_paths": ["vulnerabilities/sqli/source/low.php",
                            "vulnerabilities/sqli/source/medium.php",
                            "vulnerabilities/sqli/source/high.php",
                            "vulnerabilities/sqli_blind/source/low.php",
                            "vulnerabilities/sqli_blind/source/medium.php",
                            "vulnerabilities/sqli_blind/source/high.php"],
             "fixed_paths": ["vulnerabilities/sqli/source/impossible.php",
                             "vulnerabilities/sqli_blind/source/impossible.php"]},
            {"vuln": "open_redirect",
             "vuln_paths": ["vulnerabilities/open_redirect/source/low.php",
                            "vulnerabilities/open_redirect/source/medium.php",
                            "vulnerabilities/open_redirect/source/high.php"],
             "fixed_paths": ["vulnerabilities/open_redirect/source/impossible.php"]},
            # Sink lives in the module's index.php, not the leveled fragment — scored
            # module-wide. SBVF misses both (cross-file taint); recorded honestly.
            {"vuln": "file_inclusion", "file_hint": "vulnerabilities/fi/"},
            {"vuln": "xss", "file_hint": "vulnerabilities/xss_r/"},
        ],
    },
    {
        "name": "juiceshop",
        "repo_url": "https://github.com/juice-shop/juice-shop",
        "ref": "9fdb1f8f09d13bf12b18219ace3d8f7c3d77222f",
        "about": "OWASP Juice Shop (Node/TypeScript) — vulnerable lines the project "
                 "marks with its own 'vuln-code-snippet' annotations",
        # Juice Shop marks vulnerable runtime source with `// vuln-code-snippet`.
        # We score only classes in SBVF's taxonomy whose marked site is in runtime
        # source (routes/, lib/); its many NoSQL / prompt-injection / client-side
        # challenges fall outside the static taint classes and are not scored. The
        # deliberately-vulnerable training snippets under data/static/codefixes are
        # already skipped by the engine (an asset dir), so they cannot inflate recall.
        "expected": [
            {"vuln": "sqli",
             "vuln_paths": ["routes/login.ts", "routes/search.ts"]},
        ],
    },
]


def _class_at(findings: List[Dict], vuln: str, path_sub: str) -> bool:
    """True when some finding of class *vuln* has a path containing *path_sub*."""
    return any(f.get("vuln") == vuln and path_sub in str(f.get("file", ""))
               for f in findings)


def match(findings: List[Dict], expected: List[Dict]) -> Dict:
    """Score *findings* against the *expected* documented classes.

    Two expectation styles, mixable within one app, both pure (no network/disk):

    * **Class recall** — an entry with just ``vuln`` (optionally ``file_hint``)
      counts as found when at least one finding has that class (in a file whose
      path contains the hint). This is the original metric; DVNA/DSVW use it.

    * **Labeled true/false positive** — an entry that also carries
      ``vuln_paths`` (files the app itself marks vulnerable) and/or
      ``fixed_paths`` (the app's fixed/"impossible" version of the same sink)
      is scored per file: a vulnerable file with a matching finding is a true
      positive; a matching finding in a fixed file is a false positive. The
      class is "found" when at least one of its vulnerable files is detected.
      This is the reviewer's 4.7 ask (TP on the vulnerable version, FP on the
      fixed version) applied to a self-labeling third-party app.

    When any entry is labeled, the result gains ``tp_sites``/``tp_total`` and
    ``fp_sites``/``fp_total`` aggregates; otherwise those keys are absent so the
    legacy rows are unchanged.
    """
    found, missed = [], []
    tp_sites = tp_total = fp_sites = fp_total = 0
    labeled = False
    for exp in expected:
        vuln = exp["vuln"]
        vuln_paths = exp.get("vuln_paths")
        fixed_paths = exp.get("fixed_paths")
        if vuln_paths or fixed_paths:
            labeled = True
            vp = vuln_paths or []
            fp = fixed_paths or []
            hits = sum(1 for p in vp if _class_at(findings, vuln, p))
            fps = sum(1 for p in fp if _class_at(findings, vuln, p))
            tp_sites += hits
            tp_total += len(vp)
            fp_sites += fps
            fp_total += len(fp)
            (found if hits >= 1 else missed).append(vuln)
        else:
            hint = exp.get("file_hint")
            hit = any(f.get("vuln") == vuln
                      and (not hint or hint in str(f.get("file", "")))
                      for f in findings)
            (found if hit else missed).append(vuln)
    n = len(expected)
    out = {
        "expected": [e["vuln"] for e in expected],
        "found": found,
        "missed": missed,
        "recall": (len(found) / n) if n else None,
    }
    if labeled:
        out["tp_sites"] = tp_sites
        out["tp_total"] = tp_total
        out["fp_sites"] = fp_sites
        out["fp_total"] = fp_total
    return out


def _head_sha(repo_dir: str) -> str:
    try:
        out = subprocess.run(["git", "-C", repo_dir, "rev-parse", "HEAD"],
                             capture_output=True, text=True, timeout=30)
        return out.stdout.strip()[:12] if out.returncode == 0 else ""
    except Exception:
        return ""


def _checkout_ref(repo_dir: str, ref: str) -> None:
    """Best-effort pin to a specific commit/tag (servers may refuse a bare sha)."""
    for cmd in (["git", "-C", repo_dir, "fetch", "--depth", "1", "origin", ref],
                ["git", "-C", repo_dir, "checkout", "--quiet", ref]):
        try:
            subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        except Exception:
            return


def _php_parser_mode() -> str:
    """The PHP parser actually in effect ('treesitter' or 'lexer').

    DVWA is PHP, and tree-sitter finds sinks the lexer approximates, so the
    snapshot must say which was used. The global ``py -3.12`` has no tree-sitter
    extra, so it runs the lexer unless ``sbvf[php]`` is installed.
    """
    try:
        from . import php_ast
        return "treesitter" if php_ast.enabled() else "lexer"
    except Exception:
        return "lexer"


def benchmark_target(target: Dict) -> Dict:
    """Clone, scan and score one app. Clone/scan failures are reported, not raised."""
    row = {"name": target["name"], "about": target.get("about", ""),
           "repo_url": target["repo_url"]}
    clone_dir = None
    try:
        clone_dir = clone_repo(target["repo_url"])
        ref = target.get("ref")
        if ref:
            _checkout_ref(clone_dir, ref)
        row["sha"] = _head_sha(clone_dir)
        # _checkout_ref is best-effort (shallow servers may refuse a bare sha), so
        # confirm the pin actually took; the snapshot claims a pinned commit.
        if ref:
            row["pin_ok"] = bool(row["sha"]) and ref.startswith(row["sha"])
        result = scan_path(clone_dir)
        findings = result.get("findings", [])
        row.update(match(findings, target["expected"]))
        row["total_findings"] = len(findings)
        row["files_scanned"] = result.get("files_scanned", 0)
        # The PHP parser mode changes DVWA's numbers (tree-sitter vs the lexer),
        # so record it next to the sha for reproducibility.
        row["php_parser"] = _php_parser_mode()
        row["ok"] = True
    except Exception as exc:
        row["ok"] = False
        row["error"] = str(exc)
    finally:
        if clone_dir:
            remove_tree(clone_dir)
    return row


def run(only: Optional[List[str]] = None) -> Dict:
    targets = [t for t in TARGETS if not only or t["name"] in only]
    rows = [benchmark_target(t) for t in targets]
    scored = [r for r in rows if r.get("ok")]
    exp = sum(len(r["expected"]) for r in scored)
    hit = sum(len(r["found"]) for r in scored)
    labeled = [r for r in scored if "tp_total" in r]
    agg = {
        "apps": len(scored),
        "expected_classes": exp,
        "found_classes": hit,
        "recall": round(hit / exp, 4) if exp else None,
    }
    if labeled:
        agg["tp_sites"] = sum(r["tp_sites"] for r in labeled)
        agg["tp_total"] = sum(r["tp_total"] for r in labeled)
        agg["fp_sites"] = sum(r["fp_sites"] for r in labeled)
        agg["fp_total"] = sum(r["fp_total"] for r in labeled)
    return {"aggregate": agg, "per_app": rows}


def _print(report: Dict) -> None:
    print("\n=== SBVF third-party benchmark (documented-class recall on real apps) ===\n")
    hdr = f"{'app':10} {'sha':13} {'exp':>4} {'found':>5} {'recall':>7} {'findings':>9}"
    print(hdr)
    print("-" * len(hdr))
    for r in report["per_app"]:
        if not r.get("ok"):
            print(f"{r['name']:10} {'—':13} {'skipped: ' + r.get('error', '')[:40]}")
            continue
        print(f"{r['name']:10} {r.get('sha', ''):13} {len(r['expected']):>4} "
              f"{len(r['found']):>5} {r['recall']:>7.2f} {r['total_findings']:>9}")
        if r.get("pin_ok") is False:
            print(f"{'':10} ! WARNING: pin did not take — scanned {r.get('sha')}, "
                  f"not the recorded ref")
        if r["missed"]:
            print(f"{'':10} missed: {', '.join(r['missed'])}")
        # Labeled apps (DVWA/Juice Shop) also report per-file TP and FP counts.
        if "tp_total" in r:
            line = (f"{'':10} true positives: {r['tp_sites']}/{r['tp_total']} "
                    f"marked-vulnerable files")
            if r["fp_total"]:
                line += (f"; false positives: {r['fp_sites']}/{r['fp_total']} "
                         f"fixed files")
            if r.get("php_parser"):
                line += f"  [php: {r['php_parser']}]"
            print(line)
    a = report["aggregate"]
    print("-" * len(hdr))
    rec = f"{a['recall']:.2f}" if a["recall"] is not None else "n/a"
    print(f"{'AGGREGATE':10} {'':13} {a['expected_classes']:>4} "
          f"{a['found_classes']:>5} {rec:>7}")
    if "tp_total" in a:
        print(f"{'':10} labeled apps: {a['tp_sites']}/{a['tp_total']} vulnerable "
              f"files detected, {a['fp_sites']}/{a['fp_total']} false positives on "
              f"fixed files")
    print("\nRecall is over each app's *documented* vulnerability classes. Precision "
          "is not claimed on the\nunlabelled apps (DVNA/DSVW): a finding with no "
          "matching documented class may be a real,\nundocumented bug. The labeled "
          "apps (DVWA/Juice Shop) add a true/false-positive count from the\napps' own "
          "vulnerable-vs-fixed markers. See the module docstring.")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m sbvf.sast.thirdparty_benchmark",
        description="Scan known third-party vulnerable apps and report "
                    "documented-class recall. Clones each app (needs network).")
    ap.add_argument("--only", help="comma-separated app names to run "
                    f"(default: all — {', '.join(t['name'] for t in TARGETS)})")
    ap.add_argument("--json", metavar="OUT", help="also write the full report as JSON")
    args = ap.parse_args(argv)

    only = [s.strip() for s in args.only.split(",")] if args.only else None
    report = run(only)
    _print(report)
    if args.json:
        import os
        os.makedirs(os.path.dirname(args.json) or ".", exist_ok=True)
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
        print(f"\nreport written to {args.json}")
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
