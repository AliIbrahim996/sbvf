"""Measure the AI second-opinion detector's delta on the labeled third-party apps.

For each app it reports **three rows** — engine / AI-alone / union — scored with the
same `thirdparty_benchmark.match()` and the apps' own `vuln_paths`/`fixed_paths`, so
recall cannot be gamed by flagging everything (precision is scored via the fixed
files).

Validity controls (see sbvf.aidetect):
  * runs once with anonymization ON and once OFF; the gap exposes training-data
    contamination (these apps are almost certainly memorised);
  * **coverage is reported**: an expected file that the detector never sent (file
    cap / walk order) is listed as *not-scanned*, distinct from *missed*, so a cap
    cannot masquerade as a detector miss;
  * the snapshot records model, prompt-version hash, app SHAs, estimated tokens and
    the per-app spread across `--repeats`, and is REFUSED under the offline
    FakeProvider (canned output would be circular).

Honest limits: the detector is **per-file**, so it cannot bridge DVWA's cross-file
modules (fi / xss_r, where the sink is in the module `index.php` and the taint in a
leveled fragment) — any hit there is inference or memorisation, which is exactly why
the anonymized-vs-raw gap is reported. Cross-file bundling, and routing the AI-only
candidates through the dynamic oracle for a "proved exploitable" claim, are the named
follow-ups (the oracle step wants #74's `confirm_endpoints` plus a DVWA served-
endpoint rewrite and auth session, so it is not stacked on an unmerged branch here).

This imports sbvf (never the reverse), needs the network and a real provider, so it
is a manual tool, not a CI gate. Run:

    ANTHROPIC_API_KEY=... python -m benchmarks.ai_detection \
      --repeats 3 --json benchmarks/ai-detection-results.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from typing import Dict, List, Optional

from sbvf import aidetect
from sbvf.agents import provider as prov
from sbvf.agents.detector import DetectorAgent
from sbvf.sast.model import VULN_INFO
from sbvf.sast.thirdparty_benchmark import (
    TARGETS, _checkout_ref, _head_sha, match)
from sbvf.sast.repo import clone_repo, remove_tree

_LABELED = {"dvwa", "juiceshop", "dvna", "dsvw"}


def score_result(detect: Dict, expected: List[Dict]) -> Dict:
    """Score one app's detect_paths() output three ways (pure; no network)."""
    return {
        "engine": match(detect["engine"], expected),
        "ai_alone": match(detect["ai_valid"], expected),
        "union": match(detect["union"], expected),
        "ai_only_count": len(detect["ai_only"]),
        "overlap_count": len(detect["overlap"]),
    }


def coverage(expected: List[Dict], scanned_files: List[str]) -> List[str]:
    """Expected files/hints that the detector never sent (so 'missed' can't hide a
    file-cap gap). Returns the un-sent path fragments."""
    scanned = [str(p).replace("\\", "/") for p in scanned_files]
    wanted: List[str] = []
    for exp in expected:
        for p in (exp.get("vuln_paths") or []) + (exp.get("fixed_paths") or []):
            wanted.append(p)
        if exp.get("file_hint"):
            wanted.append(exp["file_hint"])
    return [w for w in wanted if not any(w in s for s in scanned)]


def prompt_version() -> str:
    """Hash of the detector prompt so a snapshot is tied to the exact instructions.
    The system prompt depends only on the class list, so a None provider is fine."""
    sysp = DetectorAgent(None, sorted(VULN_INFO.keys())).system_prompt
    return hashlib.sha256(sysp.encode("utf-8")).hexdigest()[:12]


def run_app(target: Dict, provider, *, anonymize: bool, file_cap: int) -> Dict:
    clone_dir = None
    row = {"name": target["name"], "anonymized": anonymize}
    try:
        clone_dir = clone_repo(target["repo_url"])
        if target.get("ref"):
            _checkout_ref(clone_dir, target["ref"])
        row["sha"] = _head_sha(clone_dir)
        detect = aidetect.detect_paths(clone_dir, provider, enabled=True,
                                       anonymize=anonymize, file_cap=file_cap)
        row.update(score_result(detect, target["expected"]))
        row["estimated_tokens"] = detect["estimated_tokens"]
        row["files_scanned"] = detect["files_scanned"]
        row["not_scanned"] = coverage(target["expected"], detect["scanned_files"])
        row["ok"] = True
    except Exception as exc:  # network/provider/clone failure -> reported, not raised
        row["ok"] = False
        row["error"] = str(exc)
    finally:
        if clone_dir:
            remove_tree(clone_dir)
    return row


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m benchmarks.ai_detection",
                                 description="AI-detector delta on labeled apps.")
    ap.add_argument("--only", help="comma-separated app names (dvwa,juiceshop,...)")
    ap.add_argument("--repeats", type=int, default=1, help="runs per app (LLM varies)")
    ap.add_argument("--no-anonymize", action="store_true",
                    help="run only without comment/path anonymization")
    ap.add_argument("--file-cap", type=int, default=600,
                    help="max files sent per app (large so expected files are covered)")
    ap.add_argument("--json", dest="json_out", help="write the snapshot here")
    args = ap.parse_args(argv)

    provider = prov.get_provider()
    if provider is None:
        print("[x] no AI provider configured (set ANTHROPIC_API_KEY / OPENAI_API_KEY).",
              file=sys.stderr)
        return 2
    if getattr(provider, "name", "") in ("fake", ""):
        print("[x] refusing to run the benchmark under a Fake provider — canned "
              "output would be circular.", file=sys.stderr)
        return 2

    only = args.only.split(",") if args.only else None
    targets = [t for t in TARGETS if (not only or t["name"] in only)
               and t["name"] in _LABELED]
    # Report both anonymized and raw; the gap is the contamination signal.
    modes = [False] if args.no_anonymize else [True, False]

    runs: List[Dict] = []
    for t in targets:
        for anon in modes:
            for _ in range(max(1, args.repeats)):
                row = run_app(t, provider, anonymize=anon, file_cap=args.file_cap)
                runs.append(row)
                _print_row(row)

    snapshot = {
        "provider": provider.name,
        "model": getattr(provider, "model", ""),
        "prompt_version": prompt_version(),
        "repeats": args.repeats,
        "runs": runs,
    }
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(snapshot, fh, indent=2)
        print(f"[=] snapshot written to {args.json_out}")
    return 0


def _print_row(row: Dict) -> None:
    tag = "anon" if row["anonymized"] else "raw "
    if not row.get("ok"):
        print(f"  {row['name']:10} [{tag}]  ERROR: {row.get('error')}")
        return
    e = row["engine"]["recall"]
    a = row["ai_alone"]["recall"]
    u = row["union"]["recall"]
    ns = row.get("not_scanned") or []
    extra = f"  not-scanned={len(ns)}" if ns else ""
    print(f"  {row['name']:10} [{tag}]  engine={e}  ai-alone={a}  union={u}  "
          f"(+{row['ai_only_count']} ai-only){extra}")


if __name__ == "__main__":
    sys.exit(main())
