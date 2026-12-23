"""Confirm an API's vulnerabilities from its spec against a *running* app.

    python -m sbvf.apiscan --base http://127.0.0.1:8000 --spec openapi.json

Unlike ``sbvf.scan_repo`` this launches nothing and clones nothing: you run the
application yourself (any stack -- Laravel, Yii, Rails, ...), point SBVF at its
OpenAPI/Swagger/Postman spec, and every importable injection point is confirmed
against the live app with the strict oracle. This is the dynamic-scan entry for
stacks where source-based route recovery is unsupported.

The spec's host is ignored on purpose: only request *paths* are used, against the
``--base`` you give, so a spec that points at production never turns into a remote
scan (``--allow-remote`` stays the only way off localhost).
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter

from . import apispec
from .sast.confirm import confirm_endpoints, TargetUnreachable
from .sast.model import Step


def _load(args) -> tuple:
    path = args.spec or args.openapi or args.postman
    return apispec.load_spec(path, all_classes=args.all_classes)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m sbvf.apiscan",
        description="Confirm an OpenAPI/Swagger/Postman spec's injection points "
                    "against a running app (launches nothing).")
    ap.add_argument("--base", required=True,
                    help="origin of the running app (scheme://host:port only, no "
                         "path), e.g. http://127.0.0.1:8000; the spec's base path "
                         "is applied on top")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--spec", help="spec file (OpenAPI/Swagger/Postman JSON; autodetected)")
    src.add_argument("--openapi", help="an OpenAPI/Swagger JSON file")
    src.add_argument("--postman", help="a Postman v2.1 collection JSON file")
    ap.add_argument("--budget", type=int, default=60, help="search budget per probe")
    ap.add_argument("--algorithm", default="GA", choices=("GA", "RS", "CS"))
    ap.add_argument("--max-endpoints", type=int, default=200,
                    help="cap the number of probes (0 = no cap)")
    ap.add_argument("--all-classes", action="store_true",
                    help="also probe command_injection and SSTI on every string "
                         "param (default: only on name hints)")
    ap.add_argument("--time-based", action="store_true",
                    help="also run the slow blind time-based SQLi twin")
    ap.add_argument("--allow-remote", action="store_true",
                    help="permit a non-localhost --base (local lab instances only)")
    ap.add_argument("--json", dest="json_out", help="write the full report to this file")
    ap.add_argument("--exit-zero", action="store_true",
                    help="always exit 0 (default: exit 1 when a vuln is confirmed)")
    args = ap.parse_args(argv)

    try:
        endpoints, skipped = _load(args)
    except FileNotFoundError as exc:
        print(f"[x] {exc}", file=sys.stderr)
        return 2
    except json.JSONDecodeError as exc:  # subclass of ValueError -> catch first
        print(f"[x] not valid JSON: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"[x] {exc}", file=sys.stderr)
        return 2

    paths = len({e.path for e in endpoints})
    print(f"[=] imported {len(endpoints)} probe(s) across {paths} path(s); "
          f"{len(skipped)} skipped")
    if skipped:
        reasons = Counter(s["reason"] for s in skipped)
        for reason, n in reasons.most_common():
            print(f"      skipped {n}: {reason}")

    if not endpoints:
        print("[!] nothing importable to confirm.")
        return 0

    if args.max_endpoints and len(endpoints) > args.max_endpoints:
        print(f"[!] capping {len(endpoints)} probes to --max-endpoints "
              f"{args.max_endpoints} (raise it to scan more)")
        endpoints = endpoints[:args.max_endpoints]

    def on_step(step: Step):
        if step.text:
            print(step.text)

    print(f"[=] confirming against {args.base} "
          f"(algorithm={args.algorithm}, budget={args.budget}) ...")
    try:
        report = confirm_endpoints(
            endpoints, args.base, budget=args.budget, algorithm=args.algorithm,
            allow_remote=args.allow_remote, time_based=args.time_based, on_step=on_step)
    except TargetUnreachable as exc:
        print(f"[x] {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:  # non-local host without --allow-remote
        print(f"[x] {exc} (use --allow-remote for a local lab instance)", file=sys.stderr)
        return 2

    confirmed = [r for r in report["results"] if r.get("confirmed")]
    print(f"\n[=] confirmed {report['confirmed']} of {report['attempted']} probe(s)")
    for r in confirmed:
        where = (f"?{r['param']}=" if r["where"] == "query"
                 else f" [{r['where']} {r['param']}]")
        print(f"    CONFIRMED {r['vuln']}: {r['method']} {r['path']}{where}")

    if args.json_out:
        out = {"base": args.base, "spec": args.spec or args.openapi or args.postman,
               "imported": len(endpoints), "skipped": skipped, **report}
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(out, fh, indent=2)
        print(f"[=] report written to {args.json_out}")

    if args.exit_zero:
        return 0
    return 1 if report["confirmed"] else 0


if __name__ == "__main__":
    sys.exit(main())
