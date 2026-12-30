"""Command-line entry point for the static (SAST) analyzer.

Scan a local directory, a single file, or a remote repository on GitHub, GitLab
or Bitbucket (cloned shallowly into a temp folder, scanned, then deleted). Other
hosts are rejected; see :mod:`sbvf.sast.repo` for the clone safeguards. Unlike the dynamic ``scan_repo`` flow, static analysis
never starts or contacts the application, so it does not need a running server
and performs no network requests to the target.

Examples
--------
    # scan a local project
    python -m sbvf.scan_code path/to/project

    # scan a bundled sample
    python -m sbvf.scan_code testbed/sast_samples/php_laravel

    # clone, scan and remove a public repository (GitHub / GitLab / Bitbucket)
    python -m sbvf.scan_code https://github.com/user/project
    python -m sbvf.scan_code --repo https://gitlab.com/group/project

    # machine-readable output
    python -m sbvf.scan_code path/to/project --json report.json

    # SARIF for GitHub code scanning / GitLab SAST ingestion
    python -m sbvf.scan_code path/to/project --sarif results.sarif

    # diff mode: only findings on lines changed vs a base ref (pull-request CI)
    python -m sbvf.scan_code . --diff origin/main --sarif results.sarif

    # baseline: snapshot known findings once, then report only new ones
    python -m sbvf.scan_code . --write-baseline .sbvf-baseline.json
    python -m sbvf.scan_code . --baseline .sbvf-baseline.json
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from .sast import scan_path
from .sast.model import Step
from .sast.repo import RepoURLError, clone_repo, is_repo_url, normalize_repo_url, remove_tree


def _force_utf8_streams():
    """Make stdout/stderr encode as UTF-8 so progress output never crashes.

    scan_code prints finding/progress lines to stdout. When stdout is a pipe
    (e.g. the MCP server shells out to ``scan_code ... --json`` and captures it),
    Python falls back to the locale encoding -- cp1252 on a default Windows
    install -- and ``print`` raises ``UnicodeEncodeError`` on any character that
    encoding can't represent (a CJK/Cyrillic path or finding text). Reconfiguring
    to UTF-8 with ``errors="replace"`` keeps the scan alive regardless of console.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):   # already-wrapped / non-reconfigurable stream
            pass


def _printer(verbose: bool):
    def on_step(step: Step):
        if step.kind in ("detect", "summary", "osv", "slopsquat"):
            print(f"[*] {step.text}")
        elif step.kind == "finding":
            print(f"    {step.text}")
        elif verbose and step.kind in ("file", "source"):
            print(f"    {step.text}")
    return on_step


def main(argv=None):
    _force_utf8_streams()
    ap = argparse.ArgumentParser(
        description="SBVF static source-code vulnerability analyzer (SAST).")
    ap.add_argument("path", nargs="?",
                    help="local folder/file, or a GitHub/GitLab/Bitbucket repo URL")
    ap.add_argument("--repo", help="GitHub/GitLab/Bitbucket URL to clone, scan, delete")
    ap.add_argument("--json", help="write the full report to this JSON file")
    ap.add_argument("--sarif", help="write findings as a SARIF 2.1.0 log to this "
                    "file (for GitHub code scanning / GitLab SAST ingestion)")
    ap.add_argument("--csv", help="write findings as CSV to this file (one row per "
                    "finding, with OWASP Top 10 2025/2021 and CWE columns)")
    ap.add_argument("--html", help="write a self-contained HTML report to this file "
                    "(offline, no external assets; OWASP compliance breakdown)")
    ap.add_argument("--ai-profile", action="store_true",
                    help="print an AI-risk profile — the findings whose class is "
                    "AI-specific (hallucinated/typo-squatted deps) or reported by "
                    "studies as frequent in AI-generated code — and include it in "
                    "the --html report. A reporting lens over existing findings; "
                    "adds no detection and reports patterns, not authorship.")
    ap.add_argument("--diff", metavar="BASE",
                    help="report only findings on lines changed vs BASE (a git ref "
                    "or SHA, e.g. origin/main) — diff mode for pull-request CI")
    ap.add_argument("--diff-by", choices=("line", "file"), default="line",
                    help="granularity of --diff: 'line' (default) keeps findings on "
                    "changed lines; 'file' keeps any finding in a changed file")
    ap.add_argument("--history", nargs="?", type=int, const=200, default=None,
                    metavar="N",
                    help="also scan the last N commits of git history (default 200) "
                    "for hardcoded secrets that were committed and later deleted — "
                    "those are still leaked and must be rotated. Needs a local git "
                    "checkout")
    ap.add_argument("--min-confidence", choices=("possible", "likely", "proven"),
                    default="possible",
                    help="hide findings below this confidence: 'proven' (reproduced "
                    "live), 'likely' (traced source->sink flow), 'possible' (pattern or "
                    "heuristic). Default 'possible' shows everything.")
    ap.add_argument("--write-baseline", metavar="FILE",
                    help="snapshot the current findings to FILE as a baseline, then "
                    "exit (use on a known-good commit)")
    ap.add_argument("--baseline", metavar="FILE",
                    help="suppress findings present in this baseline FILE; report only "
                    "findings new since it was written")
    ap.add_argument("--verbose", "-v", action="store_true",
                    help="also print every file and taint source")
    ap.add_argument("--osv", action="store_true",
                    help="OPT-IN NETWORK: look up pinned dependencies in committed "
                    "lockfiles (package-lock.json, poetry.lock, composer.lock, "
                    "gradle.lockfile, pom.xml literal versions, requirements.txt ==) "
                    "against the OSV.dev advisory database and "
                    "report known CVEs. Only {ecosystem, name, version} is sent; off "
                    "by default because it is the only SAST step that leaves the host.")
    ap.add_argument("--slopsquat", action="store_true",
                    help="OPT-IN NETWORK: check DECLARED dependency names "
                    "(package.json, requirements*.txt, composer.json, pyproject.toml) "
                    "against the public PyPI / npm / Packagist registries and flag "
                    "names that do not exist (404 -> hallucinated, the 'slopsquat' "
                    "AI-coding risk) or look like a typosquat of a popular package. "
                    "Only the bare normalized package name is sent to pypi.org / "
                    "registry.npmjs.org / repo.packagist.org; scoped npm names, "
                    "Composer platform reqs, VCS/URL/file specs, a project's own name "
                    "/ uv workspace & path deps, and requirements/pyproject using a "
                    "private index are skipped (as is a whole ecosystem configured "
                    "for a private registry via .npmrc / pip.conf / PIP_* or UV_* env "
                    "/ uv (pyproject or uv.toml) / Poetry / PDM custom indexes, or a "
                    "composer.json with a custom repositories source). Off by default "
                    "(it leaves the host).")
    ap.add_argument("--maven-resolve", action="store_true",
                    help="OPT-IN NETWORK (use with --osv): fill in versions for "
                    "DIRECT Maven dependencies declared without one (managed by a "
                    "parent POM or imported BOM, e.g. Spring Boot starters), so --osv "
                    "can check them. Parents/BOMs already in the repo are used without "
                    "a fetch; otherwise the POM is fetched from Maven Central "
                    "(repo1.maven.org) and only {group, artifact, version} is sent. "
                    "No external fetch is made when a private <repositories> or "
                    "~/.m2/settings.xml mirror is configured. Transitive dependencies "
                    "are out of scope (see --maven-transitive). Off by default (it "
                    "leaves the host).")
    ap.add_argument("--maven-transitive", action="store_true",
                    help="OPT-IN NETWORK (use with --osv): like --maven-resolve, but "
                    "also walks the Maven dependency TREE and reports reachable "
                    "transitive dependencies (e.g. tomcat-embed, jackson, snakeyaml "
                    "pulled in by a Spring Boot starter) whose version is pinned by "
                    "the root BOM, so --osv can check them. Applies Maven scope / "
                    "optional / exclusion rules; versions not pinned by the root BOM "
                    "are skipped, not guessed. Fetches each node's POM from Maven "
                    "Central (only {group, artifact, version} is sent) unless a "
                    "private registry is configured. Off by default (it leaves the "
                    "host).")
    ap.add_argument("--ai-detect", action="store_true",
                    help="OPT-IN NETWORK + SENDS SOURCE: run an LLM second-opinion "
                    "detector that flags vulnerabilities the taint engine missed "
                    "(unusual sinks, flows it does not model). Each candidate is "
                    "validated against the real file (verbatim line quote, +/-3 "
                    "lines) before it is kept, so a hallucinated line is never "
                    "reported. Sends whole files to the configured AI provider, so it "
                    "is off by default (honours the SBVF_AI_SEND_CODE privacy default).")
    args = ap.parse_args(argv)

    if not args.path and not args.repo:
        ap.error("provide a PATH to scan or --repo URL")
    if (args.maven_resolve or args.maven_transitive) and not args.osv:
        print("[!] --maven-resolve / --maven-transitive only fill in versions for the "
              "--osv known-CVE lookup; they have no effect without --osv.",
              file=sys.stderr)
    if args.diff and (args.repo or (args.path and is_repo_url(args.path))):
        ap.error("--diff compares the working tree against a base ref; it needs a "
                 "local checkout, not a remote repository URL")
    if args.history is not None and (args.repo or (args.path and is_repo_url(args.path))):
        ap.error("--history reads git history; it needs a local checkout, not a "
                 "remote repository URL (clones are shallow, so there is no history "
                 "to scan)")

    cleanup = None
    target = args.repo or args.path
    if args.repo or is_repo_url(target):
        try:
            url = normalize_repo_url(target)
        except RepoURLError as exc:
            ap.error(f"{exc} (accepted: a local folder or a GitHub, GitLab or "
                     f"Bitbucket repository URL)")
        print(f"[*] Cloning {url} (shallow) ...")
        try:
            target = cleanup = clone_repo(url)
        except RuntimeError as exc:
            print(f"[x] {exc}", file=sys.stderr)
            return 2

    try:
        result = scan_path(target, on_step=_printer(args.verbose))
        if args.osv:
            # Opt-in network lookup. Runs inside the try so a cloned repo is still
            # present; folded into the finding set so --min-confidence / --baseline /
            # --diff and the exit gate all treat advisories uniformly.
            from .sast.osv import scan_lockfiles
            from .sast.engine import counts_of_dicts
            print("[*] OSV: looking up pinned dependencies against OSV.dev (network) ...")
            if args.maven_transitive:
                print("[*] Maven: resolving managed versions and walking the "
                      "dependency tree for root-BOM-pinned transitive deps ...")
            elif args.maven_resolve:
                print("[*] Maven: resolving managed versions for version-less direct "
                      "dependencies (repo parents first, else Maven Central) ...")
            osv_findings, osv_report = scan_lockfiles(
                os.path.abspath(target), maven_resolve=args.maven_resolve,
                maven_transitive=args.maven_transitive,
                on_step=_printer(args.verbose))
            result["osv"] = osv_report
            if osv_report.get("error"):
                print(f"[!] OSV lookup failed ({osv_report['error']}); "
                      f"no advisory data in this report.", file=sys.stderr)
            else:
                result["findings"].extend(osv_findings)
                result["counts"] = counts_of_dicts(result["findings"])
        if args.slopsquat:
            # Opt-in network lookup of declared dependency names. Folded into the
            # finding set (same reasoning as --osv) so --min-confidence / --baseline /
            # --diff and the exit gate treat the findings uniformly.
            from .sast.slopsquat import scan_declared
            from .sast.engine import counts_of_dicts
            print("[*] Slopsquat: checking declared dependency names against "
                  "PyPI / npm (network) ...")
            slop_findings, slop_report = scan_declared(
                os.path.abspath(target), on_step=_printer(args.verbose))
            result["slopsquat"] = slop_report
            if slop_report.get("unknown"):
                print(f"[!] Slopsquat: {slop_report['unknown']} name(s) could not be "
                      f"checked (registry error/timeout); they are NOT reported as "
                      f"missing.", file=sys.stderr)
            if slop_findings:
                result["findings"].extend(slop_findings)
                result["counts"] = counts_of_dicts(result["findings"])
        if args.ai_detect:
            # Opt-in LLM second opinion. Runs inside the try (clone still present),
            # reuses the scan we just did, and folds validated AI-only findings into
            # the set so filters/baseline/diff and the exit gate treat them uniformly.
            from .agents import provider as _ai_provider
            from .aidetect import detect_paths
            from .sast.engine import counts_of_dicts
            prov = _ai_provider.get_provider()
            if prov is None:
                print("[!] --ai-detect: no AI provider configured (set "
                      "ANTHROPIC_API_KEY / OPENAI_API_KEY); skipping.", file=sys.stderr)
            else:
                print(f"[*] AI detect: second-opinion scan via {prov.name} "
                      f"(sends source to the provider) ...")
                ai = detect_paths(os.path.abspath(target), prov, enabled=True,
                                  engine_result=result,
                                  on_step=lambda t: print(t) if args.verbose else None)
                result["ai_detect"] = {
                    "provider": ai["provider"], "model": ai["model"],
                    "files_scanned": ai["files_scanned"],
                    "ai_only": len(ai["ai_only"]), "skipped": len(ai["skipped"]),
                    "estimated_tokens": ai["estimated_tokens"]}
                print(f"[*] AI detect: {len(ai['ai_only'])} candidate(s) the engine "
                      f"missed ({len(ai['skipped'])} unverified, dropped).")
                if ai["ai_only"]:
                    result["findings"].extend(ai["ai_only"])
                    result["counts"] = counts_of_dicts(result["findings"])
    finally:
        if cleanup:
            remove_tree(cleanup)
            print("[*] Removed temporary clone.")

    if args.history is not None:
        # Fold history findings in BEFORE the filters/baseline/diff and the exit
        # gate, so they are treated uniformly (same reasoning as the OSV fold-in).
        from .sast.history_secrets import scan_history, apply_history
        print(f"[*] History mode: scanning the last {args.history} commit(s) for "
              f"committed secrets ...")
        try:
            hits, meta = scan_history(os.path.abspath(target), max_commits=args.history)
        except RuntimeError as exc:
            print(f"[x] {exc}", file=sys.stderr)
            return 2
        if meta["shallow"]:
            print(f"[!] WARNING: this is a SHALLOW clone — only {meta['commits_scanned']} "
                  f"commit(s) are present, so earlier history is NOT scanned. Run on a "
                  f"full clone (git fetch --unshallow) for complete coverage.",
                  file=sys.stderr)
        result = apply_history(result, hits, meta)
        h = result["history"]
        print(f"[*] History vs last {h['commits_scanned']} commit(s): "
              f"{h['secrets_in_history']} secret(s) found in history "
              f"({h['deleted_secrets']} committed-then-deleted — rotate these; "
              f"{h['still_in_worktree']} also in the working tree).")

    if args.write_baseline:
        from .sast.baseline import write_baseline
        n = write_baseline(result, args.write_baseline)
        print(f"[*] Baseline written: {n} finding(s) -> {args.write_baseline}")
        return 0

    if args.min_confidence != "possible":
        from .sast.engine import filter_by_confidence
        result = filter_by_confidence(result, args.min_confidence)
        cf = result["confidence_filter"]
        print(f"[*] Confidence >= {cf['minimum']}: hiding {cf['hidden']} lower-confidence "
              f"finding(s).")

    if args.baseline:
        from .sast.baseline import load_baseline, apply_baseline
        try:
            keys = load_baseline(args.baseline)
        except (OSError, ValueError) as exc:
            print(f"[x] {exc}", file=sys.stderr)
            return 2
        result = apply_baseline(result, keys)
        b = result["baseline"]
        print(f"[*] Baseline vs {args.baseline}: {b['new_findings']} new of "
              f"{b['total_findings']} finding(s) ({b['suppressed']} already in the "
              f"baseline of {b['baseline_size']}).")

    if args.diff:
        from .sast.diffscan import git_diff, changed_lines, filter_result
        try:
            diff_text = git_diff(os.path.abspath(target), args.diff)
        except RuntimeError as exc:
            print(f"[x] {exc}", file=sys.stderr)
            return 2
        changed = changed_lines(diff_text)
        result = filter_result(result, changed, by=args.diff_by)
        d = result["diff"]
        print(f"[*] Diff mode vs {args.diff}: {d['base_changed_files']} changed "
              f"file(s); reporting {d['reported_findings']} of {d['total_findings']} "
              f"finding(s) ({d['suppressed']} outside the diff, by {d['mode']}).")

    counts = result["counts"]
    print("\n=== Summary ===")
    print(f"  files scanned : {result['files_scanned']}")
    print(f"  frameworks    : " +
          ", ".join(f"{k}={v}" for k, v in result["frameworks"].items() if v))
    print(f"  findings      : {len(result['findings'])} "
          f"(high={counts['by_severity'].get('high', 0)}, "
          f"medium={counts['by_severity'].get('medium', 0)}, "
          f"low={counts['by_severity'].get('low', 0)})")
    conf = counts.get("by_confidence", {})
    print("  confidence    : " + ", ".join(f"{k}={conf.get(k, 0)}"
                                          for k in ("proven", "likely", "possible")))
    for vuln, n in sorted(counts["by_vuln"].items()):
        print(f"    - {vuln}: {n}")
    vendored = result.get("vendored_files")
    if vendored:
        from .sast.vendored import group_findings, severity_tally
        proven, first, third = group_findings(result["findings"], vendored)
        if third:
            byfile = {}
            for f in third:
                byfile.setdefault(f["file"], []).append(f)
            print(f"  third-party   : {len(third)} finding(s) in {len(byfile)} "
                  f"bundled library file(s) — fix by updating the library, not your "
                  f"code ({len(first)} first-party"
                  + (f", {len(proven)} proven" if proven else "") + ")")
            for path in sorted(byfile):
                print(f"    - {path} ({severity_tally(byfile[path])}) "
                      f"[{vendored[path]}]")
    osv = result.get("osv")
    if osv:
        if osv.get("error"):
            print(f"  OSV           : lookup FAILED ({osv['error']})")
        else:
            print(f"  OSV           : {osv['advisories']} advisory(ies) on "
                  f"{osv['queried']} dependency(ies) from {len(osv['lockfiles'])} "
                  f"lockfile(s)" + (" (truncated)" if osv.get("truncated") else ""))
    slop = result.get("slopsquat")
    if slop:
        print(f"  slopsquat     : {slop['missing']} nonexistent, {slop['suspicious']} "
              f"suspicious of {slop['queried']} name(s) queried "
              f"({slop['resolved']} already in a lockfile, "
              f"{slop.get('skipped', 0)} private/skipped, {slop['unknown']} unchecked)")
    hist = result.get("history")
    if hist:
        print(f"  history       : {hist['deleted_secrets']} committed-then-deleted "
              f"secret(s) to ROTATE, {hist['still_in_worktree']} also live, across "
              f"{hist['commits_scanned']} commit(s)"
              + (" [SHALLOW]" if hist["shallow"] else ""))

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2, ensure_ascii=False)
        print(f"  report written to {args.json}")

    if args.sarif:
        from .sast.sarif import to_sarif
        with open(args.sarif, "w", encoding="utf-8") as fh:
            json.dump(to_sarif(result), fh, indent=2, ensure_ascii=False)
        print(f"  SARIF written to {args.sarif}")

    if args.csv:
        from .sast.report import to_csv
        # utf-8-sig so Excel reads non-ASCII cleanly; newline="" per csv docs.
        with open(args.csv, "w", encoding="utf-8-sig", newline="") as fh:
            fh.write(to_csv(result))
        print(f"  CSV written to {args.csv}")

    if args.html:
        from .sast.report import to_html
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(to_html(result, ai_profile=args.ai_profile))
        print(f"  HTML report written to {args.html}")

    if args.ai_profile:
        from .sast.ai_risk import ai_risk_profile, render_text
        print()
        print(render_text(ai_risk_profile(result)))

    # non-zero exit if any high-severity finding (useful in CI gates)
    return 1 if counts["by_severity"].get("high", 0) else 0


if __name__ == "__main__":
    sys.exit(main())
