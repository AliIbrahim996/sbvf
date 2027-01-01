"""``sbvf-review``: comment on a pull/merge request with only the *new* findings.

Scans the checked-out change, keeps the findings on lines the change added or
modified (diff mode), optionally drops ones already in a baseline, then posts one
inline comment per new finding plus a single summary comment that is updated in
place on every push. Re-running never duplicates a comment.

Runs in GitHub Actions or GitLab CI (self-hosted GitLab included); the platform,
repository and PR/MR number come from the CI environment. Needs a full-history
checkout (``fetch-depth: 0`` / ``GIT_DEPTH: 0``) so the merge base is available.

    # preview locally, posting nothing
    python -m sbvf.review_bot . --base origin/main --dry-run

    # in CI (see templates/ and action.yml)
    sbvf-review . --fail-on high

Defaults to **comment-only**; ``--fail-on high`` (or medium/low/critical) also
fails the job when a new finding at or above that severity remains.

Tokens are read from the environment only and never printed:
  GitHub  SBVF_GITHUB_TOKEN or GITHUB_TOKEN
  GitLab  SBVF_GITLAB_TOKEN (a project access token with ``api`` scope; the CI job
          token usually cannot comment)
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from typing import Callable, Dict, Optional, Tuple

from .sast import scan_path
from .sast.baseline import apply_baseline, load_baseline
from .sast.diffscan import changed_lines, filter_result, git_diff
from .sast.model import CONFIDENCE_LEVELS
from .sast.mrbot import (ApiError, FAIL_ON_CHOICES, exit_code, plan_comments,
                         render_summary, repo_prefix)
from .sast.mrbot_platforms import GitHubAdapter, GitLabAdapter

VIA = "SBVF review bot"


class ConfigError(Exception):
    """The CI environment is missing something the bot needs."""


def detect_platform(env: Dict[str, str]) -> Optional[str]:
    if env.get("GITHUB_ACTIONS") == "true":
        return "github"
    if env.get("GITLAB_CI") == "true":
        return "gitlab"
    return None


def _git_head(root: str) -> str:
    try:
        out = subprocess.run(["git", "-C", root, "rev-parse", "HEAD"],
                             capture_output=True, text=True, timeout=30)
        return out.stdout.strip() if out.returncode == 0 else ""
    except Exception:
        return ""


def _github_context(env, args, root) -> Tuple[Optional[str], Callable]:
    event: Dict = {}
    path = env.get("GITHUB_EVENT_PATH")
    if path and os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                event = json.load(fh)
        except (OSError, ValueError):
            event = {}
    pr = event.get("pull_request") or {}
    base = (pr.get("base") or {}).get("sha")

    def make():
        token = env.get("SBVF_GITHUB_TOKEN") or env.get("GITHUB_TOKEN")
        repo = env.get("GITHUB_REPOSITORY")
        number = args.pr or pr.get("number")
        head = (pr.get("head") or {}).get("sha") or _git_head(root)
        if not token:
            raise ConfigError("no token: set SBVF_GITHUB_TOKEN (or GITHUB_TOKEN)")
        if not repo or not number:
            raise ConfigError("not a pull_request event: GITHUB_REPOSITORY / PR number "
                              "missing (use --pr, or run on pull_request)")
        api = args.api_url or env.get("GITHUB_API_URL") or "https://api.github.com"
        return GitHubAdapter(api, repo, int(number), token, head)
    return base, make


def _gitlab_context(env, args, root) -> Tuple[Optional[str], Callable]:
    base = env.get("CI_MERGE_REQUEST_DIFF_BASE_SHA")

    def make():
        token = env.get("SBVF_GITLAB_TOKEN")
        job = False
        if not token and env.get("CI_JOB_TOKEN"):
            token, job = env["CI_JOB_TOKEN"], True
            print("[!] using CI_JOB_TOKEN; it usually cannot comment on merge requests. "
                  "Set SBVF_GITLAB_TOKEN to a project access token with api scope.",
                  file=sys.stderr)
        api = args.api_url or env.get("CI_API_V4_URL")
        project = env.get("CI_PROJECT_ID")
        iid = args.pr or env.get("CI_MERGE_REQUEST_IID")
        if not token:
            raise ConfigError("no token: set SBVF_GITLAB_TOKEN (project access token, api scope)")
        if not (api and project and iid):
            raise ConfigError("not a merge-request pipeline: CI_API_V4_URL / CI_PROJECT_ID / "
                              "CI_MERGE_REQUEST_IID missing (use --pr, or run on merge requests)")
        return GitLabAdapter(api, project, int(iid), token, job_token=job)
    return base, make


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="sbvf-review",
        description="Comment on a pull/merge request with only the new SBVF findings.")
    ap.add_argument("path", nargs="?", default=".", help="project folder to scan (default .)")
    ap.add_argument("--platform", choices=("auto", "github", "gitlab"), default="auto")
    ap.add_argument("--base", help="git ref/SHA the change is compared to "
                    "(default: the pull/merge request's base from the CI environment)")
    ap.add_argument("--baseline", metavar="FILE", help="also suppress findings in this baseline")
    ap.add_argument("--diff-by", choices=("line", "file"), default="line",
                    help="'line' (default): findings on changed lines; 'file': in changed files")
    ap.add_argument("--fail-on", choices=FAIL_ON_CHOICES, default="none",
                    help="fail the job if a new finding at/above this severity remains "
                    "(default none = comment only)")
    ap.add_argument("--max-inline", type=int, default=25,
                    help="max inline comments per run; the rest go in the summary (default 25)")
    ap.add_argument("--min-confidence", choices=CONFIDENCE_LEVELS, default="possible",
                    help="only comment inline on findings at/above this confidence: "
                    "'likely' (traced source->sink flow) or 'possible' (pattern/heuristic). "
                    "Lower-confidence findings move to the summary, not dropped, and the "
                    "--fail-on gate still sees them. The bot runs no live confirmation, so "
                    "'proven' normally routes everything to the summary -- 'likely' is the "
                    "useful setting. Default 'possible' applies no filter")
    ap.add_argument("--pr", type=int, help="pull/merge request number (overrides the CI env)")
    ap.add_argument("--api-url", help="API base URL (overrides the CI env; self-hosted)")
    ap.add_argument("--dry-run", action="store_true",
                    help="print what would be posted as JSON; post nothing, need no token")
    ap.add_argument("--require-post", action="store_true",
                    help="exit 3 if the comments could not be posted (default: warn only, "
                    "so a read-only fork-PR token does not fail the build)")
    args = ap.parse_args(argv)

    env = os.environ
    root = os.path.abspath(args.path)
    platform = detect_platform(env) if args.platform == "auto" else args.platform
    if platform is None and not args.dry_run:
        print("[x] could not detect GitHub Actions / GitLab CI; pass --platform "
              "(or --dry-run to preview)", file=sys.stderr)
        return 2
    ctx_base, make = (None, None)
    if platform == "github":
        ctx_base, make = _github_context(env, args, root)
    elif platform == "gitlab":
        ctx_base, make = _gitlab_context(env, args, root)
    base = args.base or ctx_base
    if not base:
        print("[x] no base to compare against: pass --base <ref> (or run on a pull/"
              "merge request so the CI base SHA is available)", file=sys.stderr)
        return 2

    result = scan_path(root)
    if args.baseline:
        try:
            result = apply_baseline(result, load_baseline(args.baseline))
        except (OSError, ValueError) as exc:
            print(f"[x] {exc}", file=sys.stderr)
            return 2
    try:
        changed = changed_lines(git_diff(root, base))
    except RuntimeError as exc:
        print(f"[x] {exc}\n    (the checkout needs full history: fetch-depth: 0 on GitHub, "
              f"GIT_DEPTH: 0 on GitLab)", file=sys.stderr)
        return 2
    result = filter_result(result, changed, by=args.diff_by)
    findings = result["findings"]
    gate = exit_code(findings, args.fail_on)
    conf_note = (f"; inline confidence >= {args.min_confidence}"
                 if args.min_confidence != "possible" else "")
    print(f"[*] {len(findings)} new finding(s) in {len(changed)} changed file(s) "
          f"vs {base[:12]}{conf_note}")

    posted, rejected, post_error = 0, [], None
    try:
        adapter = None if args.dry_run else make()
        existing = adapter.existing_fingerprints() if adapter else set()
        plan = plan_comments(findings, changed, existing, args.max_inline,
                              repo_prefix(root), vendored=result.get("vendored_files"),
                              min_confidence=args.min_confidence)
        if adapter:
            posted, rejected = adapter.post_inline(plan["inline"])
        # Rejected anchors met the confidence threshold, so list them before the
        # below-threshold rows, which can be numerous and would otherwise push a
        # rejected finding past the summary's row cap.
        extra = [i["finding"] for i in rejected] + plan["extra"]
        summary = render_summary(findings, extra, posted, plan["already"], via=VIA,
                                 min_confidence=args.min_confidence,
                                 below_threshold=plan["below_threshold"])
        if adapter:
            adapter.upsert_summary(summary, create=bool(findings))
    except ConfigError as exc:
        print(f"[x] {exc}", file=sys.stderr)
        return 2
    except ApiError as exc:
        post_error = exc
        plan = {"inline": [], "extra": findings, "already": 0, "below_threshold": 0}
        summary = render_summary(findings, findings, 0, 0, via=VIA,
                                 min_confidence=args.min_confidence)

    if args.dry_run:
        print(json.dumps({"inline": [{"path": i["path"], "line": i["line"], "body": i["body"]}
                                     for i in plan["inline"]],
                          "summary": summary, "gate_exit_code": gate}, indent=2))
        return gate
    if post_error is not None:
        print(f"[!] could not post review comments ({post_error}). Common causes: a read-only "
              f"token on a fork pull request, or a token without comment/api scope. "
              f"Findings are printed below instead.", file=sys.stderr)
        print(summary)
        return 3 if args.require_post else gate
    print(f"[*] posted {posted} inline comment(s); {len(rejected)} moved to the summary; "
          f"{plan['already']} already commented")
    return gate


if __name__ == "__main__":
    sys.exit(main())
