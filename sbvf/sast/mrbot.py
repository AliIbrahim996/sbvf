"""Merge/pull-request review bot: core logic (reviewer's "MR/PR bot").

Turns a scan of a change into review comments: one inline comment per *new*
finding on a changed line, plus a single summary comment that is edited in place
on later pushes. It is the glue over pieces that already exist -- diff mode
(:mod:`sbvf.sast.diffscan`), baseline mode (:mod:`sbvf.sast.baseline`) and the
content fingerprint (:func:`sbvf.sast.sarif.finding_fingerprint`).

This module is **pure and stdlib-only** apart from a small HTTP helper: rendering,
planning (what goes inline vs. in the summary), de-duplication and the CI gate are
all unit-testable without a network. The platform specifics (GitHub, GitLab) live
in :mod:`sbvf.sast.mrbot_platforms`; the CLI is :mod:`sbvf.review_bot`.

Idempotency: every inline comment carries a hidden marker with the finding's
fingerprint, so re-running on a new push never re-posts a finding that was already
commented, and the summary comment (found by its own marker) is updated rather than
duplicated. The fingerprint ignores line numbers, so a finding that merely moved is
still recognised.
"""
from __future__ import annotations

import http.client
import json
import re
import subprocess
import urllib.error
import urllib.request
from typing import Dict, List, Optional, Set, Tuple

from .model import CONFIDENCE_RANK, SEVERITY_RANK, confidence_of
from .sarif import finding_fingerprint

FP_MARK = "<!-- sbvf:fp={fp} -->"
FP_RE = re.compile(r"<!--\s*sbvf:fp=([0-9a-f]{16})\s*-->")
SUMMARY_MARK = "<!-- sbvf:summary -->"

MAX_CODE_CHARS = 300          # keep comments small (platforms cap a body at ~64 KiB)
MAX_FIX_STEPS = 3
MAX_SUMMARY_ROWS = 50
FAIL_ON_CHOICES = ("none", "low", "medium", "high", "critical")


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------
def _inline(text: object) -> str:
    """Make *text* safe inside a single-backtick code span."""
    return str(text).replace("`", "'").replace("\n", " ").strip()


def _fence(code: str) -> str:
    """A backtick fence longer than any run of backticks inside *code*."""
    n = 3
    while "`" * n in code:
        n += 1
    return "`" * n


def render_finding_comment(f: Dict) -> str:
    """Markdown body for one inline comment, ending with the hidden fingerprint marker."""
    sev = str(f.get("severity", "")).upper() or "FINDING"
    title = f.get("title") or f.get("vuln", "finding")
    cwe = f.get("cwe", "")
    conf = confidence_of(f)
    out = [f"**{sev} · {conf} confidence — {title}**" + (f" ({cwe})" if cwe else ""), ""]
    if f.get("source") and f.get("sink"):
        out.append(f"Untrusted input from `{_inline(f['source'])}` reaches `{_inline(f['sink'])}`.")
    elif f.get("message"):
        out.append(str(f["message"]).strip())
    code = str(f.get("code", "")).strip()
    if code:
        code = code[:MAX_CODE_CHARS]
        fence = _fence(code)
        out += ["", f"{fence}", code, f"{fence}"]
    fixes = [s for s in (f.get("fix") or []) if s][:MAX_FIX_STEPS]
    if fixes:
        out += ["", "**How to fix**"] + [f"- {s}" for s in fixes]
    if f.get("action"):
        out += ["", f"_Suggested priority: {f['action']}._"]
    out += ["", FP_MARK.format(fp=finding_fingerprint(f))]
    return "\n".join(out)


def severity_counts(findings: List[Dict]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for f in findings:
        s = str(f.get("severity", "low"))
        counts[s] = counts.get(s, 0) + 1
    return counts


def render_summary(findings: List[Dict], extra: List[Dict], posted: int, already: int,
                   *, via: str = "", min_confidence: str = "possible",
                   below_threshold: int = 0) -> str:
    """The single summary comment (edited in place on later runs).

    *findings* is every new finding in the change; *extra* is the subset that could
    not be commented inline (not on a changed line, over the inline cap, below
    *min_confidence*, or rejected by the platform) and is therefore listed here.
    *below_threshold* is how many of those were routed here purely by confidence.
    """
    c = severity_counts(findings)
    lines = [SUMMARY_MARK, "### SBVF security scan", ""]
    if not findings:
        lines.append("No new findings in the lines changed by this request.")
    else:
        parts = [f"{c[s]} {s}" for s in ("critical", "high", "medium", "low") if c.get(s)]
        lines.append(f"**{len(findings)} new finding(s)** in this change — " + ", ".join(parts) + ".")
        notes = []
        if posted:
            notes.append(f"{posted} inline comment(s) posted this run")
        if already:
            notes.append(f"{already} already commented earlier")
        if extra:
            notes.append(f"{len(extra)} listed below")
        if notes:
            lines.append("; ".join(notes) + ".")
        if below_threshold:
            lines.append(f"{below_threshold} below the `{min_confidence}` confidence "
                         f"threshold — listed here, not commented inline.")
    if extra:
        lines += ["", "| Severity | Confidence | Location | Issue |", "|---|---|---|---|"]
        for f in extra[:MAX_SUMMARY_ROWS]:
            lines.append(f"| {f.get('severity', '')} | {confidence_of(f)} "
                         f"| `{_inline(f.get('file', ''))}:{f.get('line', '')}` "
                         f"| {_inline(f.get('title') or f.get('vuln', ''))} |")
        if len(extra) > MAX_SUMMARY_ROWS:
            lines.append(f"| … | | | {len(extra) - MAX_SUMMARY_ROWS} more not shown |")
    if via:
        lines += ["", f"<sub>{via}</sub>"]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Planning and gating
# ---------------------------------------------------------------------------
def plan_comments(findings: List[Dict], changed: Dict[str, Set[int]],
                  existing_fps: Set[str], max_inline: int = 25, prefix: str = "",
                  vendored: Optional[Dict[str, str]] = None,
                  min_confidence: str = "possible") -> Dict:
    """Split *findings* into inline comments to post and a summary-only remainder.

    A finding is skipped if its fingerprint is already in *existing_fps* (or was
    already planned this run), goes inline only when its file and line are among the
    changed lines and the cap isn't reached, and is otherwise listed in the summary.
    *prefix* is the scanned directory's path inside the repository (``''`` at the
    repo root) so the inline ``path`` is repo-relative, as the platforms require.

    *vendored* (the scan's ``vendored_files`` map) reorders the scan so proven and
    first-party findings claim the limited inline slots BEFORE any third-party
    (bundled-library) finding — a stable sort, so severity order is kept within
    each group and nothing is dropped, only moved to the summary.

    *min_confidence* (one of :data:`sbvf.sast.model.CONFIDENCE_LEVELS`) routes any
    finding below that confidence to the summary instead of an inline comment — it
    never claims an inline slot and is never dropped. Unlike ``scan_code
    --min-confidence`` (which hides lower-confidence findings entirely) the bot keeps
    every finding. The bot runs only a static scan, so ``"proven"`` (which needs a
    live confirmation) normally routes everything to the summary; ``"likely"`` is the
    useful setting. The default ``"possible"`` applies no confidence filter: routing
    is unchanged and only the comment's confidence label is new.
    """
    from .vendored import group_rank
    vendored = vendored or {}
    limit = CONFIDENCE_RANK[min_confidence]

    def _below(f: Dict) -> bool:
        return CONFIDENCE_RANK[confidence_of(f)] > limit

    # stable sort: proven -> first-party -> third-party, keeping severity order within
    # each; below-threshold findings sort last within a group, so if two findings share
    # a fingerprint the qualifying one is seen (and commented) first.
    findings = sorted(findings, key=lambda f: (group_rank(f, vendored), _below(f)))
    inline: List[Dict] = []
    extra: List[Dict] = []
    seen = set(existing_fps)
    already = 0
    below_threshold = 0
    for f in findings:
        fp = finding_fingerprint(f)
        if fp in seen:
            already += 1
            continue
        seen.add(fp)
        rel = str(f.get("file", "")).replace("\\", "/")
        line = int(f.get("line", 0) or 0)
        if _below(f):
            below_threshold += 1
            extra.append(f)
        elif line in changed.get(rel, set()) and len(inline) < max_inline:
            inline.append({"finding": f, "path": prefix + rel, "line": line,
                           "body": render_finding_comment(f)})
        else:
            extra.append(f)
    return {"inline": inline, "extra": extra, "already": already,
            "below_threshold": below_threshold}


def exit_code(findings: List[Dict], fail_on: str) -> int:
    """1 when any finding is at or above the *fail_on* severity, else 0.

    Computed over *all* current new findings (not only freshly commented ones), so
    a finding that stays unfixed keeps failing the gate on every push.
    """
    if fail_on == "none" or fail_on not in SEVERITY_RANK:
        return 0
    limit = SEVERITY_RANK[fail_on]
    return 1 if any(SEVERITY_RANK.get(str(f.get("severity", "low")), 9) <= limit
                    for f in findings) else 0


# ---------------------------------------------------------------------------
# Git helper
# ---------------------------------------------------------------------------
def repo_prefix(path: str) -> str:
    """The scanned directory's path inside its git repo (``'svc/'``), or ``''``."""
    try:
        out = subprocess.run(["git", "-C", path, "rev-parse", "--show-prefix"],
                             capture_output=True, text=True, timeout=30)
        return out.stdout.strip().replace("\\", "/") if out.returncode == 0 else ""
    except Exception:
        return ""


# ---------------------------------------------------------------------------
# HTTP (stdlib only)
# ---------------------------------------------------------------------------
class ApiError(Exception):
    """A platform API call failed. ``status`` is 0 for a connection failure. The
    message never contains the token (it is only ever sent in a header)."""

    def __init__(self, status: int, message: str):
        super().__init__(f"HTTP {status}: {message}" if status else message)
        self.status = status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects: urllib would otherwise forward the auth header to wherever
    the server points, which could leak the token to another host."""

    def redirect_request(self, *a, **k):          # noqa: D401
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def http_json(method: str, url: str, headers: Dict[str, str], body: Optional[Dict] = None,
              timeout: int = 30) -> Tuple[int, object, Dict[str, str]]:
    """JSON request -> ``(status, parsed_json_or_None, response_headers)``.

    Raises :class:`ApiError` on a non-2xx status or a connection failure.
    """
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    for k, v in headers.items():
        req.add_header(k, v)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            raw, status, hdrs = resp.read(), resp.status, dict(resp.headers.items())
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace").strip().replace("\n", " ")[:200]
        raise ApiError(exc.code, detail or exc.reason)
    except (OSError, http.client.HTTPException) as exc:
        # URLError is an OSError, but urllib does not wrap a reset or timeout that
        # happens while reading the response, so catch those too: a flaky network must
        # surface as a warning, never as a traceback that hides the findings.
        raise ApiError(0, f"cannot reach the API: {getattr(exc, 'reason', exc)}")
    parsed = None
    if raw:
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except ValueError:
            parsed = None
    return status, parsed, hdrs
