"""Secret scanning in git history (improvement 7.6).

The ordinary scan finds hardcoded secrets in the files that exist *now*. But a
secret that was committed and later deleted is **still leaked**: it stays
recoverable from ``git log`` and lives on in every clone and fork. ``--history``
walks a bounded window of commit history, runs the **same**
``A04-hardcoded-secret`` detection over the lines each commit *added*, and reports
every secret it finds -- flagging whether the value still exists in the working
tree, and telling you to rotate it either way.

Design (mirrors :mod:`sbvf.sast.diffscan`):

* :func:`parse_log` is a pure function over ``git log -p`` text, unit-testable
  with no git repo. It yields, per commit and file, the lines that commit added
  with their new-side line numbers.
* :func:`git_log` is the only git call, kept thin.
* Detection reuses :func:`sbvf.sast.rules.scan_text` with just the hardcoded-secret
  rule, so the file/placeholder/comment vetoes **and the value redaction** apply
  exactly as in the working-tree scan -- the raw credential is never stored.
* :func:`apply_history` merges the hits into a ``scan_path`` result: a secret
  still in the working tree annotates its existing finding; a deleted one becomes a
  new finding. Counts are recomputed.

stdlib only. This module is imported lazily by the CLI and **never** by
:func:`sbvf.sast.engine.scan_path`, so ``import sbvf.sast`` stays clean for the
in-browser (Pyodide) demo.

Limit (deliberate parity with the working-tree scan): detection only covers the
source languages the hardcoded-secret rule has patterns for (py/js/php). A secret
committed only in a ``.env`` / ``.yml`` / ``.json`` file is not matched. Widening
the rule is out of scope for this change; the limit is documented in the README.
"""
from __future__ import annotations

import os
import re
import subprocess
from typing import Dict, List, Optional, Tuple

from .repo import _git_env

# A commit header line we emit via --format, prefixed with US (unit separator,
# 0x1f) so it can never collide with real diff or source content.
_SEP = "\x1f"
_FORMAT = _SEP + "%H %aI"

# A hunk header: @@ -oldStart[,oldLen] +newStart[,newLen] @@
_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")

DEFAULT_MAX_COMMITS = 200

# One file's added lines inside one commit: (sha, iso_date, path, [(lineno, text)]).
Block = Tuple[str, str, str, List[Tuple[int, str]]]


def _strip_prefix(path: str) -> str:
    """Drop a leading ``a/`` or ``b/`` git diff prefix and normalise separators."""
    if path.startswith(("a/", "b/")):
        path = path[2:]
    return path.replace("\\", "/")


def parse_log(text: str) -> List[Block]:
    """Parse ``git log -p`` text (with the :data:`_FORMAT` header) into blocks.

    Returns one :data:`Block` per (commit, file) that has at least one added line,
    in ``git log`` order (newest commit first). Only lines on the *new* side
    (added with ``+``) are recorded, with their new-file line numbers taken from
    the ``@@ ... +start,len @@`` hunk headers -- the same way
    :func:`sbvf.sast.diffscan.changed_lines` does. Deleted files
    (``+++ /dev/null``), pure deletions and binary sections contribute nothing.
    """
    blocks: List[Block] = []
    sha = date = ""
    cur_file: Optional[str] = None
    cur_lines: List[Tuple[int, str]] = []
    new_line = 0
    in_hunk = False

    def flush_file():
        nonlocal cur_file, cur_lines
        if cur_file is not None and cur_lines:
            blocks.append((sha, date, cur_file, cur_lines))
        cur_file, cur_lines = None, []

    for raw in text.splitlines():
        if raw.startswith(_SEP):                       # new commit header
            flush_file()
            in_hunk = False
            header = raw[len(_SEP):].strip()
            parts = header.split(" ", 1)
            sha = parts[0]
            date = parts[1].strip() if len(parts) > 1 else ""
            continue
        if raw.startswith("diff --git "):              # new file section
            flush_file()
            in_hunk = False
            continue
        if raw.startswith("@@"):
            m = _HUNK.match(raw)
            if m:
                new_line = int(m.group(1))
                in_hunk = True
            continue
        if not in_hunk:
            # Header territory: only here do "+++ " lines name a file.
            if raw.startswith("+++ "):
                flush_file()
                target = raw[4:].split("\t", 1)[0].strip()
                cur_file = None if target == "/dev/null" else _strip_prefix(target)
            continue
        # Hunk body: first char is the diff marker; the rest is content.
        if cur_file is None:
            continue
        marker = raw[:1]
        if marker == "+":
            cur_lines.append((new_line, raw[1:]))
            new_line += 1
        elif marker == "-":
            pass                                       # old side only
        elif marker == "\\":
            pass                                       # "\ No newline at end of file"
        else:
            new_line += 1                              # context advances new side
    flush_file()
    return blocks


def git_log(root: str, max_commits: int = DEFAULT_MAX_COMMITS) -> str:
    """Return ``git log -p`` text for the last *max_commits* commits, rooted at *root*.

    ``-U0`` keeps only changed lines; ``--relative`` makes paths relative to *root*
    (so they line up with finding paths whether *root* is the repo root or a
    subdirectory); ``core.quotepath=off`` keeps non-ASCII paths readable. Raises
    :class:`RuntimeError` with git's stderr on failure.
    """
    cmd = ["git", "-c", "core.quotepath=off", "-C", root, "log",
           f"--max-count={int(max_commits)}", "-p", "-U0", "--no-color",
           "--no-ext-diff", "--relative", f"--format={_FORMAT}"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", env=_git_env())
    except FileNotFoundError as exc:                   # git not installed
        raise RuntimeError(f"git is required for --history but was not found: {exc}")
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"git log failed: {msg}")
    return proc.stdout


def is_shallow(root: str) -> bool:
    """True if *root* is a shallow clone (so history is incomplete)."""
    try:
        proc = subprocess.run(["git", "-C", root, "rev-parse",
                               "--is-shallow-repository"],
                              capture_output=True, text=True, env=_git_env())
    except FileNotFoundError:
        return False
    return proc.stdout.strip() == "true"


def _current_contents(root: str, rel: str, cache: Dict[str, Optional[str]]) -> Optional[str]:
    """Current working-tree text of *rel* under *root*, or ``None`` if it is gone."""
    if rel in cache:
        return cache[rel]
    try:
        with open(os.path.join(root, rel), "r", encoding="utf-8", errors="replace") as fh:
            cache[rel] = fh.read()
    except OSError:
        cache[rel] = None          # file no longer exists
    return cache[rel]


def scan_history(root: str, max_commits: int = DEFAULT_MAX_COMMITS) -> Tuple[List[Dict], Dict]:
    """Scan *root*'s git history for hardcoded secrets.

    Returns ``(hits, meta)``. Each hit is a dict with a **redacted** ``code``/
    ``sink``/``how`` (the raw value is never kept), plus ``file``, ``line``,
    ``first_commit``/``first_date`` (the oldest commit that added that exact value)
    and ``live`` (whether the exact value is still present in the working tree).
    ``meta`` records ``commits_scanned``, ``shallow`` and totals.

    Only files the working-tree scan would analyze are considered
    (:func:`sbvf.sast.detect.is_source_path`), so coverage stays in parity. Secrets
    are de-duplicated by the *actual value*, so rotating a key in place (same
    variable, new value) is two distinct secrets — the old value is still reported
    for rotation even though the line looks unchanged after redaction.
    """
    # Imported here (not at module top) so a Pyodide import of sbvf.sast never
    # pulls the rule engine through this module.
    from .rules import RULES, scan_text, _lang
    from .detect import is_source_path

    rule = next((r for r in RULES if r.id == "A04-hardcoded-secret"), None)
    if rule is None:                                   # pragma: no cover - defensive
        raise RuntimeError("A04-hardcoded-secret rule not found in RULES")

    text = git_log(root, max_commits)
    blocks = parse_log(text)
    commits = {sha for sha, _d, _f, _l in blocks}
    content_cache: Dict[str, Optional[str]] = {}

    # key (path, raw value) -> hit, keeping the OLDEST introducing commit. git log is
    # newest-first, so a key seen again later is an older commit; overwrite the commit
    # fields to end on the oldest. The raw value is used only as a dict key and for
    # the liveness test; it is never stored on the hit.
    by_key: Dict[Tuple[str, str], Dict] = {}
    for sha, date, path, lines in blocks:
        if not is_source_path(path):                   # parity with working-tree scan
            continue
        lang = _lang(path)
        source = "\n".join(t for _ln, t in lines)
        for f in scan_text(path, source, rules=[rule]):
            real_line = lines[f.line - 1][0] if 1 <= f.line <= len(lines) else 0
            raw_line = lines[f.line - 1][1] if 1 <= f.line <= len(lines) else ""
            m = rule.match(lang, raw_line)             # re-match to recover the value
            val = m.groupdict().get("val") if m else None
            if not val:                                # no value to track/redact
                continue
            cur = _current_contents(root, path, content_cache)
            live = cur is not None and val in cur
            key = (path, val)
            prev = by_key.get(key)
            if prev is None:
                by_key[key] = {
                    "file": path, "line": real_line,
                    "code": f.code, "sink": f.sink, "how": f.how,
                    "first_commit": sha, "first_date": date, "live": live,
                }
            else:
                prev["first_commit"] = sha             # older introduction wins
                prev["first_date"] = date
                prev["line"] = real_line

    hits = list(by_key.values())
    meta = {
        "commits_scanned": len(commits),
        "max_commits": int(max_commits),
        "shallow": is_shallow(root),
        "secrets_in_history": len(hits),
    }
    return hits, meta


def apply_history(result: Dict, hits: List[Dict], meta: Dict) -> Dict:
    """Merge history *hits* into a :func:`scan_path` *result*.

    A hit whose value is **still live** in the working tree annotates its existing
    hardcoded-secret finding (matched by file + redacted code) with a ``history``
    block ({first_commit, first_date}); no duplicate is added. A hit that is **gone
    from the working tree** was committed and later deleted: a new
    ``hardcoded_secret`` finding is appended, carrying ``history`` and
    ``deleted_from_worktree: True``. Liveness comes from :func:`scan_history` (the
    exact value), not from re-matching here, so this is correct even after the
    caller's filters (``--diff`` / ``--baseline``) have run. Counts are recomputed;
    a ``history`` summary block is attached.
    """
    from .engine import counts_of_dicts
    from .model import Finding

    findings = list(result.get("findings", []))
    # Index existing working-tree secret findings by (file, code) for annotation.
    wt_index: Dict[Tuple[str, str], Dict] = {}
    for f in findings:
        if f.get("vuln") == "hardcoded_secret":
            wt_index[(str(f.get("file", "")).replace("\\", "/"), f.get("code", ""))] = f

    deleted = 0
    still_present = 0
    for hit in hits:
        hist = {"first_commit": hit["first_commit"], "first_date": hit["first_date"]}
        if hit["live"]:
            # Still present: annotate its working-tree finding if that finding is
            # in the (possibly filtered) result; either way it is not a new leak.
            existing = wt_index.get((hit["file"], hit["code"]))
            if existing is not None:
                existing["history"] = hist
            still_present += 1
            continue
        deleted += 1
        short = hit["first_commit"][:12]
        f = Finding(
            vuln="hardcoded_secret", file=hit["file"], line=hit["line"],
            sink=hit["sink"], source=f"git history (commit {short})",
            framework="", code=hit["code"], column=1, method="",
            rule="A04-hardcoded-secret",
            message="A secret was committed to git history and later removed from "
                    "the working tree. It remains recoverable from history (git log, "
                    "any clone or fork) and must be rotated.",
            how=f"Committed in {short} ({hit['first_date']}) at "
                f"{hit['file']}:{hit['line']}, later deleted. {hit['how']}")
        d = f.to_dict()
        d["history"] = hist
        d["deleted_from_worktree"] = True
        findings.append(d)

    out = dict(result)
    out["findings"] = findings
    out["counts"] = counts_of_dicts(findings)
    out["history"] = {
        "commits_scanned": meta["commits_scanned"],
        "max_commits": meta["max_commits"],
        "shallow": meta["shallow"],
        "secrets_in_history": meta["secrets_in_history"],
        "deleted_secrets": deleted,
        "still_in_worktree": still_present,
    }
    return out
