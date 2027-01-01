"""Classify which files that carry findings are third-party ("vendored") code.

Separating findings in a bundled library from the application's own code lets a
report show first-party issues first and group the library noise ("third-party
code: update the library") without hiding anything — totals, severity counts and
the exit code are unchanged, and the grouping is computed at render time from the
map this module produces.

Classification is by EVIDENCE, never by share of findings (a file with many
findings is not "probably a library"):

* **Strong path** — a path segment only third-party trees use: ``third_party`` /
  ``thirdparty``, ``bower_components``, ``node_modules``, or a Yii
  ``protected/extensions/<pkg>``. Enough on its own.
* **Corroboration-needed path** — ``vendor`` / ``vendors``, ``lib`` / ``libs`` /
  ``libraries``, ``plugins`` also occur in first-party code ("suppliers", a utils
  library, a WordPress plugin you wrote). Group only when the package directory
  also holds a LICENSE / COPYING / VERSION file or a package manifest, or one of
  its files carries a library banner.
* **Banner only** — a lone vendored file outside any such directory (e.g.
  ``web/js/source/jquery.js``) is grouped only when it carries a library banner:
  a name AND a version on one line near the top, plus a licence name or URL. A
  bare copyright line, or a WordPress-style header with ``Version:`` and
  ``License:`` on separate lines, is NOT a banner.

A file carrying a PROVEN (live-confirmed) finding is never grouped, however it is
pathed — a confirmed exploit is reported first-party regardless.
"""
from __future__ import annotations

import os
import re
from typing import Dict, List

from .model import confidence_of

# --- path evidence --------------------------------------------------------- #
# Segments that only third-party code uses — strong enough on their own.
_STRONG_SEGMENTS = {"third_party", "thirdparty", "bower_components", "node_modules"}
# Segments that first-party code also uses — need corroboration (a licence /
# manifest / banner in the package directory).
_WEAK_SEGMENTS = {"vendor", "vendors", "lib", "libs", "libraries", "plugins"}

# --- package-directory corroboration --------------------------------------- #
_LICENSE_FILE = re.compile(r"^(?:licen[sc]e|copying|notice|authors|version)(?:[.\-].*)?$", re.I)
_MANIFEST_FILE = {"package.json", "composer.json", "bower.json", "composer.lock",
                  "package-lock.json", "bower.lock", "pyproject.toml", "setup.py"}

# --- library banner -------------------------------------------------------- #
# A dotted version (1.2, 1.2.3, v3.6.0) — a bare year like 2013 does not count.
_VERSION = re.compile(r"\bv?\d+\.\d+(?:\.\d+)?\b")
# A licence name or URL anywhere near the top.
_LICENCE_HINT = re.compile(
    r"\b(?:MIT|BSD|Apache|GPL|LGPL|AGPL|MPL|ISC|Zlib|WTFPL|Unlicense|licen[sc]e)\b|"
    r"https?://\S*licen[sc]e|/licen[sc]e\b", re.I)
# Words that are never a library name when they sit before a version on a line —
# stop-words plus the openers of a "Requires PHP 7.4.0" / "Tested up to 6.1" prose
# clause that happens to be capitalised.
_NOT_A_NAME = {"version", "v", "ver", "rev", "revision", "release", "build",
               "copyright", "author", "date", "updated", "since", "the", "a", "an",
               "requires", "tested", "compatible", "based", "php"}
_SEP_TAIL = re.compile(r"[\s\-|\u2013\u2014]+$")    # name/version separators to trim (NOT ':': keeps "API: 2.0" out)
_HEAD_BYTES = 4096
_HEAD_LINES = 40            # a licence hint may sit anywhere in the head
_BANNER_SCAN_LINES = 12     # the name + version line must be near the very top
_MAX_BANNER_WORDS = 8       # a banner's name has few words; a prose clause has many


def _head_lines(abspath: str) -> List[str]:
    try:
        with open(abspath, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(_HEAD_BYTES).splitlines()[:_HEAD_LINES]
    except OSError:
        return []


def _nameish(word: str) -> bool:
    """A library-name token: has an uppercase letter or a dot (jQuery, UI, Node.js),
    and is not a stop-word. A lower-case prose word ("from", "starting") is not, and
    neither is a ``Label:`` key ("Version:", "API:") — a colon-terminated token marks
    a "key: value" header line, not a library name."""
    if word.rstrip().endswith(":"):
        return False
    w = word.strip(".,:;()[]{}\"'")
    if not w or w.lower() in _NOT_A_NAME:
        return False
    return any(c.isupper() for c in w) or "." in w


def _has_banner(abspath: str) -> bool:
    """Whether the head of *abspath* reads as a third-party library banner.

    Requires a licence hint in the head AND, within the first few lines, a line
    whose text BEFORE a dotted version reads as a library name: a few tokens, each
    name-like (``jQuery JavaScript Library v1.12.4``, ``jQuery UI - v1.12.1``). This
    keeps out a prose sentence that happens to contain a dotted number (a doc
    comment's "decoded starting from 1.1.4", even "from v1.1.4") and a WordPress
    header's "Requires PHP 7.4.0" / "Version:" lines, which are not library names.
    """
    lines = _head_lines(abspath)
    if not lines:
        return False
    if not any(_LICENCE_HINT.search(ln) for ln in lines):
        return False
    for ln in lines[:_BANNER_SCAN_LINES]:
        m = _VERSION.search(ln)
        if not m:
            continue
        before = ln[:m.start()].lstrip().lstrip("/*!#;-").strip()
        before = _SEP_TAIL.sub("", before)              # trim "jQuery UI - " → "jQuery UI"
        words = before.split()
        if not words or len(words) > _MAX_BANNER_WORDS:  # empty, or a long prose clause
            continue
        # Every word before the version must read as a library name: "jQuery
        # JavaScript Library" passes, "decoded starting from" (lower-case) and
        # "Requires PHP" (stop-word) do not.
        if all(_nameish(w) for w in words):
            return True
    return False


def _package_corroborated(pkg_abspath: str, finding_abspath: str) -> bool:
    """A licence/manifest file in the package dir, or a banner in the file."""
    try:
        for entry in os.listdir(pkg_abspath):
            if _LICENSE_FILE.match(entry) or entry in _MANIFEST_FILE \
                    or entry.endswith(".gemspec"):
                return True
    except OSError:
        pass
    return _has_banner(finding_abspath)


def _segments(relpath: str) -> List[str]:
    return [s for s in relpath.replace("\\", "/").split("/") if s]


def _reason(root: str, relpath: str) -> str:
    """A short reason string if *relpath* (relative to *root*) is third-party, else ""."""
    segs = _segments(relpath)
    lower = [s.lower() for s in segs]

    # Yii-style protected/extensions/<pkg> — strong.
    for i in range(len(lower) - 1):
        if lower[i] == "protected" and lower[i + 1] == "extensions":
            return "third-party path: protected/extensions/"

    # Strong single-segment evidence.
    for i, s in enumerate(lower):
        if s in _STRONG_SEGMENTS:
            return f"third-party path: {segs[i]}/"

    # Corroboration-needed segments: require a licence/manifest/banner in the
    # package directory (<...>/<segment>/<pkg>), so a first-party "vendors/views.py"
    # or a WordPress plugin you wrote is not grouped.
    for i, s in enumerate(lower):
        if s in _WEAK_SEGMENTS and i + 1 < len(segs):
            pkg_rel = os.path.join(*segs[:i + 2])
            pkg_abs = os.path.join(root, pkg_rel)
            if _package_corroborated(pkg_abs, os.path.join(root, *segs)):
                return f"third-party library: {segs[i]}/{segs[i + 1]}"

    # A lone vendored file anywhere else — banner only.
    if _has_banner(os.path.join(root, *segs)):
        return "third-party library (banner)"
    return ""


def group_rank(f: Dict, vendored_files: Dict[str, str]) -> int:
    """Ordering rank for one finding: 0 proven (anywhere), 1 first-party,
    2 third-party (a non-proven finding in a bundled-library file). Consumers sort
    by this BEFORE truncating so library noise never evicts a first-party finding.
    The scope LABEL is separate — a file's membership in *vendored_files* — so a
    finding confirmed later inside a library still reads as third-party code."""
    if confidence_of(f) == "proven":
        return 0
    return 2 if f.get("file") in vendored_files else 1


def group_findings(findings: List[Dict], vendored_files: Dict[str, str]):
    """Partition *findings* into ``(proven, first_party, third_party)``, preserving
    the incoming order within each bucket.

    A finding in a third-party file is grouped as third-party UNLESS it is proven
    (a live-confirmed exploit is reported first, whatever file it is in). Consumers
    render these in order — proven, then first-party, then the third-party group —
    and reorder BEFORE any output truncation so library noise never pushes a
    first-party finding out of a capped list. Nothing is hidden and no total changes.
    """
    proven: List[Dict] = []
    first: List[Dict] = []
    third: List[Dict] = []
    for f in findings:
        if confidence_of(f) == "proven":
            proven.append(f)
        elif f.get("file") in vendored_files:
            third.append(f)
        else:
            first.append(f)
    return proven, first, third


def severity_tally(findings: List[Dict]) -> str:
    """A compact ``2 high, 1 medium`` style tally for a group header (worst first)."""
    order = ("critical", "high", "medium", "low", "info")
    counts: Dict[str, int] = {}
    for f in findings:
        counts[f.get("severity", "info")] = counts.get(f.get("severity", "info"), 0) + 1
    parts = [f"{counts[s]} {s}" for s in order if counts.get(s)]
    return ", ".join(parts) if parts else f"{len(findings)}"


def classify_vendored(root: str, findings: List[Dict], *,
                      single_file: bool = False) -> Dict[str, str]:
    """Map ``{relative_path: reason}`` for the files with findings that are
    third-party code. Files with a PROVEN finding are never included; a single-file
    scan target is never classified (there is nothing to separate it from)."""
    if single_file or not findings:
        return {}
    proven = {f.get("file") for f in findings if confidence_of(f) == "proven"}
    candidates = {f.get("file") for f in findings} - proven - {None, ""}
    out: Dict[str, str] = {}
    for rel in sorted(candidates):
        reason = _reason(root, rel)
        if reason:
            out[rel] = reason
    return out
