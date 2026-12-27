"""Tool-vs-tool comparison: SBVF vs free scanners on the same third-party apps.

The third-party benchmark (:mod:`sbvf.sast.thirdparty_benchmark`) measures how many
of each real app's *documented* vulnerability classes SBVF recovers. A reviewer's
fair next question is: *how does that compare to established free scanners?* This
script answers it by running each comparator over the **same clone** of each app,
scoring it with the **same** :func:`~sbvf.sast.thirdparty_benchmark.match` function
and the **same** expected-class lists, and printing a side-by-side table.

Comparators (each a pinned Docker image, run offline):

* **Semgrep OSS** — multi-language; runs on every app.
* **Bandit** (PyCQA) — Python only; runs on the Python apps.
* **njsscan** (OpenSecurity) — JavaScript only; runs on the JS apps.

Design choices, fixed before the first run so results cannot be tuned after the fact:

* **Same checkout, same scorer.** Each app is cloned once; ``scan_path`` (SBVF) and
  every applicable comparator run over that directory, and all outputs are scored by
  the identical ``match()``. SBVF is re-run here rather than copied from the snapshot.
* **One CWE -> class map, applied to every tool.** Each tool tags findings with a CWE;
  we translate those CWEs into SBVF's class taxonomy with a single table built by
  inverting :data:`sbvf.sast.model.VULN_INFO`, plus two hierarchy synonyms chosen up
  front (CWE-77 -> command_injection, the parent of CWE-78; CWE-95 -> code_injection,
  eval injection under CWE-94). A CWE with no entry in the table is dropped and
  counted, never silently reclassified. The one per-tool exception is Bandit, whose
  ``exec``/``eval`` rules (B102/B307) are tagged CWE-78 by Bandit itself though they
  are code injection, not OS-command injection; those two test-ids are mapped to
  ``code_injection`` (see :data:`_BANDIT_TESTID_OVERRIDE`). The override is declared
  here, once, so it cannot flatter a tool after the fact.
* **Same file scope.** SBVF's engine skips some directories; the comparators do not
  know that, so every tool's findings — SBVF's included — are passed through one shared
  path post-filter (:data:`EXCLUDES`), rather than three different ``--exclude``
  syntaxes, so all tools are scored on the same files. (Semgrep is additionally given
  the same dirs as ``--exclude`` flags, which only speeds it up; the post-filter is the
  scorer, and for SBVF it is a no-op because the engine already skips those dirs.)
* **Language applicability.** A single-language tool is only scored on apps in its
  language (:data:`APP_LANGS`); on any other app it is ``n/a`` — never counted as a
  miss. Each tool is always compared with SBVF on the *same subset* of apps it could
  scan, so the two recalls share a denominator. (njsscan does not scan ``.ts``, verified
  against the image, so Juice Shop — whose marked sink is TypeScript — is ``n/a`` for it,
  not a miss.)
* **One ground-truth alias, declared up front.** DVNA's documented ``code_injection`` is
  its "math.js eval / node-serialize RCE". A tool that flags the node-serialize sink
  tags it CWE-502 (``insecure_deserialization``), a real SBVF class but not DVNA's
  documented one, so it would earn no credit for a bug it genuinely found. So on DVNA
  only, an ``insecure_deserialization`` finding also satisfies ``code_injection``
  (:data:`APP_CLASS_ALIASES`), applied to every tool including SBVF. CWE-502 is *not*
  remapped globally. Fixed before the run; it raises Semgrep's DVNA score, disclosed in
  the snapshot.
* **Pinned tools, recorded run date.** Every image is pinned by digest and run with
  telemetry off; tool versions are captured. Bandit and njsscan carry their rules in the
  image, but Semgrep fetches its ``p/default`` pack from the registry at run time and
  those packs drift, so the run date is recorded. No rules are vendored into this repo.

Needs Docker (the pinned images) and network — to clone the apps, and for Semgrep to
fetch its ruleset — so, like the benchmark it extends, this is a documented command and
a committed snapshot, not a CI gate.

    py -3.12 benchmarks/semgrep_compare.py [--only dvwa,juiceshop] [--json out.json]
    py -3.12 benchmarks/semgrep_compare.py [--tools semgrep,bandit,njsscan]
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
from typing import Callable, Dict, List, Optional, Set, Tuple

# This script lives in benchmarks/ (outside the sbvf package) precisely so the
# dependency only ever points one way: benchmarks -> sbvf, never the reverse, which
# keeps the pip-installable core stdlib-only. Make the repo root importable.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sbvf.sast import detect  # noqa: E402
from sbvf.sast.js import JS_EXT  # noqa: E402
from sbvf.sast.engine import scan_path  # noqa: E402
from sbvf.sast.model import VULN_INFO  # noqa: E402
from sbvf.sast.repo import clone_repo, remove_tree  # noqa: E402
from sbvf.sast.thirdparty_benchmark import (  # noqa: E402
    TARGETS, _checkout_ref, _head_sha, match,
)

# Pinned comparator images (pull + `docker inspect --format '{{index .RepoDigests 0}}'`
# to refresh a digest). Overridable per tool on the command line. The Semgrep digest is
# the same one the committed snapshot used (Semgrep 1.189.0), so re-running reproduces it;
# Bandit 1.9.4 and njsscan v1.0.2 carry their rules in the image.
DEFAULT_SEMGREP_IMAGE = ("semgrep/semgrep@sha256:"
                         "2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40")
DEFAULT_BANDIT_IMAGE = ("ghcr.io/pycqa/bandit/bandit@sha256:"
                        "c2462cf6a5259b8b7129dda9880003afd1a4956bfe472fac0f503bc11e0f59d1")
DEFAULT_NJSSCAN_IMAGE = ("opensecurity/njsscan@sha256:"
                         "a8059d8dc35f4fddf18e5ec4a00ee9e5f125edf8d6de56a87730bb864ff1210c")
DEFAULT_IMAGE = DEFAULT_SEMGREP_IMAGE          # back-compat alias
DEFAULT_CONFIG = "p/default"

# Language of each app's documented sinks, so a single-language tool is scored only
# where it could apply. Semgrep (languages=None) runs everywhere.
APP_LANGS: Dict[str, Set[str]] = {
    "dvna": {"js"},         # Express + EJS (JavaScript)
    "dsvw": {"python"},     # single-file Python
    "dvwa": {"php"},        # PHP
    "juiceshop": {"ts"},    # the marked sink is TypeScript (njsscan is JS-only -> n/a)
}

# Bandit tags exec (B102) and eval (B307) as CWE-78, but both are code injection in
# the Python interpreter, not OS-command injection. Decided here, before any run.
_BANDIT_TESTID_OVERRIDE: Dict[str, str] = {"B102": "code_injection",
                                           "B307": "code_injection"}

# Per-app ground-truth aliases: on this app, a finding of the key class also satisfies
# the value (expected) class. DVNA's documented code_injection is "math.js eval /
# node-serialize RCE"; the node-serialize sink is tagged CWE-502
# (insecure_deserialization), so without this a tool that found it earns no credit.
# Applied to every tool including SBVF; CWE-502 is not remapped globally. Fixed up front.
APP_CLASS_ALIASES: Dict[str, Dict[str, str]] = {
    "dvna": {"insecure_deserialization": "code_injection"},
}


def _apply_aliases(findings: List[Dict], app_name: str) -> List[Dict]:
    """Add an aliased copy of any finding whose class satisfies another expected class
    for *app_name* (see :data:`APP_CLASS_ALIASES`). The original is kept too, so no
    finding is lost; the alias only lets it also match the documented class."""
    alias = APP_CLASS_ALIASES.get(app_name)
    if not alias:
        return findings
    out = list(findings)
    for f in findings:
        tgt = alias.get(f.get("vuln"))
        if tgt:
            out.append({**f, "vuln": tgt})
    return out

# Directories SBVF's engine never scans. SKIP_DIRS are pruned for every language;
# JS_ASSET_DIRS are skipped for JS/TS source. The comparators have no such notion, so
# every comparator's findings are filtered to exclude the union, keeping all tools on
# the same files (e.g. Juice Shop's deliberately-vulnerable `data/static/codefixes`
# training snippets that SBVF skips would otherwise hand a comparator unearned recall).
EXCLUDES: List[str] = sorted(detect.SKIP_DIRS | detect.JS_ASSET_DIRS)


def _cwe_int(raw) -> Optional[int]:
    """Parse the integer out of a CWE value: a string like ``"CWE-89"`` / ``"CWE-89: .."``
    or a bare ``int`` / numeric string (Bandit's ``issue_cwe.id`` is a bare int)."""
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw
    m = re.search(r"CWE[-_\s]?(\d+)", str(raw), re.IGNORECASE)
    if m:
        return int(m.group(1))
    s = str(raw).strip()
    return int(s) if s.isdigit() else None


def build_cwe_map() -> Dict[int, str]:
    """CWE number -> SBVF class, by inverting VULN_INFO plus two hierarchy synonyms.

    The synonyms are decided here, once, so a post-hoc tweak can't flatter any tool:
    CWE-77 (command injection, the parent of the CWE-78 SBVF records) and CWE-95 (eval
    injection, a child of the CWE-94 SBVF records).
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


def _strip_prefix(path: str) -> str:
    """Make a tool's path repo-relative so it matches SBVF's ``file`` substrings."""
    p = str(path).replace("\\", "/")
    for pre in ("/src/", "src/", "./"):
        if p.startswith(pre):
            p = p[len(pre):]
            break
    return p


def _scanned_by_sbvf(path: str) -> bool:
    """Mirror SBVF's own file-selection (sbvf.sast.detect): SKIP_DIRS prune every
    language, while JS_ASSET_DIRS and the JS skip-suffixes (.min.js, .d.ts, .spec.ts, …)
    prune only JS/TS files. A PHP or Python file under e.g. ``static/`` is still scanned
    by SBVF, so it must not be filtered out of a comparator's findings either."""
    p = str(path).replace("\\", "/")
    parts = set(p.split("/"))
    if parts & detect.SKIP_DIRS:
        return False
    if p.endswith(JS_EXT):
        if p.endswith(detect.JS_SKIP_SUFFIX):
            return False
        if parts & detect.JS_ASSET_DIRS:
            return False
    return True


def _apply_excludes(findings: List[Dict]) -> List[Dict]:
    """One shared post-filter for every tool, SBVF included, keeping only findings in
    files SBVF actually scans (see :func:`_scanned_by_sbvf`). For SBVF it is a no-op by
    construction; for the comparators it removes the asset/vendor/minified files SBVF
    skips, so all tools are scored on the same files."""
    return [f for f in findings if _scanned_by_sbvf(f.get("file", ""))]


# --------------------------------------------------------------------------- Semgrep

def _result_cwes(result: Dict) -> Set[int]:
    """CWE numbers tagged on one Semgrep result (``metadata.cwe`` may be str or list)."""
    meta = ((result.get("extra") or {}).get("metadata") or {})
    raw = meta.get("cwe")
    if raw is None:
        return set()
    items = raw if isinstance(raw, list) else [raw]
    nums = {_cwe_int(x) for x in items}
    return {n for n in nums if n is not None}


def normalize_semgrep(data: Dict, cwe_map: Dict[int, str] = CWE_MAP) -> Tuple[List[Dict], Dict]:
    """Translate Semgrep JSON into ``{vuln, file, line}`` findings in SBVF's taxonomy.

    Returns ``(findings, info)`` where *info* carries diagnostics: the number of raw
    results, how many were dropped because none of their CWEs map into SBVF's taxonomy,
    the set of unmapped CWE numbers seen, and Semgrep's own error count (parse failures
    depress recall and must be visible).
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
        "version": data.get("version", ""),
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


# ---------------------------------------------------------------------------- Bandit

def _docker_json_to_file(abs_dir: str, image: str, tool_args: List[str],
                         out_name: str, timeout: int = 3600) -> Dict:
    """Run a Docker tool that writes its JSON report to ``/src/<out_name>`` and return
    the parsed report. Exit code is ignored on purpose — Bandit and njsscan exit 1 when
    they find issues, so success is judged by a parseable report, not the exit code.
    """
    abs_dir = os.path.abspath(abs_dir)
    out_host = os.path.join(abs_dir, out_name)
    cmd = (["docker", "run", "--rm", "-v", f"{abs_dir}:/src", "-w", "/src", image]
           + tool_args)
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if not os.path.exists(out_host):
        raise RuntimeError(f"{image.split('@')[0]} wrote no report (exit "
                           f"{proc.returncode}): {proc.stderr.strip()[:400]}")
    try:
        with open(out_host, encoding="utf-8") as fh:
            return json.load(fh)
    finally:
        try:
            os.remove(out_host)
        except OSError:
            pass


def run_bandit(abs_dir: str, image: str = DEFAULT_BANDIT_IMAGE) -> Dict:
    """Run the pinned Bandit image recursively over *abs_dir* (Python only)."""
    return _docker_json_to_file(
        abs_dir, image,
        ["-f", "json", "-o", "/src/_sbvf_bandit.json", "-r", "/src"],
        "_sbvf_bandit.json")


def normalize_bandit(data: Dict, cwe_map: Dict[int, str] = CWE_MAP) -> Tuple[List[Dict], Dict]:
    """Translate Bandit JSON into SBVF-taxonomy findings.

    Bandit's ``issue_cwe.id`` is a bare integer. ``exec``/``eval`` (B102/B307) are
    re-tagged to ``code_injection`` per :data:`_BANDIT_TESTID_OVERRIDE`; every other
    rule uses its native CWE.
    """
    findings: List[Dict] = []
    unmapped: Set[int] = set()
    dropped = 0
    results = data.get("results", []) or []
    for r in results:
        tid = r.get("test_id", "")
        cls = _BANDIT_TESTID_OVERRIDE.get(tid)
        cwe = _cwe_int((r.get("issue_cwe") or {}).get("id"))
        if cls is None:
            cls = cwe_map.get(cwe) if cwe is not None else None
        if cls is None:
            dropped += 1
            if cwe is not None:
                unmapped.add(cwe)
            continue
        findings.append({"vuln": cls,
                         "file": _strip_prefix(r.get("filename", "")),
                         "line": int(r.get("line_number") or 0)})
    errs = data.get("errors", []) or []
    info = {
        "raw_results": len(results),
        "dropped_unmapped": dropped,
        "unmapped_cwes": sorted(unmapped),
        "errors": len(errs),
        "error_details": [{"type": "error", "path": _strip_prefix(e.get("filename", ""))}
                          for e in errs],
        "version": "",   # Bandit's JSON omits its version; the pinned digest is the pin
    }
    return findings, info


# --------------------------------------------------------------------------- njsscan

def run_njsscan(abs_dir: str, image: str = DEFAULT_NJSSCAN_IMAGE) -> Dict:
    """Run the pinned njsscan image over *abs_dir* (JavaScript only)."""
    return _docker_json_to_file(
        abs_dir, image,
        ["--json", "-o", "/src/_sbvf_njsscan.json", "/src"],
        "_sbvf_njsscan.json")


def normalize_njsscan(data: Dict, cwe_map: Dict[int, str] = CWE_MAP) -> Tuple[List[Dict], Dict]:
    """Translate njsscan JSON into SBVF-taxonomy findings. njsscan reports two
    independent sections — ``nodejs`` and ``templates`` (EJS etc.) — and both are read,
    or the template XSS is lost. Each rule carries ``metadata.cwe`` as a ``"CWE-NN: .."``
    string and lists one or more ``files`` with ``match_lines``.
    """
    findings: List[Dict] = []
    unmapped: Set[int] = set()
    dropped = 0
    raw = 0
    for section in ("nodejs", "templates"):
        for _rule, info in (data.get(section) or {}).items():
            cwe = _cwe_int((info.get("metadata") or {}).get("cwe", ""))
            cls = cwe_map.get(cwe) if cwe is not None else None
            for fe in info.get("files", []) or []:
                raw += 1
                if cls is None:
                    dropped += 1
                    if cwe is not None:
                        unmapped.add(cwe)
                    continue
                line = int((fe.get("match_lines") or [0])[0])
                findings.append({"vuln": cls,
                                 "file": _strip_prefix(fe.get("file_path", "")),
                                 "line": line})
    errs = data.get("errors", []) or []
    info = {
        "raw_results": raw,
        "dropped_unmapped": dropped,
        "unmapped_cwes": sorted(unmapped),
        "errors": len(errs),
        "error_details": [],
        "version": data.get("njsscan_version", ""),
    }
    return findings, info


# ----------------------------------------------------------------------- orchestration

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


class Adapter:
    """One comparator: how to run it, how to normalize it, and which languages it
    covers (``None`` = every language)."""

    def __init__(self, key: str, label: str, languages: Optional[Set[str]],
                 image: str, run: Callable[[str, str], Dict],
                 normalize: Callable[[Dict], Tuple[List[Dict], Dict]]):
        self.key = key
        self.label = label
        self.languages = languages
        self.image = image
        self.run = run
        self.normalize = normalize

    def applies_to(self, app_name: str) -> bool:
        return (self.languages is None
                or bool(self.languages & APP_LANGS.get(app_name, set())))


def build_adapters(keys: Optional[List[str]] = None,
                   images: Optional[Dict[str, str]] = None,
                   config: str = DEFAULT_CONFIG) -> List[Adapter]:
    images = images or {}
    semgrep = Adapter("semgrep", "Semgrep OSS", None,
                      images.get("semgrep", DEFAULT_SEMGREP_IMAGE),
                      lambda d, img, _c=config: run_semgrep(d, img, _c), normalize_semgrep)
    semgrep.config = config          # the actual ruleset, for the report meta
    all_ = [
        semgrep,
        Adapter("bandit", "Bandit", {"python"},
                images.get("bandit", DEFAULT_BANDIT_IMAGE),
                run_bandit, normalize_bandit),
        Adapter("njsscan", "njsscan", {"js"},
                images.get("njsscan", DEFAULT_NJSSCAN_IMAGE),
                run_njsscan, normalize_njsscan),
    ]
    if keys:
        order = {k: i for i, k in enumerate(keys)}
        all_ = [a for a in all_ if a.key in order]
        all_.sort(key=lambda a: order[a.key])
    return all_


def compare_target(target: Dict, adapters: List[Adapter]) -> Dict:
    """Clone one app, run SBVF and every applicable comparator over it, score each the
    same way. Each comparator runs in its own ``try`` so a tool error is recorded as an
    error state, never scored as zero. A language-inapplicable tool is ``n/a``."""
    row = {"name": target["name"], "about": target.get("about", ""),
           "repo_url": target["repo_url"],
           "expected": [e["vuln"] for e in target["expected"]],
           "langs": sorted(APP_LANGS.get(target["name"], set()))}
    clone_dir = None
    try:
        clone_dir = clone_repo(target["repo_url"])
        ref = target.get("ref")
        if ref:
            _checkout_ref(clone_dir, ref)
        row["sha"] = _head_sha(clone_dir)
        if ref:
            row["pin_ok"] = bool(row["sha"]) and ref.startswith(row["sha"])

        # SBVF goes through the same path post-filter (a no-op, since the engine already
        # skips those dirs) and the same per-app alias, so every tool is treated alike.
        sbvf_findings = _apply_excludes(scan_path(clone_dir).get("findings", []))
        row["sbvf"] = match(_apply_aliases(sbvf_findings, target["name"]),
                            target["expected"])
        row["sbvf"]["total_findings"] = len(sbvf_findings)

        row["tools"] = {}
        for ad in adapters:
            if not ad.applies_to(target["name"]):
                row["tools"][ad.key] = {"state": "n/a"}
                continue
            try:
                findings, info = ad.normalize(ad.run(clone_dir, ad.image))
                findings = _apply_excludes(findings)
                scored = match(_apply_aliases(findings, target["name"]),
                               target["expected"])
                scored["total_findings"] = len(findings)
                scored.update(info)
                scored["state"] = "scored"
                scored["findings"] = findings   # keep for an auditable --json snapshot
                row["tools"][ad.key] = scored
            except Exception as exc:              # one tool failing is not app failure
                row["tools"][ad.key] = {"state": "error",
                                        "error": f"{type(exc).__name__}: {exc}"}
        row["ok"] = True
    except Exception as exc:
        row["ok"] = False
        row["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        if clone_dir:
            remove_tree(clone_dir)
    return row


def run(only: Optional[List[str]], adapters: List[Adapter]) -> Dict:
    targets = [t for t in TARGETS if not only or t["name"] in only]
    rows = [compare_target(t, adapters) for t in targets]
    scored_rows = [r for r in rows if r.get("ok")]

    def _agg(key: str) -> Dict:
        """Aggregate a tool over the apps where it actually scored, and SBVF over that
        SAME subset, so the two recalls share a denominator."""
        rs = [r for r in scored_rows if r["tools"].get(key, {}).get("state") == "scored"]
        exp = sum(len(r["expected"]) for r in rs)
        tool_hit = sum(len(r["tools"][key]["found"]) for r in rs)
        sbvf_hit = sum(len(r["sbvf"]["found"]) for r in rs)
        a = {"apps": [r["name"] for r in rs], "expected_classes": exp,
             "tool_found": tool_hit,
             "tool_recall": round(tool_hit / exp, 4) if exp else None,
             "sbvf_found": sbvf_hit,
             "sbvf_recall": round(sbvf_hit / exp, 4) if exp else None,
             "tool_total_findings": sum(r["tools"][key]["total_findings"] for r in rs),
             "na_apps": [r["name"] for r in scored_rows
                         if r["tools"].get(key, {}).get("state") == "n/a"],
             "error_apps": [r["name"] for r in scored_rows
                            if r["tools"].get(key, {}).get("state") == "error"]}
        return a

    return {
        "meta": {"run_date": datetime.date.today().isoformat(),
                 "semgrep_config": next((getattr(a, "config", DEFAULT_CONFIG)
                                         for a in adapters if a.key == "semgrep"),
                                        DEFAULT_CONFIG),
                 "images": {a.key: a.image for a in adapters},
                 "app_langs": {k: sorted(v) for k, v in APP_LANGS.items()},
                 "excludes": EXCLUDES,
                 "app_class_aliases": APP_CLASS_ALIASES,
                 "bandit_testid_overrides": dict(_BANDIT_TESTID_OVERRIDE),
                 "cwe_map": {str(k): v for k, v in sorted(CWE_MAP.items())}},
        "aggregate": {a.key: _agg(a.key) for a in adapters},
        "per_app": rows,
    }


def _cell(tool_row: Dict, expected_n: int) -> str:
    st = tool_row.get("state")
    if st == "n/a":
        return "n/a"
    if st == "error":
        return "ERR"
    return f"{len(tool_row['found'])}/{expected_n} ({tool_row['recall']:.2f})"


def _print(report: Dict) -> None:
    adapters = list(report["aggregate"].keys())
    print("\n=== SBVF vs free scanners - documented-class recall on the same real apps ===\n")
    cols = "".join(f"{k[:9]:>11}" for k in adapters)
    hdr = f"{'app':10} {'sha':13} {'exp':>4} {'SBVF':>11}{cols}"
    print(hdr)
    print("-" * len(hdr))
    for r in report["per_app"]:
        if not r.get("ok"):
            print(f"{r['name']:10} {'-':13} skipped: {r.get('error', '')[:60]}")
            continue
        n = len(r["expected"])
        s = r["sbvf"]
        sv = f"{len(s['found'])}/{n} ({s['recall']:.2f})"
        cells = "".join(f"{_cell(r['tools'].get(k, {}), n):>11}" for k in adapters)
        print(f"{r['name']:10} {r.get('sha', ''):13} {n:>4} {sv:>11}{cells}")
        if r.get("pin_ok") is False:
            print(f"{'':10} ! pin did not take — scanned {r.get('sha')}")
        for k in adapters:
            t = r["tools"].get(k, {})
            if t.get("state") == "error":
                print(f"{'':10} {k} error: {t.get('error', '')[:70]}")
            elif t.get("state") == "scored" and (t.get("errors") or t.get("dropped_unmapped")):
                print(f"{'':10} {k}: {t.get('errors', 0)} parse errors, "
                      f"{t.get('dropped_unmapped', 0)} results with no SBVF-class CWE "
                      f"(unmapped: {t.get('unmapped_cwes')})")
    print("-" * len(hdr))
    print("\nHead-to-head (each tool vs SBVF on the SAME apps that tool could scan):")
    for k in adapters:
        a = report["aggregate"][k]
        apps = ",".join(a["apps"]) or "(none)"
        tr = f"{a['tool_recall']:.2f}" if a["tool_recall"] is not None else "n/a"
        sr = f"{a['sbvf_recall']:.2f}" if a["sbvf_recall"] is not None else "n/a"
        print(f"  {k:9} on [{apps}]: {k} {a['tool_found']}/{a['expected_classes']} "
              f"({tr})  vs  SBVF {a['sbvf_found']}/{a['expected_classes']} ({sr})")
        if a["na_apps"]:
            print(f"            n/a (language): {', '.join(a['na_apps'])}")
        if a["error_apps"]:
            print(f"            errored: {', '.join(a['error_apps'])}")
    m = report["meta"]
    print(f"\nRun date: {m['run_date']}   images:")
    for k, img in m["images"].items():
        print(f"  {k}: {img}")
    print("Recall is over each app's documented classes, scored identically for every "
          "tool by CWE\n(see the report's cwe_map; Bandit's exec/eval override is "
          "listed too). A CWE with no SBVF\nclass is dropped and counted, not "
          "reclassified. Every tool is filtered to the same files\nSBVF scans and "
          "compared with SBVF on the same app subset. See "
          "benchmarks/thirdparty-results.md.")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="python benchmarks/semgrep_compare.py",
        description="Compare SBVF with free scanners (Semgrep, Bandit, njsscan) on the "
                    "same third-party apps. Needs Docker and network.")
    ap.add_argument("--only", help="comma-separated app names "
                    f"(default: all — {', '.join(t['name'] for t in TARGETS)})")
    ap.add_argument("--tools", help="comma-separated tool keys "
                    "(default: semgrep,bandit,njsscan)")
    ap.add_argument("--semgrep-image", default=DEFAULT_SEMGREP_IMAGE)
    ap.add_argument("--bandit-image", default=DEFAULT_BANDIT_IMAGE)
    ap.add_argument("--njsscan-image", default=DEFAULT_NJSSCAN_IMAGE)
    ap.add_argument("--config", default=DEFAULT_CONFIG, help="Semgrep ruleset")
    ap.add_argument("--json", metavar="OUT", help="also write the full report as JSON")
    args = ap.parse_args(argv)

    only = [s.strip() for s in args.only.split(",")] if args.only else None
    keys = [s.strip() for s in args.tools.split(",")] if args.tools else None

    sem_image = args.semgrep_image
    if "@sha256:" not in sem_image:
        print(f"resolving digest for {sem_image} ...", file=sys.stderr)
        sem_image = resolve_image_digest(sem_image)
        print(f"using {sem_image}", file=sys.stderr)
    images = {"semgrep": sem_image, "bandit": args.bandit_image,
              "njsscan": args.njsscan_image}

    adapters = build_adapters(keys, images, args.config)
    report = run(only, adapters)
    _print(report)
    if args.json:
        os.makedirs(os.path.dirname(args.json) or ".", exist_ok=True)
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
        print(f"\nreport written to {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
