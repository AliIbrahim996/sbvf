"""AI second-opinion detection (reviewer 7.8): run an LLM over source files,
validate every candidate against the real file, and surface the ones the
deterministic engine missed so the dynamic oracle can prove them.

The pure, testable core lives here:
  * :func:`anonymize_source` — strip vulnerability-naming comments (and the caller
    neutralises file paths) so a memorised app cannot be recognised by name; the
    benchmark reports scores *with and without* this, and a large gap is itself the
    training-data-contamination finding.
  * :func:`validate_candidates` — an LLM candidate is kept only if its verbatim line
    quote matches the real file within +/-3 lines (the line number is snapped to the
    true match); everything else is skipped with a reason, so a hallucinated line
    never becomes a finding or reaches confirmation.
  * :func:`merge_findings` — split AI findings into those the engine already had and
    the AI-only delta, keyed by ``(file, class, line +/-2)``.

Privacy: a detector sends whole source files to the provider, which the item-3.6
default (``SBVF_AI_SEND_CODE`` off) forbids silently. :func:`detect_paths` therefore
runs only when the caller passes ``enabled=True`` (wired to an explicit ``--ai-detect``
opt-in), never by default.
"""
from __future__ import annotations

import hashlib
import os
import re
from typing import Any, Callable, Dict, List, Optional, Tuple

# Words that, inside a comment, would hand an LLM the answer (class or DVWA level).
_HINT = re.compile(
    r"sql|xss|inject|vuln|csrf|command|redirect|travers|inclusion|lfi|rfi|ssti|"
    r"ssrf|idor|insecure|exploit|payload|backdoor|malicious|sanitiz|escap|"
    r"security.?level|\bsource\b|\bsolution\b|\bimpossible\b|\blow\b|\bmedium\b|"
    r"\bhigh\b", re.I)


def _blank_keeping_newlines(text: str) -> str:
    return re.sub(r"[^\n]", " ", text)


def anonymize_source(text: str) -> str:
    """Redact comments that name a vulnerability/level, preserving every line break
    (so line numbers are unchanged and an LLM quote still maps 1:1 to the file).

    Best-effort and language-agnostic: block comments ``/* */`` and line comments
    ``//`` / ``#`` whose text contains a hint word are blanked; ``http://`` is left
    alone (``//`` preceded by ``:`` is not treated as a comment)."""
    def block(m):
        seg = m.group(0)
        return _blank_keeping_newlines(seg) if _HINT.search(seg) else seg
    text = re.sub(r"/\*.*?\*/", block, text, flags=re.S)

    def line(m):
        seg = m.group(0)
        return " " * len(seg) if _HINT.search(seg) else seg
    text = re.sub(r"(?<!:)//[^\n]*", line, text)       # // ... (not in http://)
    text = re.sub(r"#[^\n]*", line, text)              # # ...
    return text


def neutral_label(rel_path: str, index: int) -> str:
    """A content-free file label that keeps only the extension (language signal)."""
    ext = os.path.splitext(rel_path)[1] or ""
    return f"module_{index:03d}{ext}"


def framework_for(rel_path: str, frameworks: Dict[str, str]) -> str:
    rel = rel_path.lower()
    if rel.endswith(".php"):
        return frameworks.get("php", "")
    if rel.endswith(".py"):
        return frameworks.get("python", "")
    return frameworks.get("node", "")


# --------------------------------------------------------------------------- #
# validation
# --------------------------------------------------------------------------- #
def _norm_ws(s: str) -> str:
    """Remove all whitespace so re-spacing by the model (``$_GET[ 'id' ]`` vs
    ``$_GET['id']``) doesn't defeat the quote match. Collisions are negligible
    because the match is constrained to +/-3 lines of the reported line."""
    return re.sub(r"\s+", "", s)


def validate_candidates(candidates: List[Dict[str, Any]], rel_path: str, source: str,
                        framework: str, allowed_classes: set,
                        display_source: Optional[str] = None
                        ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Turn raw LLM candidates for one file into validated, bridge-shaped findings.

    A candidate is kept only when its ``vuln`` is in the taxonomy and its
    ``line_quote`` matches a real line within +/-3 of the reported ``line`` (the line
    number is then snapped to that match), comparing against *source* — the exact
    text the model saw. ``display_source`` (the original file, if *source* was
    anonymized) supplies the reported ``code``; line counts are identical, so the
    snapped number maps 1:1. Returns ``(valid, skipped)``."""
    from .sast.model import Finding

    lines = source.split("\n")
    disp = (display_source or source).split("\n")
    valid: List[Dict[str, Any]] = []
    skipped: List[Dict[str, Any]] = []
    for c in candidates:
        vuln = c.get("vuln", "")
        if vuln not in allowed_classes:
            skipped.append({**c, "file": rel_path,
                            "reason": f"class '{vuln}' not in taxonomy"})
            continue
        quote = (c.get("line_quote") or "").strip()
        if len(quote) < 3:
            skipped.append({**c, "file": rel_path,
                            "reason": "line quote too short/empty to verify"})
            continue
        reported = c.get("line", 0) or 0
        snapped = _snap_line(lines, quote, reported)
        if snapped is None:
            skipped.append({**c, "file": rel_path,
                            "reason": "line quote not found within +/-3 of reported line"})
            continue
        code = disp[snapped - 1].strip() if snapped - 1 < len(disp) else lines[snapped - 1].strip()
        # Build a first-class Finding so the AI candidate flows through JSON/SARIF,
        # counts and the confirm bridge exactly like an engine finding.
        f = Finding(
            vuln=vuln, file=rel_path, line=snapped, sink=c.get("sink", ""),
            source="AI second-opinion", framework=framework,
            code=code, param=c.get("param", "") or "",
            method=c.get("method", "GET"), how=c.get("why", ""))
        d = f.to_dict()
        d["detector"] = "ai"                 # marks provenance
        d["confidence"] = "possible"         # unconfirmed AI candidate (weakest tier)
        valid.append(d)
    return valid, skipped


def _snap_line(lines: List[str], quote: str, reported: int) -> Optional[int]:
    """1-based line whose whitespace-normalized text equals *quote*, nearest to
    *reported* within +/-3; None if no such line exists in that window."""
    want = _norm_ws(quote)
    matches = [i + 1 for i, ln in enumerate(lines) if _norm_ws(ln) == want]
    if not matches:
        return None
    if reported and reported >= 1:
        near = [m for m in matches if abs(m - reported) <= 3]
        if not near:
            return None
        return min(near, key=lambda m: abs(m - reported))
    # No usable reported line: accept only an unambiguous single match.
    return matches[0] if len(matches) == 1 else None


# --------------------------------------------------------------------------- #
# merge / delta
# --------------------------------------------------------------------------- #
def _norm(p: Any) -> str:
    return str(p).replace("\\", "/")


def _same_site(a: Dict, b: Dict, tol: int = 2) -> bool:
    """Identity for de-duping AI vs engine: same file + class + line within tol.
    (Not the SARIF fingerprint, which hashes source/sink/code the LLM phrases
    differently.)"""
    try:
        close = abs(int(a.get("line", 0)) - int(b.get("line", 0))) <= tol
    except (TypeError, ValueError):
        close = False
    return (_norm(a.get("file")) == _norm(b.get("file"))
            and a.get("vuln") == b.get("vuln") and close)


def merge_findings(engine: List[Dict], ai: List[Dict]) -> Dict[str, List[Dict]]:
    """Split *ai* into ``overlap`` (already found by the engine) and ``ai_only``;
    ``union`` is the engine findings plus the AI-only delta."""
    ai_only, overlap = [], []
    for a in ai:
        (overlap if any(_same_site(a, e) for e in engine) else ai_only).append(a)
    return {"engine": list(engine), "ai_only": ai_only, "overlap": overlap,
            "union": list(engine) + ai_only}


# --------------------------------------------------------------------------- #
# driver
# --------------------------------------------------------------------------- #
def detect_paths(root: str, provider, *, enabled: bool,
                 anonymize: bool = True, file_cap: int = 60,
                 token_budget: int = 200_000, max_tokens: int = 2048,
                 allowed_classes: Optional[List[str]] = None,
                 engine_result: Optional[Dict[str, Any]] = None,
                 on_step: Optional[Callable] = None) -> Dict[str, Any]:
    """Scan *root* with the engine, then with the LLM detector, and merge.

    ``enabled`` must be True (the explicit opt-in): a detector sends whole files to
    the provider, so it never runs by default (item-3.6 privacy promise). Pass an
    already-computed ``engine_result`` (a ``scan_path`` dict) to reuse it instead of
    re-scanning."""
    if not enabled:
        raise PermissionError(
            "AI detection sends whole source files to the LLM provider; it is off by "
            "default. Pass enabled=True (CLI: --ai-detect) to opt in.")

    from .sast.detect import iter_source_files
    from .sast.model import VULN_INFO
    from .agents.detector import DetectorAgent

    allowed = set(allowed_classes or VULN_INFO.keys())
    agent = DetectorAgent(provider, sorted(allowed))

    def step(text):
        if on_step:
            on_step(text)

    if engine_result is None:
        from .sast.engine import scan_path
        engine_result = scan_path(root)
    engine_findings = engine_result.get("findings", [])
    frameworks = engine_result.get("frameworks", {})

    files = iter_source_files(root)
    cache: Dict[str, List[Dict]] = {}
    est_tokens = 0
    ai_valid: List[Dict] = []
    skipped: List[Dict] = []
    scanned_files: List[str] = []
    scanned = 0

    for i, absf in enumerate(files):
        if scanned >= file_cap:
            skipped.append({"file": "(remaining)", "reason": f"file cap {file_cap} reached"})
            break
        try:
            with open(absf, "r", encoding="utf-8", errors="replace") as fh:
                src = fh.read()
        except OSError:
            continue
        rel = _norm(os.path.relpath(absf, root))
        sent = anonymize_source(src) if anonymize else src
        label = neutral_label(rel, i) if anonymize else rel
        key = hashlib.sha256(sent.encode("utf-8", "replace")).hexdigest()

        if key in cache:                       # identical content -> free
            cands = cache[key]
        else:
            est = (len(agent.system_prompt) + len(sent)) // 4
            if est_tokens + est > token_budget:
                skipped.append({"file": rel, "reason": "per-scan token budget reached"})
                continue
            try:
                cands = agent.candidates(label, sent, max_tokens=max_tokens)
            except Exception as exc:
                skipped.append({"file": rel, "reason": f"detector error: {exc}"})
                continue
            cache[key] = cands
            est_tokens += est + max_tokens // 4      # prompt + rough output estimate
        scanned += 1
        scanned_files.append(rel)
        # Validate against `sent` (what the model saw); report `code` from `src`.
        valid, sk = validate_candidates(cands, rel, sent,
                                        framework_for(rel, frameworks), allowed,
                                        display_source=src)
        ai_valid.extend(valid)
        skipped.extend(sk)
        if valid:
            step(f"   AI flagged {len(valid)} candidate(s) in {rel}")

    merged = merge_findings(engine_findings, ai_valid)
    return {
        "root": root,
        "provider": getattr(provider, "name", "?"),
        "model": getattr(provider, "model", ""),
        "anonymized": anonymize,
        "files_scanned": scanned,
        "scanned_files": scanned_files,
        "estimated_tokens": est_tokens,
        "engine": engine_findings,
        "ai_valid": ai_valid,
        "ai_only": merged["ai_only"],
        "overlap": merged["overlap"],
        "union": merged["union"],
        "skipped": skipped,
    }
