"""AI-risk profile — a reporting lens over an existing scan result.

This module adds **no detection**. It selects the findings whose vulnerability
class is either *AI-specific* (hallucinated / typo-squatted dependencies, which
only an AI coding assistant tends to introduce) or a class that peer-reviewed
studies report as *frequent in AI-generated code*, and presents them as a focused
view. Every other SBVF class is left out, so the lens is a subset — not a
relabelling of all findings — and it is computed from whatever ``result`` it is
given (so it honours ``--diff`` / ``--baseline`` / ``--min-confidence`` filters).

Sourcing (never from memory — the same discipline as the OWASP mappings). Two
peer-reviewed studies ground the "frequent in AI-generated code" tier:

* **Fu et al.**, "Security Weaknesses of Copilot-Generated Code in GitHub
  Projects" (ACM TOSEM 2025 / arXiv:2310.02059) — 733 real
  Copilot/CodeWhisperer/Codeium snippets; 628 weaknesses across 43 CWEs. Verbatim
  Table 5 top classes: CWE-330 insufficient randomness 18.15%, CWE-94 code
  injection 9.87%, CWE-79 XSS 9.55%, CWE-78 OS command injection 6.21%; CWE-89
  SQL injection 4.30%.
* **Pearce et al.**, "Asleep at the Keyboard?" (IEEE S&P 2022 /
  arXiv:2108.09293) — Copilot prompted on CWE-eliciting scenarios; ~40% of 1,689
  programs vulnerable. Verbatim rates incl. CWE-78 (the first CWE where the
  majority of completions were vulnerable), CWE-22 path traversal 60.4%, CWE-798
  hard-coded credentials 35.4%, CWE-502 deserialization 29.4%, CWE-89 SQL
  injection 57.9% across its scenarios, and a note that Copilot "frequently tried
  to generate code ... based on the insecure 'MD5' hashing algorithm".

Caveats kept here, never printed on a public surface: Pearce's rates are
conditional on prompts written to elicit each CWE, and both studies ran on
2021–2023-era tools. The lens prints **no percentages**, and SBVF cannot know who
wrote any given line — it reports *patterns commonly introduced by AI coding
assistants*, never authorship.

Classes the original roadmap guessed — TLS ``verify=False`` (CWE-295), permissive
CORS (CWE-942) and ``DEBUG=True`` (CWE-489) — are **deliberately excluded**: no
source supports them as frequent in AI-generated code.
"""
from __future__ import annotations

from typing import Dict, List

from .model import VULN_INFO, SEVERITY_RANK, confidence_of

TIER_AI_SPECIFIC = "ai-specific"
TIER_STUDY_CITED = "study-cited"
_TIER_ORDER = (TIER_AI_SPECIFIC, TIER_STUDY_CITED)

TIER_LABELS = {
    TIER_AI_SPECIFIC: "AI-specific risks",
    TIER_STUDY_CITED: "Patterns frequently found in AI-generated code",
}
TIER_NOTES = {
    TIER_AI_SPECIFIC:
        "Hallucinated or typo-squatted dependencies are introduced almost only by "
        "AI coding assistants inventing plausible package names ('slopsquatting').",
    TIER_STUDY_CITED:
        "Peer-reviewed studies report these classes as frequent in AI-generated "
        "code. They are also common in human-written code, so a finding here is "
        "not evidence the code was written by an AI.",
}

# Only classes with a cited source. ``why`` is a one-line, percentage-free
# rationale safe to show; the full citations live in this module's docstring.
AI_RISK_CLASSES: Dict[str, Dict[str, str]] = {
    "hallucinated_dependency": {
        "tier": TIER_AI_SPECIFIC,
        "why": "A declared dependency that does not exist on the registry — AI "
               "assistants invent plausible package names ('slopsquatting').",
    },
    "suspicious_dependency": {
        "tier": TIER_AI_SPECIFIC,
        "why": "A newly-registered name one keystroke from a popular package — the "
               "landing spot for squatting an AI-hallucinated name.",
    },
    "weak_random": {
        "tier": TIER_STUDY_CITED,
        "why": "Insecure randomness (CWE-338, a child of CWE-330) is the single "
               "most frequent weakness in Fu et al.'s real-world Copilot study.",
    },
    "code_injection": {
        "tier": TIER_STUDY_CITED,
        "why": "Code injection (CWE-94) ranks second by frequency in Fu et al.",
    },
    "xss": {
        "tier": TIER_STUDY_CITED,
        "why": "Cross-site scripting (CWE-79) is a top-3 class in Fu et al. and "
               "appears in Pearce et al.",
    },
    "command_injection": {
        "tier": TIER_STUDY_CITED,
        "why": "OS command injection (CWE-78): the first CWE where the majority of "
               "Copilot completions were vulnerable (Pearce et al.).",
    },
    "path_traversal": {
        "tier": TIER_STUDY_CITED,
        "why": "Path traversal (CWE-22): a majority of Copilot completions were "
               "vulnerable (Pearce et al.).",
    },
    "hardcoded_secret": {
        "tier": TIER_STUDY_CITED,
        "why": "Hard-coded credentials (CWE-798): about a third of Copilot "
               "completions were vulnerable (Pearce et al.).",
    },
    "insecure_deserialization": {
        "tier": TIER_STUDY_CITED,
        "why": "Insecure deserialization (CWE-502): a notable share of Copilot "
               "completions were vulnerable (Pearce et al.).",
    },
    "weak_crypto": {
        "tier": TIER_STUDY_CITED,
        "why": "Weak cryptography (CWE-327): Copilot 'frequently' emitted "
               "MD5-based hashing (Pearce et al.).",
    },
    "sqli": {
        "tier": TIER_STUDY_CITED,
        "why": "SQL injection (CWE-89) appears regularly in AI-generated code "
               "(Fu et al.; Pearce et al.).",
    },
}

_EMPTY = ("No AI-risk patterns were found. This is not proof the code is free of "
          "AI-introduced issues — it only means none of the tracked classes "
          "matched.")


def _severity(vuln: str) -> str:
    return VULN_INFO.get(vuln, {}).get("severity", "low")


def ai_risk_profile(result: Dict) -> Dict:
    """Build the AI-risk profile from a scan *result* dict.

    Pure: never mutates *result*. Returns
    ``{present, total, note, tiers: [{tier, label, note, total, classes: [...]}]}``
    where each class carries ``vuln, title, cwe, why, count, by_severity,
    by_confidence``. Counts reflect exactly the findings in *result* (post-filter).
    """
    findings = result.get("findings", []) or []
    per_class: Dict[str, Dict] = {}
    for f in findings:
        vuln = f.get("vuln", "")
        meta = AI_RISK_CLASSES.get(vuln)
        if not meta:
            continue
        info = VULN_INFO.get(vuln, {})
        c = per_class.get(vuln)
        if c is None:
            c = per_class[vuln] = {
                "vuln": vuln,
                "tier": meta["tier"],
                "why": meta["why"],
                "title": info.get("title", vuln),
                "cwe": info.get("cwe", ""),
                "count": 0,
                "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0},
                "by_confidence": {"proven": 0, "likely": 0, "possible": 0},
            }
        c["count"] += 1
        sev = _severity(vuln)
        c["by_severity"][sev] = c["by_severity"].get(sev, 0) + 1
        conf = confidence_of(f)
        c["by_confidence"][conf] = c["by_confidence"].get(conf, 0) + 1

    tiers: List[Dict] = []
    total = 0
    for tier in _TIER_ORDER:
        classes = [c for c in per_class.values() if c["tier"] == tier]
        if not classes:
            continue
        # worst class severity first, then higher count, then name
        classes.sort(key=lambda c: (SEVERITY_RANK.get(_severity(c["vuln"]), 9),
                                    -c["count"], c["vuln"]))
        tier_total = sum(c["count"] for c in classes)
        total += tier_total
        tiers.append({
            "tier": tier,
            "label": TIER_LABELS[tier],
            "note": TIER_NOTES[tier],
            "total": tier_total,
            "classes": classes,
        })

    return {"present": bool(tiers), "total": total, "note": _EMPTY, "tiers": tiers}


def render_text(profile: Dict) -> str:
    """Render the profile as plain text for the CLI."""
    lines = ["AI-risk profile", "==============="]
    if not profile["present"]:
        lines.append(profile["note"])
        return "\n".join(lines)
    lines.append(f"{profile['total']} finding(s) in tracked AI-risk classes "
                 "(patterns commonly introduced by AI coding assistants; not a "
                 "claim about who wrote the code).")
    for tier in profile["tiers"]:
        lines.append("")
        lines.append(f"[{tier['label']}] - {tier['total']}")
        for c in tier["classes"]:
            sev = {s: n for s, n in c["by_severity"].items() if n}
            sev_str = ", ".join(f"{n} {s}" for s, n in sev.items())
            lines.append(f"  - {c['title']} ({c['cwe']}): {c['count']}"
                         + (f"  [{sev_str}]" if sev_str else ""))
            lines.append(f"      {c['why']}")
    return "\n".join(lines)
