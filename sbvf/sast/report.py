"""CSV and self-contained HTML exporters for a scan result.

Both consume the same ``result`` dict the engine/CLI produce
(``scan_path`` or any of the ``--diff``/``--baseline``/``--min-confidence``
filtered variants) and read every presentational field (severity, OWASP
category, CWE, title) from ``model.VULN_INFO`` at render time -- nothing is
added to ``Finding.to_dict()``, so the default JSON/DB/frontend output is
unchanged.

Safety (this is a security tool; its own reports must not be an attack vector):

* **HTML** -- every value that originates from scanned code (``code``, ``file``,
  ``sink``, ``source``, ``message``, and AI-detector / OSV text) is wrapped with
  :func:`html.escape(quote=True)`; the document carries a strict CSP
  (``default-src 'none'; style-src 'unsafe-inline'``); no ``href``/``src`` is
  ever built from finding data; and the dynamic proof *response excerpt* is
  omitted (same stance as the SARIF export).
* **CSV** -- any cell beginning with ``= + - @`` or a tab/CR is prefixed with an
  apostrophe so a spreadsheet cannot execute it as a formula; written with the
  stdlib :mod:`csv` module and a UTF-8 BOM so Excel reads it cleanly.

Ordering is exploitability-first: proven > likely > possible, then severity
tier, then file/line. This is presentation only -- no ``severity`` value and no
exit-gate behaviour changes, and no CVSS numbers are invented.
"""
from __future__ import annotations

import csv
import html
import io
from datetime import datetime, timezone
from typing import Dict, List

from .model import (
    VULN_INFO,
    SEVERITY_RANK,
    CONFIDENCE_RANK,
    confidence_of,
    owasp_label,
)
from .vendored import group_rank, severity_tally

# `scope` and `vendored_reason` are appended last so column positions of the
# original columns are stable for any positional CSV consumer.
CSV_COLUMNS = [
    "file", "line", "vuln", "title", "severity", "confidence",
    "owasp_2025", "owasp_2021", "cwe", "method", "param",
    "sink", "source", "message", "scope", "vendored_reason",
]


def _severity(f: Dict) -> str:
    return f.get("severity") or VULN_INFO.get(f.get("vuln", ""), {}).get("severity", "medium")


def _sorted_findings(result: Dict) -> List[Dict]:
    """Group-then-exploitability order: proven, then first-party, then third-party;
    within each, proven > likely > possible, then severity, then file/line. Nothing
    is dropped — third-party findings are moved last, not hidden."""
    findings = result.get("findings", []) or []
    vendored = result.get("vendored_files", {}) or {}

    def key(f: Dict):
        return (
            group_rank(f, vendored),
            CONFIDENCE_RANK.get(confidence_of(f), 9),
            SEVERITY_RANK.get(_severity(f), 9),
            str(f.get("file", "")),
            f.get("line", 0) or 0,
        )

    return sorted(findings, key=key)


# ---------------------------------------------------------------- CSV --------

_CSV_FORMULA_LEADERS = ("=", "+", "-", "@", "\t", "\r")


def _csv_cell(value) -> str:
    s = "" if value is None else str(value)
    if s and s[0] in _CSV_FORMULA_LEADERS:
        s = "'" + s
    return s


def to_csv(result: Dict) -> str:
    """Return the findings as CSV text (one row per finding, stable columns)."""
    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    writer.writerow(CSV_COLUMNS)
    vendored = result.get("vendored_files", {}) or {}
    for f in _sorted_findings(result):
        vuln = f.get("vuln", "")
        info = VULN_INFO.get(vuln, {})
        reason = vendored.get(f.get("file", ""), "")
        row = {
            "file": f.get("file", ""),
            "line": f.get("line", ""),
            "vuln": vuln,
            "title": info.get("title", vuln),
            "severity": _severity(f),
            "confidence": confidence_of(f),
            "scope": "third-party" if reason else "first-party",
            "vendored_reason": reason or "",
            "owasp_2025": owasp_label(vuln, "2025"),
            "owasp_2021": owasp_label(vuln, "2021"),
            "cwe": info.get("cwe", ""),
            "method": f.get("method", ""),
            "param": f.get("param", ""),
            "sink": f.get("sink", ""),
            "source": f.get("source", ""),
            "message": f.get("message", ""),
        }
        writer.writerow([_csv_cell(row[c]) for c in CSV_COLUMNS])
    return buf.getvalue()


# --------------------------------------------------------------- HTML --------

def _e(value) -> str:
    """HTML-escape any value, quotes included."""
    return html.escape("" if value is None else str(value), quote=True)


_STYLE = """
:root { color-scheme: light dark; }
* { box-sizing: border-box; }
body { font: 14px/1.5 -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
       margin: 0; padding: 2rem; color: #1c2023; background: #fff; }
h1 { font-size: 1.4rem; margin: 0 0 .25rem; }
.sub { color: #667; margin: 0 0 1.5rem; font-size: .85rem; }
.cards { display: flex; flex-wrap: wrap; gap: .75rem; margin-bottom: 1.5rem; }
.card { border: 1px solid #d8dde2; border-radius: 8px; padding: .6rem .9rem; min-width: 7rem; }
.card .n { font-size: 1.5rem; font-weight: 700; }
.card .l { font-size: .72rem; text-transform: uppercase; letter-spacing: .04em; color: #667; }
table { border-collapse: collapse; width: 100%; font-size: .85rem; }
th, td { text-align: left; padding: .5rem .6rem; border-bottom: 1px solid #e6eaee; vertical-align: top; }
th { font-size: .72rem; text-transform: uppercase; letter-spacing: .04em; color: #556; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
       font-size: .82rem; white-space: pre-wrap; word-break: break-word; }
.loc { font-family: ui-monospace, Menlo, Consolas, monospace; font-size: .8rem; color: #335; }
.badge { display: inline-block; padding: .08rem .45rem; border-radius: 999px;
         font-size: .72rem; font-weight: 600; white-space: nowrap; }
.sev-critical { background: #7f1d1d; color: #fff; }
.sev-high { background: #dc2626; color: #fff; }
.sev-medium { background: #d97706; color: #fff; }
.sev-low { background: #64748b; color: #fff; }
.scope-third { background: #7c2d12; color: #fff; }
.conf-proven { background: #166534; color: #fff; }
.conf-likely { background: #0369a1; color: #fff; }
.conf-possible { background: #475569; color: #fff; }
.muted { color: #889; }
h2 { font-size: .95rem; margin: 1.75rem 0 .5rem; }
footer { margin-top: 2rem; color: #889; font-size: .78rem; }
@media (prefers-color-scheme: dark) {
  body { color: #e6eaee; background: #14171a; }
  .card, th, td { border-color: #2b3036; }
  .sub, th, .muted, footer { color: #94a3b8; }
  .loc { color: #b8c4d0; }
}
"""


def _summary_cards(result: Dict, findings: List[Dict]) -> str:
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    conf_counts = {"proven": 0, "likely": 0, "possible": 0}
    for f in findings:
        sev_counts[_severity(f)] = sev_counts.get(_severity(f), 0) + 1
        conf_counts[confidence_of(f)] = conf_counts.get(confidence_of(f), 0) + 1
    vendored = result.get("vendored_files", {}) or {}
    third = sum(1 for f in findings if f.get("file") in vendored)
    cards = [("Findings", len(findings))]
    cards += [(s.title(), sev_counts[s]) for s in ("critical", "high", "medium", "low") if sev_counts[s]]
    cards += [(c.title(), conf_counts[c]) for c in ("proven", "likely", "possible") if conf_counts[c]]
    if third:
        cards.append(("Third-party", third))
    return "".join(
        f'<div class="card"><div class="n">{n}</div><div class="l">{_e(label)}</div></div>'
        for label, n in cards
    )


def _owasp_breakdown(findings: List[Dict]) -> str:
    counts: Dict[str, int] = {}
    for f in findings:
        label = owasp_label(f.get("vuln", ""), "2025") or "Unmapped"
        counts[label] = counts.get(label, 0) + 1
    if not counts:
        return ""
    rows = "".join(
        f"<tr><td>{_e(label)}</td><td>{n}</td></tr>"
        for label, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    )
    return ('<h2>OWASP Top 10 (2025)</h2>'
            '<table><thead><tr><th>Category</th><th>Findings</th></tr></thead>'
            f'<tbody>{rows}</tbody></table>')


def _ai_risk_section(result: Dict) -> str:
    """The opt-in AI-risk profile block. Returns '' only when suppressed by the
    caller; when shown it always renders (with a 'not proof' note if empty)."""
    from .ai_risk import ai_risk_profile          # local: keeps report import-light
    profile = ai_risk_profile(result)
    parts = ['<h2>AI-risk profile</h2>',
             '<p class="sub">Patterns commonly introduced by AI coding assistants. '
             'SBVF cannot know who wrote any line &mdash; a finding here is not '
             'evidence the code was AI-written.</p>']
    if not profile["present"]:
        parts.append(f'<p class="muted">{_e(profile["note"])}</p>')
        return "".join(parts)
    for tier in profile["tiers"]:
        parts.append(f'<p class="sub"><b>{_e(tier["label"])}</b> '
                     f'({tier["total"]}) &mdash; {_e(tier["note"])}</p>')
        rows = "".join(
            "<tr>"
            f'<td>{_e(c["title"])}</td>'
            f'<td>{_e(c["cwe"])}</td>'
            f'<td>{c["count"]}</td>'
            f'<td>{_e(", ".join(f"{n} {s}" for s, n in c["by_severity"].items() if n))}</td>'
            f'<td class="muted">{_e(c["why"])}</td>'
            "</tr>"
            for c in tier["classes"]
        )
        parts.append('<table><thead><tr><th>Type</th><th>CWE</th><th>Findings</th>'
                     '<th>Severity</th><th>Why it is AI-relevant</th></tr></thead>'
                     f'<tbody>{rows}</tbody></table>')
    return "".join(parts)


def to_html(result: Dict, *, title: str = "SBVF security report",
            ai_profile: bool = False) -> str:
    """Return a single self-contained HTML document for the scan result.

    With ``ai_profile=True`` an AI-risk profile section is inserted; by default it
    is omitted so existing reports are byte-identical. The Scope column appears only
    when some finding file was classified as third-party, so a report with none (and
    any older stored scan that was never classified) is unchanged.
    """
    findings = _sorted_findings(result)
    vendored = result.get("vendored_files", {}) or {}
    show_scope = bool(vendored)
    root = result.get("root", "")
    frameworks = ", ".join(result.get("frameworks", []) or []) or "none detected"
    files_scanned = result.get("files_scanned", "")
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    rows = []
    for i, f in enumerate(findings, 1):
        vuln = f.get("vuln", "")
        info = VULN_INFO.get(vuln, {})
        sev = _severity(f)
        conf = confidence_of(f)
        owasp25 = owasp_label(vuln, "2025")
        owasp21 = owasp_label(vuln, "2021")
        owasp_cell = _e(owasp25)
        if owasp21 and owasp21 != owasp25:
            owasp_cell += f' <span class="muted">(2021: {_e(owasp21)})</span>'
        loc = _e(f.get("file", "")) + (f":{_e(f.get('line'))}" if f.get("line") else "")
        code = _e(f.get("code", "")).strip()
        msg = _e(f.get("message", ""))
        detail = f"<code>{code}</code>" if code else ""
        if msg:
            detail += f'<div class="muted">{msg}</div>'
        if show_scope:
            reason = vendored.get(f.get("file", ""), "")
            scope_cell = (f'<td><span class="badge scope-third" title="{_e(reason)}">'
                          f'third-party</span></td>' if reason
                          else '<td><span class="muted">first-party</span></td>')
        else:
            scope_cell = ""
        rows.append(
            "<tr>"
            f'<td>{i}</td>'
            f'<td><span class="badge sev-{_e(sev)}">{_e(sev)}</span></td>'
            f'<td><span class="badge conf-{_e(conf)}">{_e(conf)}</span></td>'
            f'{scope_cell}'
            f'<td>{_e(info.get("title", vuln))}</td>'
            f'<td>{owasp_cell}</td>'
            f'<td>{_e(info.get("cwe", ""))}</td>'
            f'<td class="loc">{loc}</td>'
            f'<td>{detail}</td>'
            "</tr>"
        )
    colspan = 9 if show_scope else 8
    body_rows = "".join(rows) or f'<tr><td colspan="{colspan}" class="muted">No findings.</td></tr>'
    third = [f for f in findings if f.get("file") in vendored]
    third_note = (f'<p class="sub">{len(third)} finding(s) ({severity_tally(third)}) '
                  f'are in bundled third-party libraries (sorted last) &mdash; fix by '
                  f'updating the library, not your code.</p>' if third else "")
    scope_th = "<th>Scope</th>" if show_scope else ""
    ai_section = _ai_risk_section(result) if ai_profile else ""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_e(title)}</title>
<style>{_STYLE}</style>
</head>
<body>
<h1>{_e(title)}</h1>
<p class="sub">{_e(root)} &middot; {_e(frameworks)} &middot; {_e(files_scanned)} files scanned &middot; {_e(generated)}</p>
<div class="cards">{_summary_cards(result, findings)}</div>
{_owasp_breakdown(findings)}{ai_section}
<h2>Findings</h2>
{third_note}
<table>
<thead><tr><th>#</th><th>Severity</th><th>Confidence</th>{scope_th}<th>Type</th><th>OWASP 2025</th><th>CWE</th><th>Location</th><th>Detail</th></tr></thead>
<tbody>{body_rows}</tbody>
</table>
<footer>Generated by SBVF. Findings are ordered proven &rarr; first-party &rarr; third-party, then by confidence (proven &rarr; likely &rarr; possible) and severity. Dynamic-proof response bodies are intentionally omitted from this report.</footer>
</body>
</html>
"""
