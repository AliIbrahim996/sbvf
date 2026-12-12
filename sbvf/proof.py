"""Proof-of-exploit pack: turn a live confirmation into evidence anyone can check.

When live confirmation reproduces a finding against the running app, the oracle
pins the exchange that proved it (see :class:`sbvf.oracles.Oracle`). This module
turns that exchange into a small, self-contained proof:

  * ``curl``     the exact request, as a copy-pasteable POSIX shell command;
  * ``status``   the HTTP status the app answered with;
  * ``evidence`` a short excerpt of the response, centred on the payload;
  * ``why``      one sentence on why this response proves the vulnerability;
  * ``timestamp`` when it was reproduced (ISO 8601, UTC);
  * per class:  the redirect ``location``, the timing ``baseline_ms``, or the
    benign ``baseline`` the SQL injection was compared against.

Two safety rules are applied here, in one place:

1. **Shell safety.** Payloads are attack strings (quotes, ``$(...)``, backticks,
   ``;``). Every curl argument is quoted with :func:`shlex.quote`, and the body is
   passed with ``--data-raw`` (plain ``--data`` would read a file when a payload
   starts with ``@``). Pasting the command runs curl, never the payload.
2. **Secret hygiene.** Cookie and ``Authorization`` values, and query/body fields
   whose names look like credentials (token, session, key, secret, password, ...),
   are replaced with ``<redacted>``; names are kept so the request shape is clear.
   Response headers are not stored, except ``Location`` for an open redirect.

The evidence is the target's own response, so for IDOR it can contain another
user's record. Proofs are persisted with the scan and exported in reports: treat
them like the findings themselves.
"""
from __future__ import annotations

import re
import shlex
import urllib.parse
from datetime import datetime, timezone
from typing import Dict, Optional

EXCERPT_CHARS = 500
REDACTED = "<redacted>"
_SENSITIVE = re.compile(r"token|session|sess|auth|passw|pwd|secret|api[-_]?key|jwt|cookie",
                        re.IGNORECASE)

WHY = {
    "xss": "The payload is reflected unescaped in the HTML response, so it would run "
           "in a victim's browser.",
    "sqli": "The injected SQL changed the response compared with a benign request "
            "(a database error or a different result).",
    "command_injection": "The injected command delayed the response compared with a "
                         "benign request, so it ran on the server.",
    "sqli_time": "The injected SQL made the database pause, so the response was far "
                 "slower than a benign request: the query executed the injection.",
    "open_redirect": "The response redirects to the attacker-controlled URL in its "
                     "Location header.",
    "ssti": "The server evaluated the injected template expression: the response "
            "contains its computed result, which the benign request did not.",
    "idor": "Another owner's record was returned to a low-privilege identity.",
    "missing_auth": "Protected data was returned to a request with no credentials.",
    "rbac": "Admin-only content was returned to a non-admin identity.",
    "clickjacking": "The page can be framed: it sends no X-Frame-Options or CSP "
                    "frame-ancestors protection.",
}


def _header(headers: Dict, name: str) -> Optional[str]:
    for k, v in (headers or {}).items():
        if str(k).lower() == name.lower():
            return v
    return None


def _sensitive(name: str, keep: Optional[str]) -> bool:
    return name != keep and bool(_SENSITIVE.search(name or ""))


def redact_pairs(encoded: str, keep: Optional[str] = None) -> str:
    """Redact credential-like fields in a urlencoded string; *keep* (the injected
    parameter) is never redacted, so the payload stays visible."""
    if not encoded:
        return encoded
    pairs = urllib.parse.parse_qsl(encoded, keep_blank_values=True)
    out = urllib.parse.urlencode([(k, REDACTED if _sensitive(k, keep) else v)
                                  for k, v in pairs])
    # show the marker literally (it is still shell-quoted by the caller)
    return out.replace(urllib.parse.quote_plus(REDACTED), REDACTED)


def redact_url(url: str, keep: Optional[str] = None) -> str:
    parts = urllib.parse.urlsplit(url)
    if not parts.query:
        return url
    return urllib.parse.urlunsplit(parts._replace(query=redact_pairs(parts.query, keep)))


def redact_headers(headers: Dict) -> Dict[str, str]:
    """Keep header names; replace cookie values and credential headers."""
    out: Dict[str, str] = {}
    for k, v in (headers or {}).items():
        low = str(k).lower()
        if low == "cookie":
            names = [c.split("=", 1)[0].strip() for c in str(v).split(";") if c.strip()]
            out[k] = "; ".join(f"{n}={REDACTED}" for n in names)
        elif low in ("authorization", "proxy-authorization") or (
                low != "content-type" and _SENSITIVE.search(low)):
            out[k] = REDACTED
        else:
            out[k] = str(v)
    return out


def curl_command(request: Dict, keep: Optional[str] = None) -> str:
    """The request as a POSIX shell curl command, every argument quoted."""
    args = ["curl", "-i", "-X", str(request.get("method") or "GET")]
    for k, v in redact_headers(request.get("headers") or {}).items():
        args += ["-H", f"{k}: {v}"]
    body = request.get("body")
    if body is not None:
        args += ["--data-raw", redact_pairs(body, keep)]
    args.append(redact_url(str(request.get("url") or ""), keep))
    return " ".join(shlex.quote(a) for a in args)


def excerpt(body: str, payload: str = "", limit: int = EXCERPT_CHARS) -> str:
    """At most *limit* characters of *body*, centred on *payload* when it appears."""
    body = body or ""
    if len(body) <= limit:
        return body
    i = body.find(payload) if payload else -1
    if i < 0:
        return body[:limit] + "…"
    start = max(0, i - max(0, limit - len(payload)) // 2)
    end = min(len(body), start + limit)
    start = max(0, end - limit)
    return ("…" if start else "") + body[start:end] + ("…" if end < len(body) else "")


def build_proof(vuln: str, pinned: Dict, param: Optional[str] = None,
                now: Optional[datetime] = None) -> Dict:
    """Proof dict from an oracle's pinned exchange (``Oracle.proof``)."""
    resp = pinned["resp"]
    payload = str(pinned.get("payload") or "")
    baseline = pinned.get("baseline")
    req = getattr(resp, "request", None) or {}
    when = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    proof = {
        "curl": curl_command(req, keep=param),
        "method": str(req.get("method") or ""),
        "url": redact_url(str(req.get("url") or ""), keep=param),
        "status": resp.status,
        "why": WHY.get(vuln, "The live request reproduced the finding."),
        "evidence": excerpt(resp.body, payload),
        "elapsed_ms": int(round(resp.elapsed * 1000)),
        "timestamp": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if vuln == "open_redirect":
        proof["location"] = _header(resp.headers, "Location") or ""
    elif vuln in ("command_injection", "sqli_time") and isinstance(baseline, (int, float)):
        proof["baseline_ms"] = int(round(baseline * 1000))
    elif vuln == "sqli" and baseline is not None and hasattr(baseline, "status"):
        proof["baseline"] = {"status": baseline.status, "length": len(baseline.body or "")}
        proof["length"] = len(resp.body or "")
    elif vuln == "ssti":
        # The payload text is not in the response (it was evaluated), so centre
        # the excerpt on the computed result instead.
        from .fitness import SSTI_PRODUCT
        proof["expected"] = SSTI_PRODUCT
        proof["evidence"] = excerpt(resp.body, SSTI_PRODUCT)
        if baseline is not None and hasattr(baseline, "status"):
            proof["baseline"] = {"status": baseline.status,
                                 "length": len(baseline.body or "")}
            proof["length"] = len(resp.body or "")
    elif vuln == "clickjacking":
        xfo = _header(resp.headers, "X-Frame-Options") or "absent"
        csp = _header(resp.headers, "Content-Security-Policy") or "absent"
        proof["evidence"] = f"X-Frame-Options: {xfo}\nContent-Security-Policy: {csp}"
    return proof
