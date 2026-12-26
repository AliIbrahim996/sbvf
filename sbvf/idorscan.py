"""Two-identity IDOR confirmation (reviewer item 7.4).

Static analysis can only *suspect* an insecure direct object reference. This module
*confirms* one dynamically with two authenticated identities, which is how the most
common real-world API bug (OWASP API #1) is actually demonstrated:

    1. As account A, read an object A owns (status 200, record its content).
    2. As account B, request the *same* object.
    3. If B is served A's data, the object reference is not access-controlled -> IDOR.

Confirmation is a **three-response token differential**, not a body-similarity score:
two users' copies of the same page differ in only a few fields, so a whole-body
similarity would "confirm" B simply viewing B's own record at A's URL. Instead we
isolate the tokens that identify *A's* object -- the tokens in A's response that are
absent from a control response B gets for one of B's *own* objects -- and confirm
only when those A-specific tokens show up in what B was served.

Design / safety:
  - **Confirm-only and grammar-free.** This runs no search and touches none of the
    baseline ``GRAMMARS`` / ``TRANSFORMS``; it is never added to ``DYNAMIC_VULNS`` or
    the experiment bridge, so the deterministic research experiment is unaffected.
  - **GET only.** Replaying B's request against A's object must never change state,
    so any non-GET endpoint is skipped (``state-changing``).
  - **Identity guards.** A and B must be genuinely different principals (distinct
    credentials and distinct post-login sessions); B's requests must not inherit A's
    static cookies. A public endpoint (an anonymous request also gets the data) is
    *not* reported here -- that is the ``missing_auth`` probe's job.
  - Credentials come from the caller (env-sourced in the integrations), never argv.
"""
from __future__ import annotations

import json
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

# Per-request noise (CSRF tokens, nonces, session ids, long digit runs) that makes
# two otherwise identical responses differ. Mirrors ``oracles.Oracle._VOLATILE_RE``;
# kept as a local copy so this module stays off the experiment path.
_VOLATILE_RE = re.compile(r"[0-9a-fA-F]{16,}|[A-Za-z0-9+/_-]{32,}={0,2}|\b\d{9,}\b")
_WORD_RE = re.compile(r"[A-Za-z0-9_]{4,}")

# A path-segment id goes where this sentinel sits in a path template (same marker
# the oracle uses), e.g. "/api/orders/__SBVF__".
PATH_SENTINEL = "__SBVF__"

# Confirmation thresholds. ``MIN_TOKENS`` A-specific tokens must exist for a verdict
# at all (fewer is reported inconclusive, never confirmed); ``OVERLAP`` of them must
# appear in the other identity's response to count as "served A's data".
MIN_TOKENS = 3
OVERLAP = 0.8
MAX_IDS = 5          # cap on object ids tried per endpoint


@dataclass
class IdorSpec:
    """Where an object id is injected for one candidate IDOR endpoint.

    Shaped after :class:`sbvf.external.ExternalEndpoint`; built from a static finding
    by :func:`sbvf.sast.bridge.derive_endpoints` (via the finding wrapper) or directly
    by tests / integrations."""
    path: str
    param: str = ""
    method: str = "GET"
    where: str = "query"                       # query | path
    path_template: Optional[str] = None        # for where == "path"
    note: str = ""


def _tokens(body: str, drop: Sequence[str] = ()) -> set:
    """Identifying tokens of a response body: JSON leaf values when it parses as
    JSON, else 4+ character word tokens. Volatile noise and the queried id(s) are
    removed so a merely reflected id cannot look like leaked data."""
    cleaned = _VOLATILE_RE.sub("", body or "")
    toks: set = set()
    try:
        obj = json.loads(body) if body and body.strip()[:1] in "[{" else None
    except (ValueError, TypeError):
        obj = None
    if obj is not None:
        def walk(node):
            if isinstance(node, dict):
                for v in node.values():
                    walk(v)
            elif isinstance(node, list):
                for v in node:
                    walk(v)
            elif isinstance(node, bool) or node is None:
                return
            else:
                s = str(node).strip()
                if len(s) >= 3 and not _VOLATILE_RE.fullmatch(s):
                    toks.add(s)
        walk(obj)
    if not toks:                                # non-JSON, or JSON with no usable leaves
        toks = set(_WORD_RE.findall(cleaned))
    for d in drop:
        toks.discard(str(d))
    return toks


def _request_path(spec: IdorSpec, obj_id: str) -> tuple[str, Optional[dict]]:
    """The (path, query) to send for *obj_id* at *spec* -- placement logic mirrored
    from ``Oracle._dispatch`` (query / path), deliberately not imported from it."""
    if spec.where == "path":
        tpl = spec.path_template or (spec.path.rstrip("/") + "/" + PATH_SENTINEL)
        return tpl.replace(PATH_SENTINEL, urllib.parse.quote(str(obj_id), safe="")), None
    return spec.path, {spec.param: obj_id}


def _overlap(universe: set, body: str) -> float:
    """Fraction of *universe* tokens that appear in *body* (0.0 when empty)."""
    if not universe:
        return 0.0
    present = _tokens(body)
    return len(universe & present) / len(universe)


@dataclass
class IdorCheck:
    """One endpoint/object outcome."""
    path: str
    param: str
    obj_id: str
    status: str                      # "confirmed" | "inconclusive" | "skipped"
    reason: str = ""
    a_status: int = 0
    b_status: int = 0
    proof: dict = field(default_factory=dict)


def check_idor(spec: IdorSpec, target_a, target_b, ids_a: Sequence[str], *,
               ids_b: Sequence[str] = (), target_anon=None,
               min_tokens: int = MIN_TOKENS, overlap: float = OVERLAP) -> List[IdorCheck]:
    """Confirm (or not) an IDOR at *spec* for A's objects *ids_a*.

    *target_a* / *target_b* are :class:`sbvf.oracles.Target` objects already carrying
    A's and B's authenticated sessions; *target_anon* (optional) carries no identity
    and is used to rule out a public endpoint. *ids_b* are B's own object ids for the
    endpoint -- used as the control and to drop objects both accounts share. Only the
    first :data:`MAX_IDS` A-ids are tried. GET endpoints only.
    """
    if spec.method.upper() != "GET":
        return [IdorCheck(spec.path, spec.param, "", "skipped",
                          reason="state-changing method not replayed")]
    shared = set(map(str, ids_b))
    candidates = [str(i) for i in ids_a if str(i) not in shared][:MAX_IDS]
    control_id = str(ids_b[0]) if ids_b else "0"   # one of B's own, else a benign id

    out: List[IdorCheck] = []
    for obj_id in candidates:
        path, query = _request_path(spec, obj_id)
        ctl_path, ctl_query = _request_path(spec, control_id)
        try:
            r_a = target_a.send("GET", path, query=query)
        except Exception as exc:
            out.append(IdorCheck(spec.path, spec.param, obj_id, "skipped",
                                 reason=f"A request failed: {exc}"))
            continue
        if r_a.status != 200:
            out.append(IdorCheck(spec.path, spec.param, obj_id, "skipped",
                                 reason=f"A did not own this object (HTTP {r_a.status})",
                                 a_status=r_a.status))
            continue
        try:
            r_ctl = target_b.send("GET", ctl_path, query=ctl_query)
            r_b = target_b.send("GET", path, query=query)
        except Exception as exc:
            out.append(IdorCheck(spec.path, spec.param, obj_id, "skipped",
                                 reason=f"B request failed: {exc}", a_status=r_a.status))
            continue

        # A-specific tokens: in A's object but not in B's own (control) object, with
        # the queried ids themselves removed so a reflected id is not mistaken for data.
        universe = _tokens(r_a.body, drop=(obj_id, control_id)) - _tokens(r_ctl.body,
                                                                          drop=(obj_id, control_id))
        if len(universe) < min_tokens:
            out.append(IdorCheck(spec.path, spec.param, obj_id, "inconclusive",
                                 reason=f"too few distinguishing tokens ({len(universe)})",
                                 a_status=r_a.status, b_status=r_b.status))
            continue

        # Public-endpoint guard: if an anonymous caller is also served A's object,
        # this is missing authentication (reported by that probe), not cross-user IDOR.
        if target_anon is not None:
            try:
                r_anon = target_anon.send("GET", path, query=query)
                if r_anon.status == 200 and _overlap(universe, r_anon.body) >= overlap:
                    out.append(IdorCheck(spec.path, spec.param, obj_id, "skipped",
                                         reason="object is served anonymously "
                                                "(missing authentication, not IDOR)",
                                         a_status=r_a.status, b_status=r_anon.status))
                    continue
            except Exception:
                pass                            # anon failure is not disqualifying

        if r_b.status == 200 and _overlap(universe, r_b.body) >= overlap:
            out.append(IdorCheck(spec.path, spec.param, obj_id, "confirmed",
                                 a_status=r_a.status, b_status=r_b.status,
                                 proof=_proof(spec, obj_id, r_a, r_b, universe)))
        else:
            out.append(IdorCheck(spec.path, spec.param, obj_id, "inconclusive",
                                 reason=f"B was not served A's object (HTTP {r_b.status})",
                                 a_status=r_a.status, b_status=r_b.status))
    return out


def _proof(spec: IdorSpec, obj_id: str, r_a, r_b, universe: set) -> dict:
    """A proof-pack entry for a confirmed two-account IDOR, in the shape the
    dashboard / PDF / SARIF already render (curl, status, why, evidence, timestamp),
    plus two-account extras they ignore."""
    from datetime import datetime, timezone
    from .proof import curl_command, redact_url, excerpt

    req = getattr(r_b, "request", None) or {}
    leaked = sorted(universe & _tokens(r_b.body))[:8]
    when = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "curl": curl_command(req, keep=spec.param or None),
        "method": "GET",
        "url": redact_url(str(req.get("url") or ""), keep=spec.param or None),
        "status": r_b.status,
        "why": "A second account was served the first account's object, so the "
               "object reference is not access-controlled (IDOR).",
        "evidence": excerpt(r_b.body, leaked[0] if leaked else ""),
        "elapsed_ms": int(round(getattr(r_b, "elapsed", 0.0) * 1000)),
        "timestamp": when,
        # two-account extras (renderers ignore unknown keys)
        "account": "B (not the owner)",
        "object_id": str(obj_id),
        "a_status": r_a.status,
        "leaked_tokens": leaked,
    }


def harvest_ids(target, spec: IdorSpec, start_paths=("/",), cap: int = MAX_IDS) -> List[str]:
    """Object ids an authenticated identity can see for *spec*, read from that
    identity's own responses (never a blind numeric sweep, which would reach objects
    whose ownership we cannot attribute).

    For a query endpoint we collect the values its parameter takes in links on the
    crawled pages; for a path endpoint we match the fixed parts of the path template
    and take the segment in the sentinel's place.
    """
    import html as _html
    bodies: List[str] = []
    seen_paths = set()
    queue = list(start_paths) + [spec.path]
    while queue and len(seen_paths) < 12:
        p = queue.pop(0)
        if p in seen_paths:
            continue
        seen_paths.add(p)
        try:
            bodies.append(target.get(p).body or "")
        except Exception:
            continue

    ids: List[str] = []
    seen = set()

    def add(v):
        v = _html.unescape(str(v)).strip()
        if v and v not in seen and len(v) <= 64:
            seen.add(v)
            ids.append(v)

    if spec.where == "path":
        tpl = spec.path_template or (spec.path.rstrip("/") + "/" + PATH_SENTINEL)
        pat = re.compile(re.escape(tpl).replace(re.escape(PATH_SENTINEL), r"([^/\"'<>\s?]+)"))
        for body in bodies:
            for m in pat.finditer(body):
                add(m.group(1))
    elif spec.param:
        pat = re.compile(re.escape(spec.param) + r"=([^&\"'<>\s]+)")
        for body in bodies:
            for m in pat.finditer(body):
                add(m.group(1))
    return ids[:cap]


def confirm_idor_accounts(specs: Sequence[IdorSpec], target_a, target_b, *,
                          target_anon=None, ids=None, start_paths=("/",),
                          on_step=None) -> List[dict]:
    """Run :func:`check_idor` for every GET *spec*, harvesting each account's object
    ids from its own pages (unless *ids* gives explicit ``{"a": [...], "b": [...]}``).

    Returns one result dict per spec that produced at least one confirmation::

        {"spec": IdorSpec, "checks": [IdorCheck, ...]}  # confirmed checks only
    """
    def step(text):
        if on_step:
            from .sast.model import Step
            on_step(Step(kind="confirm", text=text, data={}))

    explicit_a = list((ids or {}).get("a", []))
    explicit_b = list((ids or {}).get("b", []))
    results: List[dict] = []
    for spec in specs:
        if spec.method.upper() != "GET":
            step(f"   skipped IDOR {spec.path}: state-changing method")
            continue
        ids_a = explicit_a or harvest_ids(target_a, spec, start_paths)
        ids_b = explicit_b or harvest_ids(target_b, spec, start_paths)
        if not ids_a:
            step(f"   no objects harvested for IDOR {spec.path} (account A)")
            continue
        checks = check_idor(spec, target_a, target_b, ids_a,
                            ids_b=ids_b, target_anon=target_anon)
        hits = [c for c in checks if c.status == "confirmed"]
        if hits:
            results.append({"spec": spec, "checks": hits})
            step(f"   CONFIRMED IDOR: a second account read {len(hits)} of account "
                 f"A's object(s) at {spec.path}")
        else:
            why = next((c.reason for c in checks if c.reason), "not reproduced")
            step(f"   not reproduced: IDOR at {spec.path} ({why})")
    return results
