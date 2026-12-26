"""Live confirmation of static findings against a running target.

After the static scan, the dashboard can optionally *confirm* findings by driving
the search-based engine against a running instance of the application:

    static finding  ->  derived endpoint  ->  GA search  ->  confirmed / not reproduced

This is **connect-only**: it never launches the application (the user runs it
themselves) and only sends HTTP requests to a base URL they provide. The
:class:`~sbvf.oracles.Target` layer refuses any non-local host unless
``allow_remote`` is set, so by default confirmation is restricted to localhost.

Only the HTTP-observable classes are confirmable (``xss``, ``sqli``,
``command_injection``, ``open_redirect``, ``idor`` and the ``missing_auth`` /
public-endpoint probe derived from each IDOR). Code-level findings (crypto,
deserialization, supply chain, exception handling) carry no response signal, so
they are left untouched and simply report no dynamic confirmation.
"""
from __future__ import annotations

from typing import Callable, Dict, List, Optional

from .bridge import derive_endpoints
from .model import Step
from .routes import Route, RouteKey

# A short, human label per confirmable class for the streamed step text.
_LABEL = {
    "xss": "XSS", "sqli": "SQL injection", "command_injection": "command injection",
    "open_redirect": "open redirect", "idor": "IDOR",
    "ssti": "template injection (SSTI)",
    "sqli_time": "time-based SQL injection",
    "missing_auth": "missing authentication (public endpoint)",
}


def _where_suffix(param: Optional[str], where: str) -> str:
    if where == "path":
        return f" [path {param}]"
    if where == "body":
        return f" [POST {param}]"
    return f"?{param}=" if param else ""


class TargetUnreachable(RuntimeError):
    """The base URL could not be reached (the app is probably not running)."""


def _with_time_based(eps):
    """Add a time-based (blind) SQLi probe alongside every ordinary SQLi endpoint.

    Strict live confirmation also tries a timing oracle: a database that pauses for
    the injected ``SLEEP(3)`` proves the injection even on a blind point where the
    boolean/error checks see no visible change. This twin is created only here, so
    the ``sqli_time`` grammar is never exercised by the research experiments. The
    time probe is appended after the ordinary one, so a cheaper boolean/error
    confirmation is found first and the slow timing probe only runs when needed.
    """
    from dataclasses import replace
    out = list(eps)
    for e in list(eps):
        if e.vuln == "sqli":
            out.append(replace(e, vuln="sqli_time", note=f"time-based {e.note}"))
    return out


def _sessions_differ(auth_a, auth_b) -> Optional[str]:
    """None if A and B are genuinely different principals, else why they are not.
    Matching credentials or matching post-login sessions would make every endpoint
    look like an IDOR."""
    if auth_a is None or auth_b is None:
        return "two logged-in accounts are required"
    if getattr(auth_a, "recipe", None) and getattr(auth_b, "recipe", None):
        if auth_a.recipe.credentials == auth_b.recipe.credentials:
            return "both accounts use the same credentials"
    same_cookies = auth_a.cookies() == auth_b.cookies()
    same_token = auth_a.auth_headers() == auth_b.auth_headers()
    if same_cookies and same_token:
        return "both accounts resolved to the same session"
    return None


def _confirm_idor_two_accounts(findings, base_url, auth_a, auth_b, *, cookies,
                               routes, strip_prefix, allow_remote, idor_ids, step):
    """Run two-identity IDOR confirmation for every IDOR finding and attach the
    result in place. Returns the set of ``id(finding)`` that were confirmed (so the
    single-identity search below skips them). A no-op unless *auth_b* is given.
    """
    if auth_b is None:
        return set()
    # Identity guards -- each skipped guard is a free false positive.
    if cookies:
        raise ValueError("two-account IDOR cannot use static cookies= (they would be "
                         "sent as both identities); supply account B via auth_b only")
    auth_a and auth_a.login()
    auth_b.login()
    why = _sessions_differ(auth_a, auth_b)
    if why:
        raise ValueError(f"two-account IDOR needs two distinct identities: {why}")

    from ..oracles import Target
    from .. import idorscan

    target_a = Target(base_url, allow_remote=allow_remote, auth=auth_a)
    target_b = Target(base_url, allow_remote=allow_remote, auth=auth_b)   # no static cookies
    target_anon = Target(base_url, allow_remote=allow_remote)             # no identity

    done = set()
    for f in findings:
        if f.get("vuln") != "idor":
            continue
        eps, _ = derive_endpoints([f], strip_prefix, routes or {})
        specs = [idorscan.IdorSpec(path=e.path, param=e.param, method=e.method,
                                   where=e.where, path_template=e.path_template,
                                   note=e.note)
                 for e in eps if e.vuln == "idor"]
        if not specs:
            continue
        results = idorscan.confirm_idor_accounts(
            specs, target_a, target_b, target_anon=target_anon, ids=idor_ids,
            on_step=lambda s: step(s.kind, s.text, **s.data))
        checks = []
        for res in results:
            for c in res["checks"]:
                check = {"vuln": "idor", "path": c.path, "param": c.param,
                         "method": "GET", "where": res["spec"].where,
                         "algorithm": "two-account",
                         "payload": c.obj_id, "object_id": c.obj_id}
                if c.proof:
                    check["proof"] = c.proof
                checks.append(check)
        if checks:
            f["dynamic"] = {"confirmed": True, "method": "two-account", "checks": checks}
            f["confidence"] = "proven"
            done.add(id(f))
    return done


def confirm_findings(findings: List[dict], base_url: str, *,
                     routes: Optional[Dict[RouteKey, List[Route]]] = None,
                     strip_prefix: str = "", budget: int = 60,
                     algorithm: str = "GA", allow_remote: bool = False,
                     cookies: Optional[dict] = None, auth=None, auth_b=None,
                     idor_ids=None,
                     on_step: Optional[Callable] = None) -> dict:
    """Confirm *findings* against the app running at *base_url*, in place.

    Each confirmable finding is mapped to one or more endpoints and driven by the
    search; a confirmed finding gains a ``dynamic`` key::

        {"confirmed": True, "checks": [{vuln, path, param, method, where,
                                        algorithm, evals, payload}, ...]}

    Returns ``{"attempted": n, "confirmed": m, "findings": k}`` where *attempted*
    and *confirmed* count probes (so they share a unit) and *findings* is how many
    distinct findings were confirmed. Raises :class:`TargetUnreachable`
    if the base URL cannot be reached at all (so the caller can report it without
    losing the static result). ``Target`` raises ``ValueError`` for a non-local
    host unless *allow_remote* is set.
    """
    from ..oracles import Target
    from ..oracles import Oracle
    from ..algorithms import ALGORITHMS
    from ..proof import build_proof

    algo = ALGORITHMS.get(algorithm) or ALGORITHMS["GA"]

    def step(kind: str, text: str, **data):
        if on_step:
            on_step(Step(kind=kind, text=text, data=data))

    # When an AuthSession is supplied, log in once up front and share it across the
    # preflight probe and every per-finding Target (one login per scan).
    if auth is not None:
        auth.login()

    # Preflight: a fresh Target validates the host (ValueError if non-local) and a
    # single request proves the app is actually up before we spend the search budget.
    probe = Target(base_url, allow_remote=allow_remote, cookies=cookies, auth=auth)
    try:
        probe.get("/")
    except Exception as exc:  # URLError / socket error -> not running / wrong port
        raise TargetUnreachable(
            f"could not reach {base_url} - is the application running there? ({exc})")

    attempted = confirmed = findings_confirmed = 0

    # Two-identity IDOR confirmation (reviewer 7.4), opt-in via a second account.
    # Findings confirmed this way are marked proven and skipped by the search loop
    # below, so IDOR is not re-driven as the single-identity grammar search.
    two_account_done = _confirm_idor_two_accounts(
        findings, base_url, auth, auth_b, cookies=cookies, routes=routes,
        strip_prefix=strip_prefix, allow_remote=allow_remote, idor_ids=idor_ids,
        step=step)
    findings_confirmed += len(two_account_done)
    confirmed += len(two_account_done)
    attempted += len(two_account_done)

    for f in findings:
        if id(f) in two_account_done:
            continue
        eps, _ = derive_endpoints([f], strip_prefix, routes or {})
        eps = _with_time_based(eps)
        if not eps:
            continue
        checks = []
        confirmed_sqli = set()
        for e in eps:
            # The time-based twin is a fallback: if the ordinary SQLi probe on the
            # same endpoint already confirmed, skip the slow timing scan.
            if e.vuln == "sqli_time" and (e.path, e.param, e.method, e.where) in confirmed_sqli:
                continue
            attempted += 1
            label = _LABEL.get(e.vuln, e.vuln)
            where = _where_suffix(e.param, e.where)
            try:
                t = Target(base_url, allow_remote=allow_remote, cookies=cookies, auth=auth)
                o = Oracle(t, e.path, e.param, e.vuln, extra=e.extra, method=e.method,
                           where=e.where, path_template=e.path_template,
                           strict=True, redirect_decoy=getattr(e, "decoy", None))
                res = algo(o, budget, 0)
            except Exception as exc:
                step("confirm", f"   could not test {label} at {e.path}{where}: {exc}")
                continue
            if res.confirmed:
                if e.vuln == "sqli":
                    confirmed_sqli.add((e.path, e.param, e.method, e.where))
                check = {
                    "vuln": e.vuln, "path": e.path, "param": e.param,
                    "method": e.method, "where": e.where, "algorithm": res.algorithm,
                    "evals": res.evals_to_first, "payload": res.best_payload}
                if o.proof:                     # the exchange that proved it
                    check["proof"] = build_proof(e.vuln, o.proof, param=e.param)
                checks.append(check)
                step("confirm", f"   CONFIRMED {label}: {e.method} {e.path}{where} "
                                f"in {res.evals_to_first} request(s)")
            else:
                step("confirm", f"   not reproduced: {label} at {e.path}{where}")
        if checks:
            f["dynamic"] = {"confirmed": True, "checks": checks}
            f["confidence"] = "proven"         # reproduced against the running app
            confirmed += len(checks)         # confirmed probes, same unit as attempted
            findings_confirmed += 1
    return {"attempted": attempted, "confirmed": confirmed,
            "findings": findings_confirmed}


def confirm_endpoints(endpoints: List, base_url: str, *, budget: int = 60,
                      algorithm: str = "GA", allow_remote: bool = False,
                      cookies: Optional[dict] = None, auth=None,
                      time_based: bool = False,
                      on_step: Optional[Callable] = None) -> dict:
    """Confirm an explicit list of :class:`~sbvf.external.ExternalEndpoint` against
    the app running at *base_url*, with the strict live-confirmation oracle.

    This is the entry used when the endpoints come from an imported OpenAPI/Postman
    spec (:mod:`sbvf.apispec`) rather than from a static finding: each endpoint is
    driven by one search pass with ``Oracle(strict=True)``, so an unlabelled API
    surface yields proofs, not guesses. (It never launches the app; the user runs
    it and SBVF connects, same contract as :func:`confirm_findings`.)

    Returns ``{"attempted", "confirmed", "results"}`` where *results* is one row per
    endpoint ``{vuln, path, param, method, where, confirmed, [algorithm, evals,
    payload, proof, error]}``. Raises :class:`TargetUnreachable` if the base URL is
    down, and ``Target`` raises ``ValueError`` for a non-local host unless
    *allow_remote* is set."""
    from ..oracles import Target, Oracle
    from ..algorithms import ALGORITHMS
    from ..proof import build_proof

    algo = ALGORITHMS.get(algorithm) or ALGORITHMS["GA"]

    def step(kind: str, text: str, **data):
        if on_step:
            on_step(Step(kind=kind, text=text, data=data))

    if auth is not None:
        auth.login()

    probe = Target(base_url, allow_remote=allow_remote, cookies=cookies, auth=auth)
    try:
        probe.get("/")
    except Exception as exc:
        raise TargetUnreachable(
            f"could not reach {base_url} - is the application running there? ({exc})")

    eps = _with_time_based(endpoints) if time_based else list(endpoints)
    attempted = confirmed = 0
    results: List[dict] = []
    confirmed_sqli: set = set()
    for e in eps:
        if e.vuln == "sqli_time" and (e.path, e.param, e.method, e.where) in confirmed_sqli:
            continue
        attempted += 1
        label = _LABEL.get(e.vuln, e.vuln)
        where = _where_suffix(e.param, e.where)
        row = {"vuln": e.vuln, "path": e.path, "param": e.param,
               "method": e.method, "where": e.where, "confirmed": False}
        try:
            t = Target(base_url, allow_remote=allow_remote, cookies=cookies, auth=auth)
            o = Oracle(t, e.path, e.param, e.vuln, extra=e.extra, method=e.method,
                       where=e.where, path_template=e.path_template,
                       strict=True, redirect_decoy=getattr(e, "decoy", None))
            res = algo(o, budget, 0)
        except Exception as exc:
            row["error"] = str(exc)
            results.append(row)
            step("confirm", f"   could not test {label} at {e.path}{where}: {exc}")
            continue
        if res.confirmed:
            if e.vuln == "sqli":
                confirmed_sqli.add((e.path, e.param, e.method, e.where))
            row.update(confirmed=True, algorithm=res.algorithm,
                       evals=res.evals_to_first, payload=res.best_payload)
            if o.proof:
                row["proof"] = build_proof(e.vuln, o.proof, param=e.param)
            confirmed += 1
            step("confirm", f"   CONFIRMED {label}: {e.method} {e.path}{where} "
                            f"in {res.evals_to_first} request(s)")
        else:
            step("confirm", f"   not reproduced: {label} at {e.path}{where}")
        results.append(row)
    return {"attempted": attempted, "confirmed": confirmed, "results": results}
