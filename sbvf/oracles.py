"""Oracle and request layer.

Sends a test string to the local target, computes fitness, and counts the number
of evaluations (HTTP requests) -- the primary efficiency metric in SBST research.

Safety constraint: rejects any non-local host unless allow_remote=True is passed
explicitly.
"""
from __future__ import annotations

import contextlib
import html
import re
import time
from collections import Counter
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

from . import fitness as F
from .authscan import AuthError

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}


@dataclass
class Resp:
    status: int
    body: str
    headers: dict
    elapsed: float
    # The request exactly as sent (method, url, headers, form body). Captured here,
    # at send time, because several oracles change state for a single request only
    # (missing_auth drops cookies, idor adds a token): rebuilding it afterwards from
    # the oracle would misreport what was actually sent. Used for proof packs.
    request: dict = field(default_factory=dict)


class Target:
    def __init__(self, base_url: str, allow_remote: bool = False, timeout: float = 5.0,
                 cookies: dict | None = None, auth=None, headers: dict | None = None,
                 max_relogin: int = 1):
        host = urllib.parse.urlparse(base_url).hostname or ""
        if host not in LOCAL_HOSTS and not allow_remote:
            raise ValueError(
                f"Target host '{host}' is not local. The framework is restricted to "
                f"localhost for ethical reasons. Pass allow_remote=True only for targets "
                f"you have explicit authorization to test.")
        self.base = base_url.rstrip("/")
        self.timeout = timeout
        self.cookies = cookies or {}   # static session cookies for authenticated real apps
        self.auth = auth               # optional AuthSession (adds cookies/bearer + re-login)
        self.headers = headers or {}   # static extra request headers
        self.max_relogin = max_relogin
        self._auth_enabled = True      # toggled off by unauthenticated()
        self.requests = 0  # evaluation counter (login/re-login traffic excluded)

    def _auth_active(self) -> bool:
        return self.auth is not None and self._auth_enabled

    def _request_headers(self) -> dict:
        """Cookie header + static headers + (when active) the AuthSession's cookies
        and bearer header."""
        headers = dict(self.headers)
        cookies = dict(self.cookies)
        if self._auth_active():
            cookies.update(self.auth.cookies())
            headers.update(self.auth.auth_headers())
        if cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
        return headers

    @contextlib.contextmanager
    def unauthenticated(self):
        """Within the block, drop static cookies, the AuthSession's cookies/bearer,
        and automatic re-login together -- so a truly unauthenticated request is sent
        (used by the missing_auth oracle)."""
        saved_cookies, saved_enabled = self.cookies, self._auth_enabled
        self.cookies, self._auth_enabled = {}, False
        try:
            yield
        finally:
            self.cookies, self._auth_enabled = saved_cookies, saved_enabled

    def get(self, path: str, params: dict | None = None) -> Resp:
        return self.send("GET", path, query=params)

    def post(self, path: str, data: dict | None = None,
             query: dict | None = None) -> Resp:
        return self.send("POST", path, query=query, body=data)

    def send(self, method: str, path: str, query: dict | None = None,
             body: dict | None = None, follow_redirects: bool = True,
             _relogin: int = 0) -> Resp:
        """Issue one request. With follow_redirects=False a 3xx is returned as-is
        (needed by the open-redirect oracle to read the Location header).

        When an AuthSession is attached and a response shows the session was lost,
        re-login once and retry the same request (the retry does not re-count against
        the evaluation budget)."""
        url = self.base + path
        if query:
            url += "?" + urllib.parse.urlencode(query)
        headers = self._request_headers()
        data = None
        if body is not None:
            data = urllib.parse.urlencode(body).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if _relogin == 0:
            self.requests += 1   # one logical evaluation; re-login retries don't re-count
        resp = self._issue(method, url, data, headers, follow_redirects)
        if self._auth_active() and self.auth.looks_logged_out(resp):
            if _relogin >= self.max_relogin:
                raise AuthError(
                    f"session lost and re-login cap ({self.max_relogin}) reached for "
                    f"{method} {path}")
            self.auth.refresh()
            return self.send(method, path, query, body, follow_redirects,
                             _relogin=_relogin + 1)
        return resp

    def _issue(self, method, url, data, headers, follow_redirects) -> Resp:
        t0 = time.perf_counter()
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        sent = {"method": method, "url": url, "headers": dict(headers),
                "body": data.decode("utf-8", "replace") if data is not None else None}
        opener = self._opener(follow_redirects)
        try:
            with opener.open(req, timeout=self.timeout) as r:
                text = r.read().decode("utf-8", "replace")
                return Resp(r.status, text, dict(r.headers), time.perf_counter() - t0, sent)
        except urllib.error.HTTPError as e:
            text = e.read().decode("utf-8", "replace")
            return Resp(e.code, text, dict(e.headers), time.perf_counter() - t0, sent)
        except TimeoutError:
            # The server accepted the request but its answer outlasted the timeout
            # (e.g. an injected `sleep`): a response that took at least that long,
            # not a crash. Status 0 + elapsed lets time-based oracles judge it.
            # Connect timeouts arrive wrapped in URLError and still raise, so an
            # unreachable host never looks like timing evidence.
            return Resp(0, "", {}, time.perf_counter() - t0, sent)

    def _opener(self, follow_redirects: bool) -> urllib.request.OpenerDirector:
        if follow_redirects:
            return urllib.request.build_opener()
        return urllib.request.build_opener(_NoRedirect())


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Return the 3xx response instead of following it, so the oracle can inspect
    the Location header (the open-redirect target)."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Oracle:
    """Binds a vulnerability type to an endpoint and evaluates a single individual."""

    # Sentinel in a path template marking where a path-segment payload is injected.
    PATH_SENTINEL = "__SBVF__"

    def __init__(self, target: Target, path: str, param: str | None, vuln: str,
                 selenium_checker=None, low_priv_token: str = "u1",
                 extra: dict | None = None, method: str = "GET",
                 where: str = "query", path_template: str | None = None,
                 strict: bool = False, redirect_decoy: str | None = None):
        self.target = target
        # An allow-listed URL that an open-redirect filter accepts as a substring
        # (operator-supplied, app-specific). Fills the {DECOY} slot in the
        # open_redirect grammar; without it those payloads are skipped.
        self.redirect_decoy = redirect_decoy
        # strict=True (used by live confirmation of static findings, never by the
        # baseline experiments) adds cross-checks before an XSS / SQLi verdict counts:
        # the evidence must be absent from a benign response and must reproduce.
        # They cost extra requests, so the default keeps the research oracle exact.
        self.strict = strict
        self.path = path
        self.param = param
        self.vuln = vuln
        self.selenium = selenium_checker
        self.low_priv_token = low_priv_token  # identity used for access-control tests
        self.extra = extra or {}  # fixed extra query params (e.g. DVWA's Submit=Submit)
        self.method = method.upper()          # GET | POST
        self.where = where                    # query | body | path
        self.path_template = path_template    # for where == "path"
        self._baseline = None  # cached benign response for boolean-based SQLi
        self._baseline_elapsed = 0.0          # benign timing for time-based cmd injection
        # The exchange that first confirmed the vulnerability (for the proof pack):
        # {"resp": Resp, "payload": str, "baseline": Resp | float | None}. Pinned on
        # the first confirmation and never overwritten.
        self.proof = None

    def _params(self, payload) -> dict:
        p = dict(self.extra)
        if self.param:
            p[self.param] = payload
        return p

    def _dispatch(self, payload, follow_redirects: bool = True) -> Resp:
        """Send *payload* at the configured location (query / body / path)."""
        if self.where == "path":
            tpl = self.path_template or (self.path.rstrip("/") + "/" + self.PATH_SENTINEL)
            req_path = tpl.replace(self.PATH_SENTINEL, urllib.parse.quote(str(payload), safe=""))
            return self.target.send(self.method, req_path, query=self.extra or None,
                                    follow_redirects=follow_redirects)
        if self.where == "body" or self.method == "POST":
            return self.target.send("POST", self.path, query=self.extra or None,
                                    body=self._params(payload),
                                    follow_redirects=follow_redirects)
        return self.target.send("GET", self.path, query=self._params(payload),
                                follow_redirects=follow_redirects)

    def _record(self, fit: float, confirmed: bool, resp: Resp, payload,
                baseline=None) -> tuple[float, bool]:
        """Pass a verdict through, pinning the first confirming exchange."""
        if confirmed and self.proof is None:
            self.proof = {"resp": resp, "payload": payload, "baseline": baseline}
        return fit, confirmed

    # -- strict-mode cross-checks (live confirmation only) --------------------
    _BENIGN = "zzz_no_such_value"

    def _benign(self) -> Resp:
        """Benign response for this endpoint, fetched once and cached."""
        if self._baseline is None:
            self._baseline = self._dispatch(self._BENIGN)
        return self._baseline

    def _xss_is_new(self, body: str) -> bool:
        """True when the response carries an XSS proof the benign page does not.
        A page that already contains e.g. ``<script>alert(1)</script>`` is not
        evidence that *our* payload was injected."""
        found = Counter(m.group(0) for m in F.XSS_PROOF_RE.finditer(body))
        base = Counter(m.group(0) for m in F.XSS_PROOF_RE.finditer(self._benign().body))
        return bool(found - base)      # counts, so a second copy of a static proof is new

    @staticmethod
    def _strip(body: str, payload: str) -> str:
        """Body with every reflection of the payload removed, so pages that echo
        the input are compared on what the query returned, not on the echo.
        Covers the raw, URL-encoded and HTML-escaped forms (PHP writes ' as
        &#039;, Python as &#x27;, others as &#39;)."""
        esc = html.escape(payload, quote=False).replace('"', "&quot;")
        forms = {payload, urllib.parse.quote(payload), urllib.parse.quote_plus(payload),
                 html.escape(payload)}
        forms |= {esc.replace("'", q) for q in ("&#039;", "&#39;", "&#x27;", "&apos;")}
        out = body or ""
        for form in sorted(forms, key=len, reverse=True):   # longest first
            if form:
                out = out.replace(form, "")
        return out

    # Per-request noise (CSRF tokens, nonces, session ids, timestamps) that would
    # make two otherwise identical responses differ.
    _VOLATILE_RE = re.compile(r"[0-9a-fA-F]{16,}|[A-Za-z0-9+/_-]{32,}={0,2}|\b\d{9,}\b")

    @classmethod
    def _norm(cls, body: str) -> str:
        return cls._VOLATILE_RE.sub("", body or "")

    def _strict_sqli(self, payload: str, r: Resp, fit: float,
                     confirmed: bool) -> tuple[float, bool]:
        base = self._benign()
        if confirmed and F.SQL_ERR_RE.search(r.body):
            # Error-based: the error must be caused by the payload, not always shown.
            if F.SQL_ERR_RE.search(base.body):
                return 0.5, False
            return fit, True
        if confirmed:
            # Boolean-based: the changed result must be stable on a second try,
            # the benign response must be stable too, and the difference must
            # survive removing the reflected payload.
            again = self._dispatch(payload)
            base2 = self._dispatch(self._BENIGN)
            first = self._norm(self._strip(r.body, payload))
            benign = self._norm(self._strip(base.body, self._BENIGN))
            stable = (first == self._norm(self._strip(again.body, payload))
                      and benign == self._norm(self._strip(base2.body, self._BENIGN)))
            if stable and first != benign:
                return fit, True
            return 0.5, False
        # Database error signatures beyond the research set (MySQL, SQL Server,
        # PostgreSQL drivers, JDBC, ...): confirmed only when the benign request
        # does not show the same error.
        if F.STRICT_SQL_ERR_RE.search(r.body) and not F.STRICT_SQL_ERR_RE.search(base.body):
            return 1.0, True
        return fit, False

    def _resolve_redirect(self, payload: str):
        """Fill the open-redirect bypass placeholders. Returns the payload with
        {SELF} -> the scanned app's own origin and {DECOY} -> the configured
        allow-listed URL, or None when a {DECOY} slot has no decoy to fill it."""
        if "{DECOY}" in payload:
            if not self.redirect_decoy:
                return None
            payload = payload.replace("{DECOY}", self.redirect_decoy)
        if "{SELF}" in payload:
            base = self.target.base if "//" in self.target.base else "//" + self.target.base
            payload = payload.replace("{SELF}", base)
        return payload

    def evaluate(self, individual) -> tuple[float, bool]:
        payload = individual.render()
        if self.vuln == "xss":
            r = self._dispatch(payload)
            fit, confirmed = F.xss_fitness(payload, r.body)
            if confirmed and self.strict and not self._xss_is_new(r.body):
                fit, confirmed = 0.5, False    # the "proof" was already on the page
            if confirmed and self.selenium is not None:
                confirmed = self.selenium.confirm_xss(self.path, self.param, payload)
            return self._record(fit, confirmed, r, payload)
        if self.vuln == "sqli":
            r = self._dispatch(payload)
            # Benign baseline, constant per endpoint, fetched once for boolean detection.
            fit, confirmed = F.sqli_fitness(payload, r, self._benign())
            if self.strict:
                fit, confirmed = self._strict_sqli(payload, r, fit, confirmed)
            return self._record(fit, confirmed, r, payload, baseline=self._baseline)
        if self.vuln == "sqli_time":
            # Time-based (blind) SQLi, strict live confirmation only. Compare the
            # payload's response time against a benign baseline, fetched once.
            if self._baseline_elapsed == 0.0:
                self._baseline_elapsed = self._dispatch(self._BENIGN).elapsed
            r = self._dispatch(payload)
            fit, confirmed = F.sqli_time_fitness(payload, r, self._baseline_elapsed)
            if confirmed:
                # One slow response can be jitter: the delay must reproduce while a
                # fresh benign request stays fast (same guard as time-based cmdi).
                again = self._dispatch(payload)
                benign = self._dispatch(self._BENIGN).elapsed
                if not F.sqli_time_fitness(payload, again, benign)[1]:
                    fit, confirmed = 0.5, False
            return self._record(fit, confirmed, r, payload, baseline=self._baseline_elapsed)
        if self.vuln == "ssti":
            r = self._dispatch(payload)
            # Benign baseline, fetched once: a page that already shows the product
            # number is not evidence of template evaluation.
            fit, confirmed = F.ssti_fitness(payload, r, self._benign())
            return self._record(fit, confirmed, r, payload, baseline=self._baseline)
        if self.vuln == "command_injection":
            if self._baseline_elapsed == 0.0:
                self._baseline_elapsed = self._dispatch("127.0.0.1").elapsed
            r = self._dispatch(payload)
            fit, confirmed = F.command_injection_fitness(payload, r, self._baseline_elapsed)
            if confirmed and F.CMDI_MARKER not in r.body:
                # Timing-only evidence: one slow response can be network jitter, so
                # the delay must reproduce while a fresh benign request stays fast.
                again = self._dispatch(payload)
                benign = self._dispatch("127.0.0.1").elapsed
                if not F.command_injection_fitness(payload, again, benign)[1]:
                    fit, confirmed = 0.5, False
            return self._record(fit, confirmed, r, payload, baseline=self._baseline_elapsed)
        if self.vuln == "open_redirect":
            own = urllib.parse.urlsplit(self.target.base).hostname
            payload = self._resolve_redirect(payload)
            if payload is None:          # {DECOY} slot with no decoy configured
                return 0.1, False        # not usable; don't spend a request on it
            r = self._dispatch(payload, follow_redirects=False)
            fit, confirmed = F.open_redirect_fitness(payload, r, own_host=own)
            return self._record(fit, confirmed, r, payload)
        if self.vuln == "idor":
            # Act as the low-privilege user; the payload is the object id tried.
            # Route it through _dispatch so the id lands at the configured site
            # (query / path / body) -- a path-segment id must go in the path, not
            # the query -- while the low-priv token rides along as a query param.
            saved = self.extra
            self.extra = {**self.extra, "token": self.low_priv_token}
            try:
                r = self._dispatch(payload)
            finally:
                self.extra = saved
            fit, confirmed = F.idor_fitness(r.body, r.status, self.low_priv_token)
            return self._record(fit, confirmed, r, payload)
        if self.vuln == "missing_auth":
            # Public-endpoint test: request the object with NO identity. The payload
            # is a benign object id; _dispatch sends it at the configured site
            # (query / path / body). Cookies, any AuthSession session/bearer, and
            # automatic re-login are all dropped for this one request so the result
            # reflects a truly unauthenticated caller.
            with self.target.unauthenticated():
                r = self._dispatch(payload)
            fit, confirmed = F.missing_auth_fitness(r.body, r.status)
            return self._record(fit, confirmed, r, payload)
        if self.vuln == "rbac":
            # Non-admin request plus an optional tampered key=value escalation vector.
            params = {"token": self.low_priv_token}
            vec = payload.strip()
            if "=" in vec:
                k, v = vec.split("=", 1)
                params[k] = v
            r = self.target.get(self.path, params)
            fit, confirmed = F.rbac_fitness(r.body, r.status)
            return self._record(fit, confirmed, r, payload)
        if self.vuln == "clickjacking":
            r = self.target.get(self.path)
            framed = None
            if self.selenium is not None:
                framed = self.selenium.confirm_framing(self.path)
            fit, confirmed = F.clickjacking_fitness(r.headers, framed)
            return self._record(fit, confirmed, r, payload)
        raise ValueError(self.vuln)
