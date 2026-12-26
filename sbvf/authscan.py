"""Authenticated scanning: log in to a target, carry the session cookie or bearer
token through the oracle, detect a dropped session, and re-login automatically
mid-scan.

Opt-in. A :class:`~sbvf.oracles.Target` with no ``AuthSession`` attached behaves
exactly as before, so the deterministic baseline experiment (which never builds one)
is unaffected.

Design notes:
  - Login / canary / re-login traffic goes through this module's own opener and is
    counted in :attr:`AuthSession.auth_requests`, never in ``Target.requests`` (the
    evaluation budget / ``evals_to_first`` metric).
  - "Logged out" is recognised only from a *configured* signal -- a body marker or a
    redirect to the exact login path on the target's own host -- never from a bare
    401/403, because ``idor_safe`` / ``rbac_safe`` / ``missing_auth`` endpoints return
    those as their safe answer.
  - The same ``AuthSession`` is shared across every ``Target`` built for a scan (one
    login per scan, not one per seed/run).
"""
from __future__ import annotations

import http.cookiejar
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

# Kept local (not imported from .oracles) so this module has no sbvf dependency and
# oracles.py can import AuthError from here without a circular import.
_LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}

_REDIRECT_CODES = {301, 302, 303, 307, 308}


class AuthError(RuntimeError):
    """Raised when a session is lost and re-login cannot recover it."""


@dataclass
class LoginRecipe:
    """A declarative description of how to authenticate to a target.

    ``form`` login posts URL-encoded fields; ``json`` login posts a JSON body and
    (optionally) reads a bearer token out of the JSON response at ``token_json_path``
    (a dotted path, e.g. ``"authentication.token"``). ``csrf_field`` / ``csrf_regex``
    scrape a hidden anti-CSRF token from a GET of ``path`` first.
    """
    path: str                                   # login endpoint, e.g. "/login.php"
    credentials: dict = field(default_factory=dict)
    method: str = "POST"
    kind: str = "form"                          # "form" | "json"
    csrf_field: str | None = None               # hidden token field to include in the post
    csrf_regex: str | None = None               # regex (group 1 = token) searched in GET of path
    token_json_path: str | None = None          # dotted path into a JSON login response -> token
    header: str = "Authorization"               # header carrying the bearer token
    header_template: str = "Bearer {token}"
    extra_cookies: dict | None = None           # cookies to set after login (e.g. DVWA security=low)
    logged_out_body: str | None = None          # regex; a match in a response body => session lost
    login_redirect: str | None = None           # a redirect to this exact path => session lost


def _dig(obj, dotted: str):
    """Follow a dotted path through nested dict/list JSON; return None if absent."""
    cur = obj
    for key in dotted.split("."):
        try:
            cur = cur[int(key)] if isinstance(cur, list) else cur[key]
        except (KeyError, IndexError, TypeError, ValueError):
            return None
    return cur


class AuthSession:
    """Holds the authenticated state (cookies + optional bearer token) for a target
    and knows how to (re-)establish it from a :class:`LoginRecipe`."""

    def __init__(self, base: str, recipe: LoginRecipe,
                 allow_remote: bool = False, timeout: float = 15.0):
        host = urllib.parse.urlparse(base).hostname or ""
        if host not in _LOCAL_HOSTS and not allow_remote:
            raise ValueError(
                f"Auth target host '{host}' is not local. Pass allow_remote=True only "
                f"for a target you are explicitly authorized to test.")
        self.base = base.rstrip("/")
        self.recipe = recipe
        self.timeout = timeout
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar))
        self._token: str | None = None
        self.auth_requests = 0        # separate from Target.requests (the eval budget)
        self.relogins = 0

    # -- low-level (own counter, never touches Target.requests) -------------------
    def _raw(self, method: str, path: str, data: bytes | None = None,
             headers: dict | None = None):
        self.auth_requests += 1
        req = urllib.request.Request(self.base + path, data=data,
                                     headers=headers or {}, method=method)
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                return r.status, r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace")

    # -- public -------------------------------------------------------------------
    def login(self) -> "AuthSession":
        """Run the login flow, populating cookies and (for JSON logins) a token."""
        r = self.recipe
        data = dict(r.credentials)
        if r.csrf_field and r.csrf_regex:
            _, body = self._raw("GET", r.path)
            m = re.search(r.csrf_regex, body)
            if m:
                data[r.csrf_field] = m.group(1)
        if r.kind == "json":
            payload = json.dumps(data).encode()
            _, body = self._raw(r.method, r.path, data=payload,
                                headers={"Content-Type": "application/json"})
            if r.token_json_path:
                try:
                    self._token = _dig(json.loads(body), r.token_json_path)
                except (ValueError, TypeError):
                    self._token = None
        else:
            payload = urllib.parse.urlencode(data).encode()
            self._raw(r.method, r.path, data=payload,
                      headers={"Content-Type": "application/x-www-form-urlencoded"})
        return self

    def refresh(self) -> "AuthSession":
        """Re-run the login flow after a detected session loss."""
        self.relogins += 1
        return self.login()

    def cookies(self) -> dict:
        c = {ck.name: ck.value for ck in self.jar}
        if self.recipe.extra_cookies:
            c.update(self.recipe.extra_cookies)
        return c

    def auth_headers(self) -> dict:
        if self._token:
            return {self.recipe.header: self.recipe.header_template.format(token=self._token)}
        return {}

    def looks_logged_out(self, resp) -> bool:
        """True only on a configured logout signal (never a bare 401/403)."""
        r = self.recipe
        if r.logged_out_body and resp.body and re.search(r.logged_out_body, resp.body):
            return True
        if r.login_redirect and resp.status in _REDIRECT_CODES:
            loc = (resp.headers or {}).get("Location", "")
            pu = urllib.parse.urlsplit(loc)
            own = urllib.parse.urlsplit(self.base).hostname
            if (not pu.hostname or pu.hostname == own) and pu.path == r.login_redirect:
                return True
        return False
