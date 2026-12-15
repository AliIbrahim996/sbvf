"""Integrations for real open-source apps that need authentication or REST endpoints.

- WebSession: a cookie-aware GET/POST client for login flows.
- dvwa_prepare: logs into DVWA, resets its database, selects the "low" security level,
  and returns the session cookies to drive the framework's GET-based oracle.
- DVWA / JUICE_SHOP: endpoint configurations for the two apps.

All targets are expected to run locally (the usual ethical constraint applies).
"""
from __future__ import annotations

import http.cookiejar
import os
import re
import urllib.error
import urllib.parse
import urllib.request

from .authscan import AuthSession, LoginRecipe
from .external import ExternalEndpoint

_TOKEN_RE = re.compile(r"user_token'?\s*value='?([0-9a-f]{20,})", re.IGNORECASE)


class WebSession:
    """Minimal cookie-aware HTTP client for login/setup flows."""

    def __init__(self, base: str, timeout: float = 15.0):
        self.base = base.rstrip("/")
        self.timeout = timeout
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar))

    def _open(self, req):
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                return r.status, r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace")

    def get(self, path: str):
        return self._open(urllib.request.Request(self.base + path))

    def post(self, path: str, data: dict):
        body = urllib.parse.urlencode(data).encode()
        return self._open(urllib.request.Request(self.base + path, body))

    def cookies(self) -> dict:
        return {c.name: c.value for c in self.jar}


def dvwa_prepare(base: str = "http://127.0.0.1:8081",
                 user: str = "admin", password: str = "password") -> dict:
    """Return session cookies for an authenticated DVWA at 'low' security.

    Steps: scrape the login anti-CSRF token and authenticate, create/reset the
    database, then pin the security level to 'low' via the security cookie.
    """
    s = WebSession(base)

    _, body = s.get("/login.php")
    data = {"username": user, "password": password, "Login": "Login"}
    m = _TOKEN_RE.search(body)
    if m:
        data["user_token"] = m.group(1)
    s.post("/login.php", data)

    _, body = s.get("/setup.php")
    d = {"create_db": "Create / Reset Database"}
    m = _TOKEN_RE.search(body)
    if m:
        d["user_token"] = m.group(1)
    s.post("/setup.php", d)

    cookies = s.cookies()
    cookies["security"] = "low"      # DVWA reads the difficulty from this cookie
    return cookies


def _env_creds(prefix: str, default_user: str, default_pass: str) -> tuple[str, str]:
    """Read credentials from the environment (never argv/results), with a lab default.

    e.g. prefix="DVWA" reads DVWA_USER / DVWA_PASS."""
    return (os.environ.get(f"{prefix}_USER", default_user),
            os.environ.get(f"{prefix}_PASS", default_pass))


def dvwa_login_recipe(user: str | None = None, password: str | None = None) -> LoginRecipe:
    """A form-login recipe for DVWA: scrape the anti-CSRF ``user_token`` from the
    login page, post the credentials, and pin ``security=low``. A response that shows
    the login form again means the session was lost (triggers re-login)."""
    if user is None or password is None:
        eu, ep = _env_creds("DVWA", "admin", "password")
        user, password = user or eu, password or ep
    return LoginRecipe(
        path="/login.php",
        credentials={"username": user, "password": password, "Login": "Login"},
        kind="form",
        csrf_field="user_token",
        csrf_regex=r"user_token'?\s*value='?([0-9a-f]{20,})",
        extra_cookies={"security": "low"},
        logged_out_body=r"name=['\"]username['\"]",
        login_redirect="/login.php",
    )


def dvwa_session(base: str = "http://127.0.0.1:8081",
                 user: str | None = None, password: str | None = None) -> AuthSession:
    """A logged-in :class:`AuthSession` for DVWA, after resetting its database.

    Unlike :func:`dvwa_prepare` (which returns a static cookie dict), this session
    re-authenticates automatically if DVWA drops the session mid-scan."""
    u, p = (user, password)
    if u is None or p is None:
        eu, ep = _env_creds("DVWA", "admin", "password")
        u, p = u or eu, p or ep
    dvwa_prepare(base, u, p)          # one-time login + create/reset database
    return AuthSession(base, dvwa_login_recipe(u, p)).login()


# OWASP Juice Shop JSON login -> Bearer token. POST /rest/user/login {email,password}
# returns {"authentication": {"token": "...", ...}}; the token rides in an
# Authorization: Bearer header. Register the user first (or set JUICE_USER/JUICE_PASS).
def juice_login_recipe(email: str | None = None, password: str | None = None) -> LoginRecipe:
    if email is None or password is None:
        ee, ep = _env_creds("JUICE", "admin@juice-sh.op", "admin123")
        email, password = email or ee, password or ep
    return LoginRecipe(
        path="/rest/user/login",
        credentials={"email": email, "password": password},
        kind="json",
        token_json_path="authentication.token",
        header="Authorization",
        header_template="Bearer {token}",
    )


def juice_two_sessions(base: str = "http://127.0.0.1:3002"):
    """Two logged-in Juice Shop sessions (A and B) for two-account IDOR confirmation.

    Account A is ``JUICE_USER`` / ``JUICE_PASS``; account B is ``JUICE_USER_B`` /
    ``JUICE_PASS_B`` (credentials from the environment, never argv). Both must already
    be registered in the running instance. Returns ``(auth_a, auth_b)``.

    The canonical Juice Shop IDOR is ``GET /rest/basket/{id}``: each user owns a
    basket, but the endpoint does not check ownership, so B can read A's basket. Pass
    :func:`juice_basket_idor_spec` as the endpoint to confirm it.
    """
    ua, pa = _env_creds("JUICE", "admin@juice-sh.op", "admin123")
    ub = os.environ.get("JUICE_USER_B", "")
    pb = os.environ.get("JUICE_PASS_B", "")
    if not ub or not pb:
        raise RuntimeError("set JUICE_USER_B / JUICE_PASS_B for the second account")
    auth_a = AuthSession(base, juice_login_recipe(ua, pa)).login()
    auth_b = AuthSession(base, juice_login_recipe(ub, pb)).login()
    return auth_a, auth_b


def juice_basket_idor_spec():
    """The ``GET /rest/basket/{id}`` basket-IDOR spec (path-segment object id)."""
    from .idorscan import IdorSpec, PATH_SENTINEL
    return IdorSpec(path="/rest/basket", param="id", method="GET", where="path",
                    path_template=f"/rest/basket/{PATH_SENTINEL}",
                    note="Juice Shop basket IDOR (OWASP API #1)")


# DVWA GET injection points (require the authenticated session cookies above).
DVWA = {
    "base": "http://127.0.0.1:8081",
    "endpoints": [
        ExternalEndpoint("/vulnerabilities/sqli/", "id", "sqli", "vulnerable",
                         "classic SQLi", extra={"Submit": "Submit"}),
        ExternalEndpoint("/vulnerabilities/xss_r/", "name", "xss", "vulnerable",
                         "reflected XSS"),
    ],
}

# OWASP Juice Shop: the product-search endpoint is SQL-injectable over GET and returns
# SQLite error text in its JSON body, which the error-based oracle detects. No auth.
# Port 3002 matches docker-compose (3000 is taken by the SBVF dashboard).
# /redirect allows a target only when it *contains* an allow-listed URL as a
# substring, so the decoy carries one of Juice Shop's allow-listed links while the
# browser still lands on example.com.
_JUICE_DECOY = "https://github.com/juice-shop/juice-shop"
JUICE_SHOP = {
    "base": "http://127.0.0.1:3002",
    "endpoints": [
        ExternalEndpoint("/rest/products/search", "q", "sqli", "vulnerable",
                         "REST product search SQLi"),
        ExternalEndpoint("/redirect", "to", "open_redirect", "vulnerable",
                         "allow-list bypass redirect", decoy=_JUICE_DECOY),
    ],
}


def main(argv=None):
    """Run the framework against the known real apps (expects them running locally).

    Start them first, e.g. with docker compose:
        docker compose --profile labs up -d dvwa juice-shop
    """
    import argparse
    from .external import run_external
    ap = argparse.ArgumentParser(description="Run SBVF against DVWA / Juice Shop.")
    ap.add_argument("--app", choices=["dvwa", "juice", "all"], default="all")
    ap.add_argument("--runs", type=int, default=15)
    ap.add_argument("--budget", type=int, default=60)
    args = ap.parse_args(argv)

    def show(title, base, eps, cookies=None, auth=None):
        print(f"\n=== {title} ===")
        for row in run_external(base, eps, args.runs, args.budget,
                                cookies=cookies, auth=auth):
            print(f"[{row['vuln']}] {row['path']}?{row['param']}=  ({row['note']})")
            for m, d in row["methods"].items():
                print(f"   {m:7} {d['detections']}/{d['runs']}  "
                      f"median_evals={d['median_evals']}")

    if args.app in ("dvwa", "all"):
        # Authenticated session with automatic re-login (resets the DB, logs in).
        show("DVWA (authenticated, security=low)", DVWA["base"],
             DVWA["endpoints"], auth=dvwa_session(DVWA["base"]))
    if args.app in ("juice", "all"):
        show("OWASP Juice Shop", JUICE_SHOP["base"], JUICE_SHOP["endpoints"])


if __name__ == "__main__":
    main()
