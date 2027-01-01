"""Real-time web UI for running the SBVF benchmark and watching results stream in.

Standard library only. On start it launches the three benchmark apps, then serves:
  GET  /                         -> the dashboard page
  POST /api/runs                 -> register a benchmark run, returns a stream token
  GET  /api/runs/<token>/events  -> Server-Sent Events, one event per completed run

Open http://127.0.0.1:8080 in a browser.
"""
from __future__ import annotations

import functools
import json
import os
import re
import select
import socket
import sys
import threading
import time
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from queue import Empty, Queue

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from sbvf import datasets                    # noqa: E402
from sbvf.experiment import iter_runs, analyze, SPLITS  # noqa: E402
from sbvf.sast import scan_path, extract_routes, confirm_findings, TargetUnreachable  # noqa: E402
from sbvf.sast.repo import (                 # noqa: E402
    allowed_hosts, RepoURLError, clone_repo, export_branch,
    is_git_repo, is_repo_url, list_branches, list_remote_branches,
    normalize_repo_url, remove_tree, uses_credentials)
from sbvf import store                        # noqa: E402  (optional persistence)
from testbed.launcher import start_all       # noqa: E402

# Bundled intentionally-vulnerable sample projects for the static analyzer.
SAST_SAMPLES = {
    "php_native":   "PHP (native)",
    "php_yii":      "PHP (Yii)",
    "php_laravel":  "PHP (Laravel)",
    "python_native": "Python (native)",
    "python_fastapi": "Python (FastAPI)",
    "python_django": "Python (Django)",
    "node_express": "Node.js (Express)",
    "node_nestjs": "Node.js (NestJS)",
    "idor_django": "IDOR (Django)",
    "crypto_py": "Crypto failures (Python)",
    "misconfig_py": "Security misconfig (Python)",
    "deser_py": "Insecure deserialization (Python)",
    "errors_py": "Mishandling exceptions (Python)",
    "supplychain": "Supply chain (manifests)",
}
SAST_DIR = os.path.join(ROOT, "testbed", "sast_samples")

# Bind host is configurable so the UI can be exposed from inside a container
# (set SBVF_UI_HOST=0.0.0.0). The benchmark apps always stay on 127.0.0.1.
UI_HOST = os.environ.get("SBVF_UI_HOST", "127.0.0.1")
UI_PORT = int(os.environ.get("SBVF_UI_PORT", "8080"))
BASE_URLS = {}
# Arbitrary local folders may be scanned only while the dashboard is reachable
# from this machine alone; once exposed on a network interface, local scans are
# confined to the project tree (remote repos stay allowed via the host allowlist).
UI_IS_LOCAL = UI_HOST in ("127.0.0.1", "localhost", "::1")

# Read the dashboard page once at import. Use a ``with`` block so the file handle
# is closed deterministically (a bare ``open(...).read()`` leaks it, which Python
# 3.13+ surfaces as "ResourceWarning: unclosed file").
with open(os.path.join(os.path.dirname(__file__), "index.html"),
          encoding="utf-8") as _html_fh:
    HTML = _html_fh.read()

# Interactive branch selection: the scan stream lists the repo's branches (with
# `git ls-remote` for a remote, or the local refs for a working tree), emits a
# `branch_prompt`, then blocks until a `POST /api/scan/branch` (handled on another
# thread by the ThreadingHTTPServer) hands back the choice.
_PENDING_BRANCH: dict = {}
_PENDING_LOCK = threading.Lock()
BRANCH_SELECT_TIMEOUT = 300   # seconds to wait for the user's branch choice

# Registered-but-unstarted jobs, keyed by an opaque token. A scan (`/api/scans`)
# or a benchmark (`/api/runs`) is started by a same-origin POST that stores its
# validated parameters here and returns the token, then streamed by a GET on
# `.../<token>/events`. Routing the start through a POST (JSON body, same-origin)
# is what stops a cross-site `<img>`/`<script>` GET from driving either one — see
# `_guard`. Jobs are single-use (popped on stream) and TTL-pruned if abandoned.
_SCAN_JOBS: dict = {}
_RUN_JOBS: dict = {}
_JOBS_LOCK = threading.Lock()
JOB_TTL = 300   # seconds a registered-but-unstarted job stays valid

# Concurrency limit: a scan (clone + analyze) and a benchmark run are both heavy,
# so each kind has a small cap on how many may be in flight at once. A POST that
# would exceed the cap is refused with 429 (+ Retry-After) instead of piling work
# onto the box. A "slot" is taken when a job is registered and freed when its
# stream ends — or when an abandoned job (POSTed but never streamed) is pruned, so
# slots can't leak. Caps are configurable; 0/empty falls back to the default.
MAX_ACTIVE = {
    "scan": int(os.environ.get("SBVF_MAX_CONCURRENT_SCANS") or "2"),
    "run": int(os.environ.get("SBVF_MAX_CONCURRENT_RUNS") or "1"),
}
_active = {"scan": 0, "run": 0}
BUSY_RETRY_AFTER = 10   # seconds; advisory Retry-After on a 429


def _take_slot(kind: str) -> bool:
    """Reserve an execution slot for *kind* ('scan'/'run'); False if at capacity.

    Call under ``_JOBS_LOCK`` (it reads and mutates the shared ``_active`` count)."""
    if _active[kind] >= MAX_ACTIVE[kind]:
        return False
    _active[kind] += 1
    return True


def _free_slot(kind: str) -> None:
    """Release an execution slot for *kind*. Call under ``_JOBS_LOCK``."""
    if _active[kind] > 0:
        _active[kind] -= 1

# Hostnames accepted in the `Host`/`Origin` headers. localhost forms always pass;
# SBVF_ALLOWED_HOSTS adds more (e.g. the compose service name "sbvf", which the
# Next.js proxy uses when it calls the backend as http://sbvf:8080). An empty
# string is deliberately absent, so a missing Host or an `Origin: null` is refused.
_LOCAL_HOST_NAMES = {"127.0.0.1", "localhost", "[::1]", "::1"}


def _host_only(value: str) -> str:
    """The hostname part of a `Host`/`Origin` netloc, lower-cased, port removed."""
    h = (value or "").strip().lower()
    if h.startswith("["):                 # bracketed IPv6: [::1] or [::1]:8080
        return h.split("]", 1)[0] + "]"
    if h.count(":") == 1:                 # host:port
        return h.rsplit(":", 1)[0]
    return h                              # bare hostname, or unbracketed IPv6 (no port)


def allowed_host_names() -> set:
    """Effective set of accepted hostnames (localhost plus SBVF_ALLOWED_HOSTS)."""
    names = set(_LOCAL_HOST_NAMES)
    for tok in os.environ.get("SBVF_ALLOWED_HOSTS", "").split(","):
        name = _host_only(tok)
        if name:
            names.add(name)
    return names


class BadRequest(Exception):
    """A query/body parameter failed validation -> HTTP 400."""


class ClientGone(BaseException):
    """The SSE client disconnected mid-scan. Raised so a scan stops promptly —
    during a silent phase too (clone, branch prompt) — and its execution slot is
    freed, instead of running to completion for a browser that has gone away.

    Deliberately a ``BaseException``, not an ``Exception``: it is raised from the
    ``on_step`` callback deep inside the analyzers / OSV / slopsquat / confirm code,
    which wrap their work in broad ``except Exception`` handlers (and cannot import
    this UI-layer type to re-raise it). Subclassing ``BaseException`` lets it pass
    straight through those handlers to ``_scan_stream`` without being swallowed,
    the way ``KeyboardInterrupt`` does."""


def _int_param(qs, name, default, lo, hi):
    """Parse a bounded integer query param, raising :class:`BadRequest` if invalid."""
    raw = qs.get(name, [str(default)])[0]
    raw = raw if (raw is not None and raw != "") else str(default)
    try:
        val = int(raw)
    except (TypeError, ValueError):
        raise BadRequest(f"{name} must be an integer")
    if not lo <= val <= hi:
        raise BadRequest(f"{name} must be between {lo} and {hi}")
    return val


def _int_body(body, name, default, lo, hi):
    """Parse a bounded integer from a JSON body, raising :class:`BadRequest` if invalid."""
    raw = body.get(name, default)
    if raw is None or raw == "":
        raw = default
    try:
        val = int(raw)
    except (TypeError, ValueError):
        raise BadRequest(f"{name} must be an integer")
    if not lo <= val <= hi:
        raise BadRequest(f"{name} must be between {lo} and {hi}")
    return val


def _prune_jobs(jobs: dict, kind: str) -> None:
    """Drop registered jobs that were never started (bounds memory) and free the
    execution slot each one held. Call under ``_JOBS_LOCK``."""
    now = time.monotonic()
    for tok in [t for t, p in jobs.items() if now - p["created"] > JOB_TTL]:
        jobs.pop(tok, None)
        _free_slot(kind)


_UNSET = object()   # sentinel: per-request "current user not yet resolved"


def requires_db(method):
    """Handler-method decorator: respond 503 (history/DB off) when persistence is
    disabled, instead of each handler repeating the ``store.is_enabled()`` check.

    Only used on GET/DELETE handlers (which carry no request body), so the early
    503 never leaves an unread POST body on the socket."""
    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        if not store.is_enabled():
            return self._persistence_off()
        return method(self, *args, **kwargs)
    return wrapper


class UIHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    _user_cache = _UNSET   # reset at the start of each do_* (overridden per request)

    def _guard(self, require_json: bool = False) -> bool:
        """Reject DNS-rebinding / cross-site requests. True = already responded.

        * ``Host`` must name localhost (or an SBVF_ALLOWED_HOSTS entry): a page on
          a rebound attacker domain carries that domain in ``Host`` -> 421.
        * ``Origin``, when present, must match -> a cross-site fetch is refused 403.
        * state-changing POSTs must be ``application/json`` -> a cross-site "simple"
          POST (text/plain or a form) cannot be forged without a CORS preflight.
        """
        allowed = allowed_host_names()
        if _host_only(self.headers.get("Host", "")) not in allowed:
            return self._reject(421, "forbidden host")
        origin = self.headers.get("Origin")
        if origin and _host_only(urllib.parse.urlparse(origin).netloc) not in allowed:
            return self._reject(403, "cross-origin request refused")
        if require_json:
            ctype = self.headers.get("Content-Type", "").lower()
            if not ctype.startswith("application/json"):
                return self._reject(415, "Content-Type must be application/json")
        return False

    def _reject(self, code: int, message: str) -> bool:
        """Drain any request body, then send an error. Returns True (guard responded).

        Draining first matters for a rejected POST: closing the socket with an
        unread body makes some clients (notably on Windows) see a connection reset
        instead of our status code."""
        self._drain_body()
        self._json({"message": message}, code=code)
        return True

    def _drain_body(self) -> None:
        try:
            length = int(self.headers.get("Content-Length", 0) or 0)
        except ValueError:
            length = 0
        if length > 0:
            try:
                self.rfile.read(length)
            except Exception:
                pass

    # ---- multi-user auth (optional; active only when store.auth.auth_enabled()) --
    def _session_token(self) -> str:
        """Read the session cookie value from the request, or '' if absent."""
        for part in (self.headers.get("Cookie", "") or "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == store.auth.SESSION_COOKIE:
                return value
        return ""

    def _current_user(self):
        """The authenticated user for this request, or None (also None when auth
        is off). Cached per request (``_user_cache`` is reset in each do_* entry)."""
        if not store.auth.auth_enabled():
            return None
        if self._user_cache is not _UNSET:
            return self._user_cache
        token = self._session_token()
        self._user_cache = store.repository.get_session_user(token) if token else None
        return self._user_cache

    def _scope(self):
        """(owner_id, is_admin) for scoping store queries. (None, False) when auth
        is off, so unscoped single-user behaviour is preserved."""
        user = self._current_user()
        if user is None:
            return (None, False)
        return (user["id"], user.get("role") == "admin")

    def _require_auth(self) -> bool:
        """When auth is on and the request has no valid session, respond 401 and
        return True; otherwise return False. A no-op when auth is off."""
        if not store.auth.auth_enabled():
            return False
        if self._current_user() is None:
            self._json({"message": "authentication required", "auth_enabled": True},
                       code=401)
            return True
        return False

    def _set_session_cookie(self, token: str, max_age: int) -> dict:
        """Build the Set-Cookie header for a session (max_age=0 clears it)."""
        parts = [f"{store.auth.SESSION_COOKIE}={token}", "HttpOnly", "SameSite=Lax",
                 "Path=/", f"Max-Age={max_age}"]
        if store.auth.cookie_secure():
            parts.append("Secure")
        return {"Set-Cookie": "; ".join(parts)}

    # Route table: (METHOD, compiled full-path pattern, handler attr name, public?).
    # Patterns are matched with ``fullmatch`` against the path with any trailing
    # slash removed; capture groups are passed positionally to the handler. A
    # ``public`` route skips the auth gate (it is reachable signed-out); every
    # other route — and any unmatched path — passes through ``_require_auth`` first,
    # so when auth is on an unknown path answers 401, not 404. Because ``[^/]+``
    # never spans a ``/``, the specific ``/events``/``/ai``/``/agents`` routes do
    # not collide with the bare ``/api/scans/<id>`` route under ``fullmatch``.
    _ROUTES = [
        ("GET",    re.compile(r"/"),                          "_serve_index",  True),
        ("GET",    re.compile(r"/index\.html"),               "_serve_index",  True),
        ("GET",    re.compile(r"/api/auth/me"),               "_auth_me",      True),
        ("GET",    re.compile(r"/api/ai/status"),             "_ai_status",    True),
        ("GET",    re.compile(r"/api/scans"),                 "_list_scans",   False),
        ("GET",    re.compile(r"/api/scans/([^/]+)/events"),  "_scan_events",  False),
        ("GET",    re.compile(r"/api/scans/([^/]+)/ai"),      "_get_scan_ai",  False),
        ("GET",    re.compile(r"/api/scans/([^/]+)/export"),  "_export_scan",  False),
        ("GET",    re.compile(r"/api/scans/([^/]+)"),         "_get_scan",     False),
        ("GET",    re.compile(r"/api/runs/([^/]+)/events"),   "_run_events",   False),
        ("GET",    re.compile(r"/api/activity"),              "_list_activity", False),
        ("GET",    re.compile(r"/api/chat"),                  "_list_chat",    False),
        ("POST",   re.compile(r"/api/auth/register"),         "_register",     True),
        ("POST",   re.compile(r"/api/auth/login"),            "_login",        True),
        ("POST",   re.compile(r"/api/auth/logout"),           "_logout",       True),
        ("POST",   re.compile(r"/api/scans"),                 "_create_scan",  False),
        ("POST",   re.compile(r"/api/runs"),                  "_create_run",   False),
        ("POST",   re.compile(r"/api/ask"),                   "_ask",          False),
        ("POST",   re.compile(r"/api/scan/branch"),           "_pick_branch",  False),
        ("POST",   re.compile(r"/api/scans/([^/]+)/agents"),  "_run_agents",   False),
        ("DELETE", re.compile(r"/api/scans/([^/]+)"),         "_delete_scan",  False),
    ]

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST", require_json=True)

    def do_DELETE(self):
        self._handle("DELETE")

    def _handle(self, method: str, require_json: bool = False) -> None:
        """Common entry for every verb: reset the per-request user cache, run the
        rebinding/cross-site guard, then dispatch through the route table. A
        ``BadRequest`` from any handler becomes a 400."""
        self._user_cache = _UNSET
        if self._guard(require_json=require_json):
            return
        try:
            self._dispatch(method)
        except BadRequest as exc:
            self._json({"message": str(exc)}, code=400)

    def _dispatch(self, method: str) -> None:
        parsed = urllib.parse.urlparse(self.path)
        self._parsed = parsed
        path = parsed.path.rstrip("/") or "/"
        for route_method, pattern, name, public in self._ROUTES:
            if route_method != method:
                continue
            match = pattern.fullmatch(path)
            if match is None:
                continue
            if not public and self._require_auth():
                return
            return getattr(self, name)(*match.groups())
        # No route matched. Gate unknown paths too (when auth is on) so they do not
        # reveal which routes exist to a signed-out caller.
        if self._require_auth():
            return
        self.send_response(404)
        self.end_headers()

    def _query(self) -> dict:
        """Parsed query string of the current request (``_dispatch`` set ``_parsed``)."""
        return urllib.parse.parse_qs(self._parsed.query)

    def _scan_id(self, raw) -> int:
        """Parse a path scan-id into an int, raising :class:`BadRequest` (-> 400)."""
        try:
            return int(raw)
        except (TypeError, ValueError):
            raise BadRequest("bad scan id")

    def _serve_index(self):
        body = HTML.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _start_sse(self):
        """Send the 200 + Server-Sent-Events response headers (used by the scan,
        benchmark and AI-agents streams)."""
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.end_headers()

    def _create_scan(self):
        """Register a scan job from a JSON body; return its streaming token.

        The actual scan runs on ``GET /api/scans/<token>/events``. Starting a scan
        requires this POST (JSON, same-origin), so a cross-site GET cannot."""
        body = self._read_json_body()
        params = {
            "sample": str(body.get("sample", "") or ""),
            "path": str(body.get("path", "") or "").strip(),
            "confirm": str(body.get("confirm", "") or "").strip(),
            "osv": bool(body.get("osv")),        # opt-in known-CVE dependency lookup
            "slopsquat": bool(body.get("slopsquat")),  # opt-in dependency-hallucination check
            # opt-in Maven version resolution for the OSV lookup (network): resolve
            # BOM/parent-managed versions, and optionally walk the transitive tree.
            "maven_resolve": bool(body.get("maven_resolve")),
            "maven_transitive": bool(body.get("maven_transitive")),
            "branch_select": bool(body.get("branch_select")),
            "branch": str(body.get("branch", "") or "").strip(),
            "created": time.monotonic(),
            # owner captured at registration; the scan is saved under this user
            # when it later runs on the events stream (auth on -> an id, else None).
            "owner_id": self._scope()[0],
        }
        token = uuid.uuid4().hex
        with _JOBS_LOCK:
            _prune_jobs(_SCAN_JOBS, "scan")
            took = _take_slot("scan")
            if took:
                _SCAN_JOBS[token] = params
        if not took:
            return self._busy("scan")
        self._json({"scan_id": token, "events_url": f"/api/scans/{token}/events"})

    def _scan_events(self, token):
        """Stream a scan that ``_create_scan`` registered under *token* (one-shot)."""
        with _JOBS_LOCK:
            _prune_jobs(_SCAN_JOBS, "scan")
            params = _SCAN_JOBS.pop(token, None)
        if params is None:
            return self._json({"message": "unknown or expired scan job"}, code=404)
        try:
            self._scan_stream(params)
        finally:
            with _JOBS_LOCK:
                _free_slot("scan")

    def _create_run(self):
        """Register a benchmark run from a JSON body; return its streaming token.

        The benchmark runs on ``GET /api/runs/<token>/events``. Starting it requires
        this POST (JSON, same-origin), so a cross-site GET cannot drive the load."""
        body = self._read_json_body()
        split = str(body.get("split", "all") or "all")
        if split not in SPLITS:
            split = "all"
        params = {
            "split": split,
            "runs": _int_body(body, "runs", 10, 1, 100),
            "budget": _int_body(body, "budget", 150, 10, 2000),
            "created": time.monotonic(),
        }
        token = uuid.uuid4().hex
        with _JOBS_LOCK:
            _prune_jobs(_RUN_JOBS, "run")
            took = _take_slot("run")
            if took:
                _RUN_JOBS[token] = params
        if not took:
            return self._busy("run")
        self._json({"run_id": token, "events_url": f"/api/runs/{token}/events"})

    def _run_events(self, token):
        """Stream a benchmark that ``_create_run`` registered under *token* (one-shot)."""
        with _JOBS_LOCK:
            _prune_jobs(_RUN_JOBS, "run")
            params = _RUN_JOBS.pop(token, None)
        if params is None:
            return self._json({"message": "unknown or expired run job"}, code=404)
        try:
            self._stream(params)
        finally:
            with _JOBS_LOCK:
                _free_slot("run")

    def _pick_branch(self):
        """Resume a scan that is waiting for a branch choice (see ``_resolve_branch``)."""
        body = self._read_json_body()
        token = str(body.get("token", "") or "")
        branch = str(body.get("branch", "") or "")
        with _PENDING_LOCK:
            entry = _PENDING_BRANCH.get(token)
        if entry is None:
            return self._json({"ok": False,
                               "message": "unknown or expired branch selection"}, code=404)
        if branch not in entry["branches"]:
            return self._json({"ok": False,
                               "message": "branch not offered for this scan"}, code=400)
        entry["queue"].put(branch)
        self._json({"ok": True, "branch": branch})

    def _read_json_body(self):
        try:
            length = int(self.headers.get("Content-Length", 0) or 0)
        except ValueError:
            return {}
        if length <= 0:
            return {}
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        except Exception:
            return {}
        # A valid-but-non-object body (e.g. `[1,2]` or `"x"`) would make the
        # handlers' `body.get(...)` raise; treat anything but an object as empty.
        return data if isinstance(data, dict) else {}

    def _sse(self, event, data):
        payload = f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"
        self.wfile.write(payload.encode("utf-8"))
        self.wfile.flush()

    def _watch_client_gone(self, gone: "threading.Event", stop: "threading.Event"):
        """Background poll that sets *gone* as soon as the SSE client's socket
        closes, so a scan notices a disconnect within ~0.5s even in a silent phase
        (a clone or the branch prompt) — not only on its next write. ``MSG_PEEK``
        reads without consuming bytes and touches only the read side of the socket,
        so it needs no lock with the writer. *stop* ends the watcher when the stream
        finishes normally."""
        conn = self.connection
        while not stop.is_set():
            try:
                readable, _, _ = select.select([conn], [], [], 0.5)
            except (OSError, ValueError):       # socket already closed/invalid
                gone.set()
                return
            if stop.is_set():
                return
            if not readable:
                continue
            try:
                peek = conn.recv(1, socket.MSG_PEEK)
            except (BlockingIOError, InterruptedError):
                continue
            except OSError:
                gone.set()
                return
            if peek == b"":                     # EOF -> peer closed
                gone.set()
                return
            # Unexpected client->server data on an SSE GET: MSG_PEEK leaves it in the
            # buffer, so select would stay readable and spin. Pace with a short wait.
            stop.wait(0.5)

    def _json(self, obj, code=200, headers=None):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            self.send_header(name, str(value))
        self.end_headers()
        self.wfile.write(body)

    def _busy(self, kind: str) -> None:
        """Refuse a POST with 429 because *kind* is at its concurrency cap."""
        noun = "scans" if kind == "scan" else "benchmark runs"
        self._json({"message": f"too many concurrent {noun}; please wait for one "
                               f"to finish and try again"},
                   code=429, headers={"Retry-After": BUSY_RETRY_AFTER})

    # ---- persistence-backed endpoints (no-op friendly when the DB is off) ----
    def _persistence_off(self):
        self._json({"enabled": False,
                    "message": "History requires the database service (set DATABASE_URL)."},
                   code=503)

    # ---- authentication endpoints (only meaningful when SBVF_AUTH is on) ------
    def _auth_me(self):
        """Report auth state and, when signed in, the current user. Always answers,
        so the frontend can discover whether multi-user is enabled."""
        if not store.auth.auth_enabled():
            return self._json({"authenticated": False, "auth_enabled": False})
        user = self._current_user()
        self._json({"authenticated": user is not None, "auth_enabled": True,
                    "user": user})

    def _auth_off(self):
        self._json({"message": "multi-user auth is not enabled (set SBVF_AUTH with a "
                               "configured database)."}, code=404)

    def _register(self):
        if not store.auth.auth_enabled():
            return self._auth_off()
        body = self._read_json_body()
        username = str(body.get("username", "") or "").strip()
        password = str(body.get("password", "") or "")
        problem = store.auth.username_problem(username) or store.auth.password_problem(password)
        if problem:
            return self._json({"message": problem}, code=400)
        user = store.repository.create_user(username, password)
        if user is None:
            return self._json({"message": "username is already taken"}, code=409)
        token = store.repository.create_session(user["id"])   # auto-login on register
        if token is None:
            return self._json({"message": "could not start a session"}, code=500)
        self._json({"ok": True, "user": user}, code=201,
                   headers=self._set_session_cookie(token, store.auth.SESSION_TTL_SECONDS))

    def _login(self):
        if not store.auth.auth_enabled():
            return self._auth_off()
        body = self._read_json_body()
        username = str(body.get("username", "") or "").strip()
        password = str(body.get("password", "") or "")
        user = store.repository.verify_user(username, password)
        if user is None:
            return self._json({"message": "invalid username or password"}, code=401)
        token = store.repository.create_session(user["id"])
        if token is None:
            return self._json({"message": "could not start a session"}, code=500)
        self._json({"ok": True, "user": user},
                   headers=self._set_session_cookie(token, store.auth.SESSION_TTL_SECONDS))

    def _logout(self):
        if not store.auth.auth_enabled():
            return self._auth_off()
        store.repository.delete_session(self._session_token())
        self._json({"ok": True}, headers=self._set_session_cookie("", 0))

    @requires_db
    def _list_scans(self):
        qs = self._query()
        limit = _int_param(qs, "limit", 50, 1, 200)
        offset = _int_param(qs, "offset", 0, 0, 1_000_000)
        owner_id, is_admin = self._scope()
        self._json({"enabled": True,
                    "scans": store.repository.list_scans(limit, offset,
                                                         owner_id=owner_id, is_admin=is_admin)})

    @requires_db
    def _get_scan(self, raw_id):
        scan_id = self._scan_id(raw_id)
        owner_id, is_admin = self._scope()
        scan = store.repository.get_scan(scan_id, owner_id=owner_id, is_admin=is_admin)
        if scan is None:
            return self._json({"message": "scan not found"}, code=404)
        self._json(scan)

    # format -> (Content-Type, file extension, text encoding)
    _EXPORT_FORMATS = {
        "json": ("application/json; charset=utf-8", "json", "utf-8"),
        "sarif": ("application/sarif+json; charset=utf-8", "sarif", "utf-8"),
        "csv": ("text/csv; charset=utf-8", "csv", "utf-8-sig"),
        "html": ("text/html; charset=utf-8", "html", "utf-8"),
    }

    @requires_db
    def _export_scan(self, raw_id):
        """Download a stored scan as JSON / SARIF / CSV / HTML (alongside the PDF).

        ``GET /api/scans/<id>/export?format=csv|html|json|sarif`` (default json)."""
        scan_id = self._scan_id(raw_id)
        fmt = (self._query().get("format", ["json"])[0] or "json").lower()
        if fmt not in self._EXPORT_FORMATS:
            raise BadRequest("format must be one of json, sarif, csv, html")
        owner_id, is_admin = self._scope()
        scan = store.repository.get_scan(scan_id, owner_id=owner_id, is_admin=is_admin)
        if scan is None:
            return self._json({"message": "scan not found"}, code=404)
        if fmt == "json":
            text = json.dumps(scan, ensure_ascii=False, indent=2)
        elif fmt == "sarif":
            from sbvf.sast.sarif import to_sarif
            text = json.dumps(to_sarif(scan), ensure_ascii=False, indent=2)
        elif fmt == "csv":
            from sbvf.sast.report import to_csv
            text = to_csv(scan)
        else:  # html
            from sbvf.sast.report import to_html
            text = to_html(scan)
        content_type, ext, encoding = self._EXPORT_FORMATS[fmt]
        body = text.encode(encoding)
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Disposition",
                         f'attachment; filename="sbvf-scan-{scan_id}.{ext}"')
        self.end_headers()
        self.wfile.write(body)

    @requires_db
    def _delete_scan(self, raw_id):
        scan_id = self._scan_id(raw_id)
        owner_id, is_admin = self._scope()
        ok = store.repository.delete_scan(scan_id, owner_id=owner_id, is_admin=is_admin)
        self._json({"deleted": ok}, code=200 if ok else 404)

    @requires_db
    def _list_activity(self):
        qs = self._query()
        # The activity log is a cross-scan audit trail; in multi-user mode restrict
        # it to admins so it cannot reveal other users' scans. (Per-user activity
        # scoping is a follow-up.)
        _, is_admin = self._scope()
        if store.auth.auth_enabled() and not is_admin:
            return self._json({"enabled": True, "activity": [], "admin_only": True})
        limit = _int_param(qs, "limit", 100, 1, 500)
        sid = qs.get("scan_id", [None])[0]
        scan_id = _int_param(qs, "scan_id", 1, 1, 1_000_000) if sid not in (None, "") else None
        self._json({"enabled": True,
                    "activity": store.repository.list_activity(limit, scan_id)})

    # ---- AI-agents layer (lazy import; degrades when no provider configured) ----
    def _ai_status(self):
        from sbvf import agents  # lazy: optional AI layer
        self._json({"enabled": agents.is_enabled(),
                    "providers": agents.available_providers()})

    @requires_db
    def _get_scan_ai(self, raw_id):
        scan_id = self._scan_id(raw_id)
        owner_id, is_admin = self._scope()
        if store.repository.get_scan(scan_id, owner_id=owner_id, is_admin=is_admin) is None:
            return self._json({"message": "scan not found"}, code=404)
        self._json(store.repository.get_ai(scan_id))

    def _run_agents(self, raw_id):
        """Run the selected AI agents over a stored scan, streaming progress as SSE.

        Consumed by the frontend via a streaming fetch (not EventSource, since this
        is a POST). Each ``on_progress`` event is written as one SSE frame.
        """
        from sbvf import agents  # lazy: optional AI layer
        # Read the body before parsing the id, so a bad id (-> BadRequest -> 400)
        # never leaves an unread POST body on the socket.
        body = self._read_json_body()
        scan_id = self._scan_id(raw_id)

        # Ownership gate (auth on): don't run agents over someone else's scan.
        owner_id, is_admin = self._scope()
        if (store.is_enabled() and owner_id is not None
                and store.repository.get_scan(scan_id, owner_id=owner_id,
                                              is_admin=is_admin) is None):
            return self._json({"message": "scan not found"}, code=404)

        self._start_sse()

        try:
            if not store.is_enabled():
                self._sse("agents_error", {"message":
                          "AI analysis requires the database service (set DATABASE_URL)."})
                return
            if not agents.is_enabled():
                self._sse("agents_error", {"message":
                          "No AI provider is configured. Set ANTHROPIC_API_KEY, "
                          "OPENAI_API_KEY or OLLAMA_URL to enable AI analysis."})
                return
            agents.runner.run_finding_agents(
                scan_id,
                agents=body.get("agents") or None,
                provider_name=body.get("provider") or None,
                on_progress=lambda event, data: self._sse(event, data),
            )
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:
            try:
                self._sse("agents_error", {"message": str(exc)})
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _ask(self):
        """Answer a natural-language question over the stored scan history (JSON)."""
        from sbvf import agents  # lazy: optional AI layer
        body = self._read_json_body()
        question = (body.get("question") or "").strip()
        if not question:
            return self._json({"message": "question is required"}, code=400)
        if not store.is_enabled():
            return self._json({"enabled": False, "message":
                              "Q&A requires the database service (set DATABASE_URL)."},
                              code=503)
        if not agents.is_enabled():
            return self._json({"enabled": False, "message":
                              "No AI provider is configured. Set ANTHROPIC_API_KEY, "
                              "OPENAI_API_KEY or OLLAMA_URL to enable Q&A."}, code=503)
        try:
            sid = body.get("scan_id")
            scan_id = int(sid) if sid not in (None, "") else None
        except (TypeError, ValueError):
            scan_id = None
        if scan_id is not None and scan_id < 1:
            scan_id = None   # 0/negative is not a real scan id -> global thread
        owner_id, is_admin = self._scope()
        result = agents.runner.answer_question(
            question, scan_id=scan_id, provider_name=(body.get("provider") or None),
            owner_id=owner_id, is_admin=is_admin)
        if not result.get("ok"):
            return self._json({"message": result.get("error", "Q&A failed")}, code=502)
        self._json(result)

    @requires_db
    def _list_chat(self):
        qs = self._query()
        limit = _int_param(qs, "limit", 50, 1, 200)
        sid = qs.get("scan_id", [None])[0]
        try:
            scan_id = int(sid) if sid not in (None, "") else None
        except (TypeError, ValueError):
            scan_id = None
        if scan_id is not None and scan_id < 1:
            scan_id = None   # 0/negative is not a real scan id -> global thread
        self._json({"enabled": True, "messages": store.repository.list_chat(limit, scan_id)})

    def _scan_stream(self, params):
        """Server-Sent Events stream for a static (SAST) source-code scan.

        *params* is the dict registered by ``_create_scan``. The ``path`` key is
        either a **local folder** or the URL of a **remote repository** on GitHub,
        GitLab or Bitbucket (shallow-cloned to a temp folder, scanned, then
        deleted). Without ``path``, ``sample`` selects a bundled vulnerable project.

        Any local folder is accepted while the dashboard is bound to localhost;
        if it is exposed on a network interface, local scans are confined to the
        project tree so it cannot be used to read arbitrary files.
        """
        sample = params.get("sample", "")
        custom = (params.get("path", "") or "").strip()
        confirm = (params.get("confirm", "") or "").strip()  # optional live-confirm URL
        want_osv = bool(params.get("osv"))       # optional known-CVE dependency lookup
        want_slopsquat = bool(params.get("slopsquat"))  # optional dependency-hallucination check
        # Maven version resolution only feeds the OSV lookup, so selecting it implies
        # the OSV scan; transitive implies resolution of the versions it fills in.
        want_maven_transitive = bool(params.get("maven_transitive"))
        want_maven_resolve = bool(params.get("maven_resolve")) or want_maven_transitive
        if want_maven_resolve:
            want_osv = True
        # Branch selection for a cloned repo: `branch_select` makes the stream
        # pause and prompt; `branch=<name>` checks that branch out directly.
        want_select = bool(params.get("branch_select"))
        want_branch = (params.get("branch", "") or "").strip()

        self._start_sse()

        # Notice a disconnected client within ~0.5s — in a silent phase too — so the
        # scan stops and its slot frees instead of running on for a gone browser.
        gone = threading.Event()
        stop_watch = threading.Event()
        watcher = threading.Thread(target=self._watch_client_gone,
                                   args=(gone, stop_watch), daemon=True)
        watcher.start()

        def on_step(step):
            if gone.is_set():
                raise ClientGone()
            self._sse("scan_step", {"kind": step.kind, "text": step.text,
                                    "data": step.data})

        clone_dir = None          # a clone to delete afterwards
        export_dir = None         # a local-branch export to delete afterwards
        branch_label = ""
        display_root = ""         # what to show as the report's root
        try:
            if custom and is_repo_url(custom):
                try:
                    url = normalize_repo_url(custom)
                except RepoURLError as exc:
                    hosts = ", ".join(allowed_hosts().values())
                    self._sse("scan_error", {"message": f"{exc}. Accepted: a local "
                                             f"folder or a {hosts} repository URL."})
                    return
                if uses_credentials(url):
                    host = urllib.parse.urlparse(url).hostname or ""
                    self._sse("scan_step", {"kind": "clone", "text":
                              f"Using your machine's git credentials for {host}",
                              "data": {}})
                # Resolve the branch BEFORE cloning: `git ls-remote` lists branches
                # without downloading them, so we then shallow-clone only the chosen
                # branch instead of fetching the tip of every branch.
                # chosen_branch -> what to clone (None = the remote's default branch);
                # branch_label -> what to display (the branch name, default included).
                chosen_branch = None
                if want_select or want_branch:
                    self._sse("scan_step", {"kind": "clone", "data": {"repo": url},
                              "text": f"Listing branches of {url} ..."})
                    try:
                        branches, default = list_remote_branches(url, abort=gone)
                    except RuntimeError as exc:
                        if gone.is_set():
                            raise ClientGone()
                        self._sse("scan_error", {"message": str(exc)})
                        return
                    if want_branch:
                        # A named branch must really be a branch; otherwise `--branch`
                        # would also accept a tag, and a typo gets the misleading
                        # "Is the repository public?" hint.
                        if branches and want_branch not in branches:
                            self._sse("scan_error", {"message":
                                      f"branch '{want_branch}' not found in {url}"})
                            return
                        chosen_branch = want_branch
                        branch_label = want_branch
                    elif len(branches) <= 1:      # nothing to choose
                        # Clone the remote's default (no --branch, so an oddly named
                        # lone branch still works), but label it with its name.
                        branch_label = branches[0] if branches else ""
                    else:
                        chosen = self._await_branch_choice(branches, default, gone)
                        if chosen is None:        # timed out; error already streamed
                            return
                        chosen_branch = chosen
                        branch_label = chosen
                label = f", branch {chosen_branch}" if chosen_branch else ""
                self._sse("scan_step", {"kind": "clone", "text":
                          f"Cloning {url} (shallow, depth 1{label}) ...",
                          "data": {"repo": url}})
                try:
                    clone_dir = clone_repo(url, branch=chosen_branch, abort=gone)
                except (RepoURLError, RuntimeError) as exc:
                    if gone.is_set():           # the clone was cancelled, not broken
                        raise ClientGone()
                    self._sse("scan_error", {"message": str(exc)})
                    return
                self._sse("scan_step", {"kind": "clone", "text":
                          "Clone complete (the clone is deleted afterwards)", "data": {}})
                if branch_label:
                    self._sse("scan_step", {"kind": "clone",
                              "data": {"branch": branch_label}, "text":
                              f"On branch '{branch_label}' - starting static analysis"})
                else:
                    self._sse("scan_step", {"kind": "clone", "data": {},
                              "text": "Starting static analysis ..."})
                target = clone_dir
                display_root = url
            elif custom:
                target = os.path.abspath(os.path.expanduser(custom))
                error = self._local_target_error(target)
                if error:
                    self._sse("scan_error", {"message": error})
                    return
                display_root = custom
                # A local git working tree can offer its branches too; the user's
                # checkout is never switched (other branches are exported read-only).
                if (want_select or want_branch) and is_git_repo(target):
                    res = self._resolve_branch(target, want_select, want_branch,
                                               gone=gone)
                    if res is None:
                        return
                    branch_label, target, export_dir = res
            else:
                target = os.path.join(SAST_DIR, sample if sample in SAST_SAMPLES
                                      else "php_native")

            started = time.monotonic()
            result = scan_path(target, on_step=on_step)
            if branch_label:
                result["root"] = f"{display_root} @ {branch_label}"
                result["branch"] = branch_label
            elif clone_dir:
                result["root"] = url

            # Optional known-CVE dependency lookup (opt-in network, off by default).
            # Mirrors scan_code's --osv: fold advisories into the finding set and
            # re-derive counts so every surface treats them uniformly. A lookup
            # failure is recorded in result["osv"]["error"] and never masquerades
            # as "no advisories".
            if want_osv:
                from sbvf.sast.osv import scan_lockfiles
                from sbvf.sast.engine import counts_of_dicts
                maven_note = (" with Maven transitive-tree walk" if want_maven_transitive
                              else " with Maven version resolution" if want_maven_resolve
                              else "")
                self._sse("scan_step", {"kind": "osv", "text":
                          f"Looking up pinned dependencies against OSV.dev (network)"
                          f"{maven_note} ...", "data": {}})
                # scan_lockfiles records network failures in report["error"], but a
                # malformed lockfile could still raise; like the confirm block below,
                # never lose the static result over the advisory lookup.
                try:
                    osv_findings, osv_report = scan_lockfiles(
                        target, maven_resolve=want_maven_resolve,
                        maven_transitive=want_maven_transitive, on_step=on_step)
                except ClientGone:
                    raise                      # a disconnect must stop the scan
                except Exception as exc:
                    osv_findings, osv_report = [], {"error": str(exc)}
                result["osv"] = osv_report
                if osv_report.get("error"):
                    self._sse("scan_step", {"kind": "osv", "text":
                              f"OSV lookup failed ({osv_report['error']}); "
                              f"no advisory data in this scan.", "data": {}})
                else:
                    result["findings"].extend(osv_findings)
                    result["counts"] = counts_of_dicts(result["findings"])
                    # Surface what the Maven resolver added, when it ran.
                    mvn = osv_report.get("maven") if want_maven_resolve else None
                    if isinstance(mvn, dict):
                        bits = []
                        if mvn.get("resolved"):
                            bits.append(f"{mvn['resolved']} direct version(s) resolved")
                        if mvn.get("transitive"):
                            bits.append(
                                f"{mvn['transitive']} transitive "
                                f"({mvn.get('pinned', 0)} pinned, "
                                f"{mvn.get('mediated', 0)} mediated)")
                        if bits:
                            tail = (" (tree partly walked)" if mvn.get("truncated")
                                    else "")
                            self._sse("scan_step", {"kind": "osv", "text":
                                      "Maven: " + "; ".join(bits) + tail + ".",
                                      "data": {}})

            # Optional dependency-hallucination check (opt-in network, off by
            # default). Mirrors scan_code's --slopsquat: declared dependency names
            # are checked against PyPI/npm/Packagist; nonexistent names (hallucinated_dependency)
            # and typo-squat lookalikes (suspicious_dependency) are folded into the
            # finding set and counts re-derived. These populate the AI-risk panel's
            # AI-specific tier. A failure never loses the static result.
            if want_slopsquat:
                from sbvf.sast.slopsquat import scan_declared
                from sbvf.sast.engine import counts_of_dicts
                self._sse("scan_step", {"kind": "slopsquat", "text":
                          "Checking declared dependency names against PyPI / npm / "
                          "Packagist (network) ...", "data": {}})
                try:
                    slop_findings, slop_report = scan_declared(target, on_step=on_step)
                except ClientGone:
                    raise                      # a disconnect must stop the scan
                except Exception as exc:
                    slop_findings, slop_report = [], {"error": str(exc)}
                result["slopsquat"] = slop_report
                if slop_report.get("error"):
                    self._sse("scan_step", {"kind": "slopsquat", "text":
                              f"Dependency-hallucination check failed "
                              f"({slop_report['error']}); no data in this scan.",
                              "data": {}})
                else:
                    result["findings"].extend(slop_findings)
                    result["counts"] = counts_of_dicts(result["findings"])

            # Optional live confirmation: drive the search against a running
            # instance of the app at a local base URL the user provides. This only
            # sends requests to that URL (it never launches code), and Target
            # refuses non-local hosts. Failure here must not lose the static result.
            if confirm:
                self._sse("scan_step", {"kind": "confirm", "text":
                          f"Confirming findings against {confirm} "
                          f"(connecting to your running app) ...", "data": {}})
                try:
                    summary = confirm_findings(
                        result["findings"], confirm,
                        routes=extract_routes(target), on_step=on_step)
                    self._sse("scan_step", {"kind": "confirm", "text":
                              f"Live confirmation: {summary['confirmed']} of "
                              f"{summary['attempted']} probe(s) reproduced, "
                              f"confirming {summary['findings']} finding(s) against "
                              f"the running app.", "data": summary})
                except (ValueError, TargetUnreachable) as exc:
                    self._sse("scan_step", {"kind": "confirm", "text":
                              f"Live confirmation skipped: {exc}", "data": {}})
                except ClientGone:
                    raise                      # a disconnect must stop the scan
                except Exception as exc:   # never lose the static result over confirm
                    self._sse("scan_step", {"kind": "confirm", "text":
                              f"Live confirmation failed (static results kept): {exc}",
                              "data": {}})

            # A client that left during a quiet network lookup (OSV / slopsquat)
            # emits no step there, so catch it before we persist and send: a
            # cancelled scan must not land in History or bill a scan_done.
            if gone.is_set():
                raise ClientGone()

            # AI-risk profile lens (pure reporting over the final findings) so the
            # dashboard shows the same tiers as `scan_code --ai-profile`. Computed
            # here, server-side, from the authoritative Python catalog — no finding
            # is added or mutated, and a failure never breaks the scan.
            try:
                from sbvf.sast.ai_risk import ai_risk_profile
                result["ai_risk"] = ai_risk_profile(result)
            except Exception:
                pass

            # Persist the scan (best-effort; a DB failure must not break the stream).
            try:
                scan_type = ("repo" if (custom and is_repo_url(custom))
                             else "local" if custom else "sample")
                scan_id = store.repository.save_scan(
                    result, target=(custom or sample),
                    scan_type=scan_type,
                    duration_ms=int((time.monotonic() - started) * 1000),
                    owner_id=params.get("owner_id"))
                if scan_id is not None:
                    result["scan_id"] = scan_id
            except Exception:
                pass
            self._sse("scan_done", result)
        except ClientGone:
            pass                    # client disconnected; stop quietly, slot frees
        except ConnectionError:     # BrokenPipe/Reset/Aborted: the write found it gone
            pass
        except Exception as exc:  # surface analyzer errors to the dashboard
            try:
                self._sse("scan_error", {"message": str(exc)})
            except ConnectionError:
                pass
        finally:
            stop_watch.set()
            watcher.join(timeout=1)
            if clone_dir:
                remove_tree(clone_dir)
            if export_dir:
                remove_tree(export_dir)

    def _resolve_branch(self, repo_dir, want_select, want_branch, gone=None):
        """Decide which branch of the **local** git working tree at *repo_dir* to scan.

        Returns ``(branch_label, scan_target, cleanup_dir)`` or ``None`` after
        streaming a ``scan_error`` so the caller stops. *branch_label* is ``""`` for
        "the default branch, no prompt". The user's checkout is never switched: the
        current branch scans in place, any other branch is exported to a temp dir
        (returned as both *scan_target* and *cleanup_dir* for the caller to delete).
        (A remote clone resolves its branch before cloning — see ``_scan_stream`` —
        so it never reaches here.)"""
        def materialize(branch, is_current):
            """Produce the scan target for *branch* and stream the start step.

            *is_current* (working tree already on this branch) means scan in place;
            any other branch is exported read-only so the checkout is untouched."""
            try:
                if is_current:
                    tgt, cleanup = repo_dir, None          # scan the working tree
                else:
                    tgt = export_branch(repo_dir, branch)  # non-destructive snapshot
                    cleanup = tgt
            except (RepoURLError, RuntimeError) as exc:
                self._sse("scan_error", {"message": str(exc)})
                return None
            verb = "On" if is_current else "Exported"
            self._sse("scan_step", {"kind": "clone", "data": {"branch": branch},
                      "text": f"{verb} branch '{branch}' - starting static analysis"})
            return branch, tgt, cleanup

        if want_branch:
            current = list_branches(repo_dir)[1]
            return materialize(want_branch, want_branch == current)
        if not want_select:                      # legacy / CLI: default branch
            self._sse("scan_step", {"kind": "clone", "data": {},
                      "text": "Starting static analysis ..."})
            return "", repo_dir, None

        branches, current = list_branches(repo_dir)
        if len(branches) <= 1:                   # nothing to choose
            only = current or (branches[0] if branches else "")
            msg = (f"Branch '{only}' - starting static analysis" if only
                   else "Starting static analysis ...")
            self._sse("scan_step", {"kind": "clone", "data": {"branch": only},
                      "text": msg})
            return only, repo_dir, None

        chosen = self._await_branch_choice(branches, current, gone)
        if chosen is None:                       # timed out / disconnected
            return None
        return materialize(chosen, chosen == current)

    def _await_branch_choice(self, branches, current, gone=None):
        """Emit ``branch_prompt`` for *branches* and block until the client picks one.

        Polls in 0.5s slices (rather than one long blocking get) so a client that
        disconnects while the prompt is open is noticed within ~0.5s and its slot is
        freed, instead of holding it to the selection timeout. Returns the chosen
        branch name, or ``None`` after streaming a ``scan_error`` (selection timed
        out); raises :class:`ClientGone` if *gone* is set. Shared by the local
        working-tree path (:meth:`_resolve_branch`) and the remote-clone path."""
        token = uuid.uuid4().hex
        q: Queue = Queue()
        with _PENDING_LOCK:
            _PENDING_BRANCH[token] = {"queue": q, "branches": set(branches)}
        self._sse("branch_prompt", {"token": token, "branches": branches,
                                    "current": current})
        deadline = time.monotonic() + BRANCH_SELECT_TIMEOUT
        chosen = None
        try:
            while time.monotonic() < deadline:
                if gone is not None and gone.is_set():
                    raise ClientGone()
                try:
                    chosen = q.get(timeout=0.5)
                    break
                except Empty:
                    continue
        finally:
            with _PENDING_LOCK:
                _PENDING_BRANCH.pop(token, None)
        if not chosen:
            self._sse("scan_error", {"message": "Branch selection timed out - "
                      "please scan again and choose a branch."})
            return None
        return chosen

    def _local_target_error(self, target):
        """Return an error message if a local scan target is not acceptable."""
        if not os.path.exists(target):
            return f"local folder not found: {target}"
        if not UI_IS_LOCAL:
            root_real, target_real = os.path.realpath(ROOT), os.path.realpath(target)
            try:
                inside = os.path.commonpath([root_real, target_real]) == root_real
            except ValueError:
                inside = False   # different drive (Windows) -> outside the project
            if not inside:
                return ("the dashboard is exposed on the network, so local scans are "
                        "limited to the project folder; use a repository URL instead")
        return None

    def _stream(self, params):
        """Run the benchmark and stream it as SSE. *params* comes from ``_create_run``
        (split/runs/budget already validated), never from a raw query string."""
        split = params["split"]
        runs = params["runs"]
        budget = params["budget"]

        self._start_sse()

        # Mirror ``_scan_stream``: a browser hang-up is swallowed, but any other
        # error is surfaced as a ``run_error`` frame instead of silently killing
        # the stream (endpoint resolution is inside the try so a bad split-builder
        # is reported too).
        rows = []
        try:
            endpoints = SPLITS.get(split, SPLITS["all"])()
            total = len(endpoints) * 3 * runs
            self._sse("start", {"total": total, "split": split,
                                "runs": runs, "budget": budget,
                                "endpoints": len(endpoints)})
            for rec in iter_runs(endpoints, BASE_URLS, runs, budget):
                rows.append(rec)
                self._sse("run", {"i": len(rows), "total": total, "rec": rec})
            self._sse("done", analyze(rows))
        except (BrokenPipeError, ConnectionResetError):
            pass  # browser navigated away
        except Exception as exc:  # surface benchmark errors to the dashboard
            try:
                self._sse("run_error", {"message": str(exc)})
            except (BrokenPipeError, ConnectionResetError):
                pass


def main():
    global BASE_URLS
    if store.is_enabled():
        store.migrate.init()          # best-effort; prints status, never raises
    else:
        print("[sbvf.store] persistence disabled (no DATABASE_URL)")
    _servers, BASE_URLS = start_all()
    srv = ThreadingHTTPServer((UI_HOST, UI_PORT), UIHandler)
    print(f"SBVF UI on http://{UI_HOST}:{UI_PORT}")
    print("Benchmark apps:", ", ".join(f"{k}={v}" for k, v in BASE_URLS.items()))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()


if __name__ == "__main__":
    main()
