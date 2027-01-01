"""Real-time web UI for running the SBVF benchmark and watching results stream in.

Standard library only. On start it launches the three benchmark apps, then serves:
  GET  /                         -> the dashboard page
  POST /api/runs                 -> register a benchmark run, returns a stream token
  GET  /api/runs/<token>/events  -> Server-Sent Events, one event per completed run

Open http://127.0.0.1:8080 in a browser.
"""
from __future__ import annotations

import json
import re
import time
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ui.common import (
    HTML, UI_HOST, UI_PORT, _host_only, allowed_host_names,
    _PENDING_BRANCH, _PENDING_LOCK, _SCAN_JOBS, _RUN_JOBS, _JOBS_LOCK,
    BUSY_RETRY_AFTER, _take_slot, _free_slot, _prune_jobs,
    BadRequest, _int_body, _UNSET)
from sbvf.experiment import iter_runs, analyze, SPLITS  # noqa: E402
from sbvf import store                                  # noqa: E402
from testbed.launcher import start_all                  # noqa: E402
from ui.scan_stream import ScanStreamMixin              # noqa: E402
from ui.auth_routes import AuthMixin          # noqa: E402
from ui.scan_routes import ScanRoutesMixin    # noqa: E402
from ui.ai_routes import AiRoutesMixin         # noqa: E402

BASE_URLS = {}


class UIHandler(AuthMixin, ScanRoutesMixin, AiRoutesMixin, ScanStreamMixin, BaseHTTPRequestHandler):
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
