"""Shared state and helpers for the SBVF dashboard server.

Module-level configuration, the registered-job / slot bookkeeping, small
request-parameter validators and the ``requires_db`` decorator live here so the
server module and the scan-stream mixin share one copy of them (importing from
``ui.server`` would re-execute it as a second module under ``python -m``).
"""
from __future__ import annotations

import functools
import os
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from sbvf import store            # noqa: E402  (optional persistence)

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
