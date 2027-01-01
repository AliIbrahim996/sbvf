"""Provenra / SBVF MCP server — expose the static scanner over the Model Context
Protocol so an MCP client (Claude Code, Claude Desktop, Cursor, the MCP Inspector)
can scan code on request.

Two transports, one hand-rolled JSON-RPC core, **no third-party dependencies**
(the core framework is standard-library only and this server keeps that promise):

    python -m sbvf.mcp_server              # stdio  — for a local client / the plugin
    python -m sbvf.mcp_server --http       # HTTP   — for Docker / a shared endpoint
        [--host 127.0.0.1] [--port 8765]

The protocol spoken is the 2025 line (``initialize`` -> ``notifications/initialized``
-> ``tools/list`` -> ``tools/call``), which every current MCP client uses. The
requested ``protocolVersion`` is echoed back when supported, otherwise the server's
preferred version is returned (the client then decides whether to proceed).

Tools
-----
``scan_path``          scan a file or directory already on disk
``scan_snippet``       scan a pasted snippet (needs no mount)
``check_dependencies`` look up known-CVE + hallucinated-dependency advisories
                       for a project's lockfiles (opt-in network)

Each tool shells out to ``python -m sbvf.scan_code ... --json`` and reads the JSON
report back, so it has full CLI parity with no engine changes, and the scanner's
own output can never corrupt the JSON-RPC stream. Success is judged by the report
file, not the exit code (the CLI exits non-zero when it finds a high-severity
issue, which is not a failure here).

Security
--------
* HTTP binds to 127.0.0.1 by default and validates the ``Origin`` and ``Host``
  headers to block DNS-rebinding; set ``PROVENRA_MCP_ALLOWED_ORIGINS`` to allow
  more. It is unauthenticated — keep it on loopback, or put auth in front of it.
* In a container, set ``PROVENRA_WORKSPACE`` to the read-only mount and
  ``PROVENRA_WORKSPACE_HOST`` to the host path it maps, so a host path the client
  sends (e.g. ``C:\\Users\\me\\proj\\src``) is translated into the mount and
  confined to it. Paths that resolve outside the workspace are refused.
* ``scan_snippet`` code is treated as untrusted data: it is written to a temp file
  and only *statically analysed* (parsed, never executed).
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from . import __version__

# --- protocol ---------------------------------------------------------------

SERVER_NAME = "provenra-sbvf"
# Versions we can speak. We echo the client's requested version when it is one of
# these, otherwise we answer with PREFERRED and let the client decide.
SUPPORTED_PROTOCOL = ("2025-11-25", "2025-06-18", "2025-03-26")
PREFERRED_PROTOCOL = "2025-06-18"

# JSON-RPC standard error codes.
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

# Limits.
SNIPPET_MAX_CHARS = 200_000
SCAN_TIMEOUT_SEC = int(os.environ.get("PROVENRA_MCP_TIMEOUT", "180"))
TOP_FINDINGS = 25

_SNIPPET_EXT = {
    "python": ".py", "py": ".py",
    "javascript": ".js", "js": ".js", "node": ".js",
    "typescript": ".ts", "ts": ".ts",
    "php": ".php",
}


def _log(msg: str) -> None:
    """Diagnostics go to stderr only — stdout is the JSON-RPC channel on stdio."""
    print(f"[provenra-mcp] {msg}", file=sys.stderr, flush=True)


# --- path handling ----------------------------------------------------------

def _norm(p: str) -> str:
    return p.replace("\\", "/")


def resolve_scan_path(raw: str) -> str:
    """Translate a client-supplied path into a real, readable path, confined to the
    workspace mount when one is configured. Raises ValueError with guidance on a
    path that is outside the workspace or does not exist."""
    if not raw or not str(raw).strip():
        raise ValueError("a 'path' is required")
    raw = str(raw).strip()

    root = os.environ.get("PROVENRA_WORKSPACE")  # the mount, e.g. /workspace
    host = os.environ.get("PROVENRA_WORKSPACE_HOST")  # the host path it maps

    candidate = raw
    if root:
        nraw, nhost = _norm(raw), _norm(host) if host else None
        if nhost and nraw.lower().startswith(nhost.rstrip("/").lower()):
            # Host path (e.g. C:/Users/me/proj/src) -> inside the mount.
            rest = nraw[len(nhost.rstrip("/")):].lstrip("/")
            candidate = os.path.join(root, rest)
        elif _norm(os.path.abspath(raw)).lower().startswith(_norm(root).lower()):
            candidate = raw  # already under the mount
        elif not os.path.isabs(raw):
            candidate = os.path.join(root, raw)  # relative to the mount
        else:
            raise ValueError(
                f"path {raw!r} is outside the scannable workspace. In Docker, mount "
                f"your project and set PROVENRA_WORKSPACE_HOST to its host path (see "
                f"the Provenra MCP setup page), or pass a path under {root!r}.")

    real = os.path.realpath(candidate)
    if root and not _norm(real).lower().startswith(_norm(os.path.realpath(root)).lower()):
        raise ValueError(f"path {raw!r} resolves outside the workspace; refused.")
    if not os.path.exists(real):
        raise ValueError(f"path not found: {raw!r} (looked at {real!r})")
    return real


# --- running a scan ---------------------------------------------------------

def _python_cmd() -> list:
    override = os.environ.get("PROVENRA_PYTHON")
    return [override] if override else [sys.executable]


# The directory that contains the ``sbvf`` package, so the scan subprocess can
# import it whether or not Provenra is pip-installed (it runs with cwd elsewhere).
_PKG_PARENT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _run_scan(target: str, extra_args: list) -> dict:
    """Run scan_code against *target*, returning the parsed JSON report. Judges
    success by the report file (the CLI's non-zero exit on a high-severity finding
    is expected, not an error)."""
    tmpdir = tempfile.mkdtemp(prefix="provenra-mcp-")
    out = os.path.join(tmpdir, "report.json")
    cmd = _python_cmd() + ["-m", "sbvf.scan_code", target, "--json", out] + list(extra_args)
    env = dict(os.environ)
    env["PYTHONPATH"] = _PKG_PARENT + os.pathsep + env.get("PYTHONPATH", "")
    try:
        proc = subprocess.run(
            cmd, cwd=tmpdir, capture_output=True, text=True,
            encoding="utf-8", errors="replace",
            timeout=SCAN_TIMEOUT_SEC, env=env,
        )
        if not os.path.exists(out):
            tail = (proc.stderr or proc.stdout or "").strip()[-800:]
            raise RuntimeError(f"the scan produced no report. Scanner said:\n{tail}")
        with open(out, encoding="utf-8") as fh:
            return json.load(fh)
    except subprocess.TimeoutExpired:
        raise RuntimeError(
            f"the scan took longer than {SCAN_TIMEOUT_SEC}s and was stopped. Scan a "
            f"smaller path, or raise PROVENRA_MCP_TIMEOUT.")
    finally:
        try:
            import shutil
            shutil.rmtree(tmpdir, ignore_errors=True)
        except Exception:
            pass


_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_CONF_ORDER = {"proven": 0, "likely": 1, "possible": 2}


def _summarise(report: dict, title: str) -> str:
    findings = report.get("findings", []) or []
    counts = report.get("counts", {}) or {}
    by_sev = counts.get("by_severity", {}) or {}
    by_conf = counts.get("by_confidence", {}) or {}

    lines = [f"# {title}", ""]
    if not findings:
        lines.append("No findings. Provenra flagged nothing in the scanned code.")
        return "\n".join(lines)

    sev_bits = ", ".join(f"{k}={by_sev[k]}" for k in ("critical", "high", "medium", "low")
                         if by_sev.get(k))
    conf_bits = ", ".join(f"{k}={by_conf[k]}" for k in ("proven", "likely", "possible")
                          if by_conf.get(k))
    lines.append(f"**{len(findings)} finding(s)** — severity: {sev_bits or 'n/a'}"
                 + (f" · confidence: {conf_bits}" if conf_bits else ""))
    lines.append("")
    lines.append("Confidence is static unless marked `proven`: `likely` = a traced "
                 "taint flow, `possible` = a pattern match. Provenra does not call a "
                 "static finding confirmed — only live replay (the CLI/dynamic path) "
                 "does that.")
    lines.append("")

    # Order proven first, then first-party, then third-party (bundled libraries),
    # BEFORE the TOP_FINDINGS cut — so library noise never pushes a first-party
    # finding out of the capped list. Within a group, sort by severity/confidence.
    from .sast.vendored import group_rank, severity_tally
    vendored = report.get("vendored_files", {}) or {}

    third = [f for f in findings if group_rank(f, vendored) == 2]
    if third:
        lines.append(f"_{len(third)} finding(s) ({severity_tally(third)}) are in bundled "
                     f"third-party libraries (sorted last; some may fall past the list "
                     f"below — fix by updating the library, not your code)._")
        lines.append("")

    ordered = sorted(
        findings,
        key=lambda f: (group_rank(f, vendored),
                       _SEV_ORDER.get(f.get("severity", "low"), 5),
                       _CONF_ORDER.get(f.get("confidence", "possible"), 5),
                       f.get("file", ""), f.get("line", 0)),
    )
    for f in ordered[:TOP_FINDINGS]:
        loc = f.get("location") or f"{f.get('file','?')}:{f.get('line','?')}"
        sev = str(f.get("severity", "?")).upper()
        conf = f.get("confidence", "?")
        title_f = f.get("title", f.get("vuln", "finding"))
        cwe = f.get("cwe", "")
        lines.append(f"- **[{sev} · {conf}]** {title_f} ({cwe}) — `{loc}`")
        how = (f.get("how_in") or f.get("message") or "").strip()
        if how:
            lines.append(f"  - {how[:300]}")
    remaining = len(ordered) - TOP_FINDINGS
    if remaining > 0:
        lines.append("")
        lines.append(f"…and {remaining} more not shown ({TOP_FINDINGS} listed, "
                     f"first-party before third-party, then by severity). "
                     f"Run `sbvf-scan` with `--json`/`--sarif` for the full report.")
    return "\n".join(lines)


# --- tools ------------------------------------------------------------------

TOOLS = [
    {
        "name": "scan_path",
        "title": "Scan a file or folder",
        "annotations": {"title": "Scan a file or folder",
                        "readOnlyHint": True, "openWorldHint": False},
        "description": (
            "Run the Provenra/SBVF static engine on a file or directory already on "
            "disk and return the vulnerability findings (taint-traced injection, "
            "XSS, SSRF, path traversal, insecure deserialization, LLM prompt "
            "injection, and more) across Python, JavaScript/TypeScript and PHP. "
            "Static only — findings are 'likely' (traced flow) or 'possible' "
            "(pattern), never 'confirmed'."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string",
                         "description": "File or directory to scan."},
                "min_confidence": {"type": "string",
                                   "enum": ["possible", "likely", "proven"],
                                   "description": "Hide findings below this "
                                   "confidence. Default: possible (show all)."},
                "include_dependencies": {
                    "type": "boolean",
                    "description": "Also check lockfiles for known CVEs and "
                    "hallucinated/slopsquatted packages. OPT-IN NETWORK: queries "
                    "OSV and the package registries. Default: false."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "scan_snippet",
        "title": "Scan a code snippet",
        "annotations": {"title": "Scan a code snippet",
                        "readOnlyHint": True, "openWorldHint": False},
        "description": (
            "Scan a pasted snippet of source code (no file on disk needed) and "
            "return any vulnerabilities Provenra finds. Good for checking a bit of "
            "code before it lands. The snippet is analysed statically — parsed, "
            "never executed."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {"type": "string", "description": "The source code to scan."},
                "language": {"type": "string",
                             "enum": ["python", "javascript", "typescript", "php"],
                             "description": "Language of the snippet."},
            },
            "required": ["code", "language"],
            "additionalProperties": False,
        },
    },
    {
        "name": "check_dependencies",
        "title": "Check dependencies for advisories",
        "annotations": {"title": "Check dependencies for advisories",
                        "readOnlyHint": True, "openWorldHint": True},
        "description": (
            "Read a project's lockfiles/manifests (requirements.txt, package-lock.json, "
            "composer.lock, pom.xml, …) and report dependencies with known published "
            "CVEs (via OSV) and packages that look hallucinated or slopsquatted. "
            "OPT-IN NETWORK: queries OSV and the package registries. Sends only "
            "{ecosystem, name, version}, never your code."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string",
                         "description": "Project root (or a lockfile) to check."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
]


def _tool_scan_path(args: dict) -> str:
    target = resolve_scan_path(args.get("path", ""))
    extra = []
    mc = args.get("min_confidence")
    if mc in ("likely", "proven"):
        extra += ["--min-confidence", mc]
    if args.get("include_dependencies"):
        extra += ["--osv", "--slopsquat"]
    report = _run_scan(target, extra)
    return _summarise(report, f"Provenra scan — {args.get('path')}")


def _tool_scan_snippet(args: dict) -> str:
    code = args.get("code", "")
    lang = str(args.get("language", "")).lower()
    if not code or not code.strip():
        raise ValueError("'code' is required")
    if len(code) > SNIPPET_MAX_CHARS:
        raise ValueError(f"snippet too large (> {SNIPPET_MAX_CHARS} chars); scan a file "
                         f"with scan_path instead")
    ext = _SNIPPET_EXT.get(lang)
    if not ext:
        raise ValueError(f"unsupported language {lang!r}; use python, javascript, "
                         f"typescript or php")
    tmpdir = tempfile.mkdtemp(prefix="provenra-snippet-")
    fpath = os.path.join(tmpdir, f"snippet{ext}")
    try:
        with open(fpath, "w", encoding="utf-8") as fh:
            fh.write(code)
        report = _run_scan(tmpdir, [])
        # Report paths are relative to the scanned root (the temp dir); relabel.
        for f in report.get("findings", []) or []:
            if isinstance(f, dict) and "file" in f:
                f["file"] = f["file"].replace(os.path.basename(tmpdir) + "/", "")
        return _summarise(report, f"Provenra scan — {lang} snippet")
    finally:
        import shutil
        shutil.rmtree(tmpdir, ignore_errors=True)


def _tool_check_dependencies(args: dict) -> str:
    target = resolve_scan_path(args.get("path", ""))
    report = _run_scan(target, ["--osv", "--slopsquat"])
    # Keep only dependency-class findings for this tool's summary.
    dep_vulns = {"vulnerable_dependency", "hallucinated_dependency", "slopsquatting"}
    findings = report.get("findings", []) or []
    dep = [f for f in findings if isinstance(f, dict)
           and (f.get("vuln") in dep_vulns or "depend" in str(f.get("vuln", "")).lower()
                or "cve" in str(f.get("vuln", "")).lower())]
    if dep:
        report = dict(report)
        report["findings"] = dep
        from collections import Counter
        report["counts"] = {
            "by_severity": dict(Counter(f.get("severity", "low") for f in dep)),
            "by_confidence": dict(Counter(f.get("confidence", "possible") for f in dep)),
        }
    return _summarise(report, f"Provenra dependency advisories — {args.get('path')}")


TOOL_IMPL = {
    "scan_path": _tool_scan_path,
    "scan_snippet": _tool_scan_snippet,
    "check_dependencies": _tool_check_dependencies,
}


# --- JSON-RPC core ----------------------------------------------------------

def _result(mid, result):
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def _error(mid, code, message, data=None):
    err = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": mid, "error": err}


def _negotiate_version(requested):
    if requested in SUPPORTED_PROTOCOL:
        return requested
    return PREFERRED_PROTOCOL


def handle_message(msg: dict):
    """Dispatch one JSON-RPC message. Returns a response dict for a request, or
    None for a notification (no id)."""
    mid = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}
    is_notification = "id" not in msg

    if method == "initialize":
        version = _negotiate_version(params.get("protocolVersion"))
        return _result(mid, {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "version": __version__,
                           "title": "Provenra (SBVF)"},
            "instructions": (
                "Provenra runs the SBVF search-based static engine. Use scan_path for "
                "code on disk, scan_snippet for a pasted fragment, check_dependencies "
                "for lockfile advisories. Findings are static ('likely'/'possible'); "
                "do not describe them as confirmed or exploited."),
        })

    if method in ("notifications/initialized", "notifications/cancelled"):
        return None  # nothing to do; never answer a notification

    if method == "ping":
        return _result(mid, {})

    if method == "tools/list":
        return _result(mid, {"tools": TOOLS})

    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        impl = TOOL_IMPL.get(name)
        if impl is None:
            return _error(mid, INVALID_PARAMS, f"unknown tool: {name!r}")
        try:
            text = impl(args)
            return _result(mid, {"content": [{"type": "text", "text": text}],
                                 "isError": False})
        except ValueError as exc:
            # Bad input — report as a tool error the model can self-correct from.
            return _result(mid, {"content": [{"type": "text", "text": f"Error: {exc}"}],
                                 "isError": True})
        except Exception as exc:  # noqa: BLE001  (surface, don't crash the server)
            _log(f"tool {name} failed: {exc!r}")
            return _result(mid, {"content": [{"type": "text",
                                              "text": f"Error running {name}: {exc}"}],
                                 "isError": True})

    if is_notification:
        return None
    return _error(mid, METHOD_NOT_FOUND, f"method not found: {method!r}")


# --- stdio transport --------------------------------------------------------

def serve_stdio() -> None:
    _log(f"stdio server ready (v{__version__})")
    stdin = io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8")
    out = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", write_through=True)
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            out.write(json.dumps(_error(None, PARSE_ERROR, "invalid JSON")) + "\n")
            out.flush()
            continue
        try:
            resp = handle_message(msg)
        except Exception as exc:  # noqa: BLE001
            resp = _error(msg.get("id"), INTERNAL_ERROR, str(exc))
        if resp is not None:
            out.write(json.dumps(resp, ensure_ascii=False) + "\n")
            out.flush()


# --- HTTP transport ---------------------------------------------------------

def _origin_allowed(origin: str) -> bool:
    if not origin:
        return True  # non-browser clients (Claude Code, Inspector) send no Origin
    allowed = os.environ.get("PROVENRA_MCP_ALLOWED_ORIGINS", "")
    extra = {o.strip() for o in allowed.split(",") if o.strip()}
    try:
        host = (urlparse(origin).hostname or "").lower()
    except Exception:
        return False
    return host in {"localhost", "127.0.0.1", "::1"} or origin in extra


def _make_handler():
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):  # keep the console quiet
            pass

        def _deny(self, status, text):
            body = text.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _check_rebind(self):
            if not _origin_allowed(self.headers.get("Origin", "")):
                self._deny(403, "forbidden origin")
                return False
            host = (self.headers.get("Host", "") or "").split(":")[0].lower()
            if host and host not in {"localhost", "127.0.0.1", "[::1]", "::1"} \
                    and not os.environ.get("PROVENRA_MCP_ALLOWED_ORIGINS"):
                self._deny(403, "forbidden host")
                return False
            return True

        def do_GET(self):
            self._deny(405, "method not allowed; POST JSON-RPC to this endpoint")

        def do_DELETE(self):
            self._deny(405, "method not allowed")

        def do_POST(self):
            if not self._check_rebind():
                return
            try:
                length = int(self.headers.get("Content-Length", 0))
            except (TypeError, ValueError):
                length = 0
            raw = self.rfile.read(length) if length else b""
            try:
                msg = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                self._send_json(_error(None, PARSE_ERROR, "invalid JSON"), 200)
                return
            is_notification = isinstance(msg, dict) and "id" not in msg
            try:
                resp = handle_message(msg)
            except Exception as exc:  # noqa: BLE001
                resp = _error(msg.get("id") if isinstance(msg, dict) else None,
                              INTERNAL_ERROR, str(exc))
            if resp is None or is_notification:
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._send_json(resp, 200)

        def _send_json(self, obj, status):
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def serve_http(host: str, port: int) -> None:
    httpd = ThreadingHTTPServer((host, port), _make_handler())
    _log(f"HTTP server on http://{host}:{port}/  (POST JSON-RPC)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


# --- entry point ------------------------------------------------------------

def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(
        prog="sbvf-mcp",
        description="Provenra/SBVF MCP server (stdio by default, --http for a shared "
                    "endpoint).")
    ap.add_argument("--http", action="store_true",
                    help="serve over HTTP instead of stdio")
    ap.add_argument("--host", default=os.environ.get("PROVENRA_MCP_HOST", "127.0.0.1"))
    ap.add_argument("--port", type=int,
                    default=int(os.environ.get("PROVENRA_MCP_PORT", "8765")))
    args = ap.parse_args(argv)

    if sys.version_info < (3, 12):
        _log("Provenra needs Python 3.12 or newer.")
        return 2
    if args.http:
        serve_http(args.host, args.port)
    else:
        serve_stdio()
    return 0


if __name__ == "__main__":
    sys.exit(main())
