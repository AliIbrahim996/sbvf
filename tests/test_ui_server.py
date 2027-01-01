"""Tests for the SBVF dashboard server's request hardening (ui/server.py).

Covers the Host/Origin/Content-Type guard, the POST-to-start / SSE-to-stream scan
and benchmark flows (a cross-site GET can no longer start a scan or a benchmark),
bounded numeric parameters, and git-credential scrubbing.

Runnable with pytest or `python -m tests.test_ui_server`.
"""
import http.client
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import json                                                   # noqa: E402

from ui import server                                         # noqa: E402
from ui import common                                         # noqa: E402
from ui import scan_stream                                    # noqa: E402
from sbvf.sast import repo                                    # noqa: E402


class _Server:
    """A UIHandler on an ephemeral loopback port, for black-box HTTP tests."""

    def __enter__(self):
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), server.UIHandler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.port = self.srv.server_address[1]
        # Slot counters and job registries are module-level (one server process in
        # production); reset them so each test starts from a clean, isolated slate.
        with server._JOBS_LOCK:
            common._active["scan"] = 0
            common._active["run"] = 0
            server._SCAN_JOBS.clear()
            server._RUN_JOBS.clear()
        time.sleep(0.1)
        return self

    def __exit__(self, *a):
        self.srv.shutdown()
        self.srv.server_close()

    def request(self, method, path, *, headers=None, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            return resp.status, resp.read().decode("utf-8", "replace")
        finally:
            conn.close()

    def stream(self, path, *, until, timeout=30):
        """GET an SSE endpoint and read until *until* appears (event streams have
        no Content-Length, so a plain read() would block for EOF that never comes)."""
        return self._stream("GET", path, until=until, timeout=timeout)

    def stream_post(self, path, *, until, headers=None, body=None, timeout=30):
        """POST to an SSE endpoint (e.g. the AI-agents stream) and read until
        *until* appears."""
        return self._stream("POST", path, until=until, headers=headers,
                            body=body, timeout=timeout)

    def _stream(self, method, path, *, until, headers=None, body=None, timeout=30):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            buf = ""
            if resp.status == 200:
                while until not in buf:
                    chunk = resp.read(128)
                    if not chunk:
                        break
                    buf += chunk.decode("utf-8", "replace")
            return resp.status, buf
        finally:
            conn.close()


class TestRequestGuard(unittest.TestCase):
    def test_foreign_host_is_rejected(self):
        with _Server() as s:
            status, _ = s.request("GET", "/api/ai/status",
                                  headers={"Host": "attacker.example"})
            self.assertEqual(status, 421)

    def test_local_host_is_accepted(self):
        with _Server() as s:
            status, _ = s.request("GET", "/api/ai/status")   # Host defaults to 127.0.0.1
            self.assertEqual(status, 200)

    def test_cross_origin_is_rejected(self):
        with _Server() as s:
            status, _ = s.request("GET", "/api/ai/status",
                                  headers={"Origin": "https://attacker.example"})
            self.assertEqual(status, 403)

    def test_same_origin_is_accepted(self):
        with _Server() as s:
            status, _ = s.request(
                "GET", "/api/ai/status",
                headers={"Origin": f"http://127.0.0.1:{s.port}"})
            self.assertEqual(status, 200)

    def test_non_json_post_is_rejected(self):
        with _Server() as s:
            status, _ = s.request("POST", "/api/scans",
                                  headers={"Content-Type": "text/plain"},
                                  body='{"sample":"php_native"}')
            self.assertEqual(status, 415)

    def test_null_origin_is_rejected(self):
        with _Server() as s:
            status, _ = s.request("GET", "/api/ai/status", headers={"Origin": "null"})
            self.assertEqual(status, 403)

    def test_host_only_parses_ports_and_ipv6(self):
        self.assertEqual(server._host_only("127.0.0.1:8080"), "127.0.0.1")
        self.assertEqual(server._host_only("sbvf:8080"), "sbvf")
        self.assertEqual(server._host_only("[::1]:8080"), "[::1]")
        self.assertEqual(server._host_only("::1"), "::1")          # bare IPv6, no port
        self.assertEqual(server._host_only(""), "")

    def test_missing_host_is_not_implicitly_allowed(self):
        # "" must not be an accepted hostname, so a missing/empty Host is refused.
        self.assertNotIn("", server.allowed_host_names())

    def test_extra_allowed_host_via_env(self):
        os.environ["SBVF_ALLOWED_HOSTS"] = "sbvf"
        try:
            with _Server() as s:
                status, _ = s.request("GET", "/api/ai/status",
                                      headers={"Host": "sbvf:8080"})
                self.assertEqual(status, 200)
        finally:
            os.environ.pop("SBVF_ALLOWED_HOSTS", None)


class TestScanFlow(unittest.TestCase):
    def test_get_scan_no_longer_starts_a_scan(self):
        # The old GET /api/scan start route is gone, so an <img>/<script> GET
        # (which carries a valid Host and no Origin) cannot drive a scan.
        with _Server() as s:
            status, _ = s.request("GET", "/api/scan?sample=php_native")
            self.assertEqual(status, 404)

    def test_post_creates_job_then_sse_streams_it(self):
        with _Server() as s:
            status, body = s.request(
                "POST", "/api/scans",
                headers={"Content-Type": "application/json"},
                body=json.dumps({"sample": "php_native"}))
            self.assertEqual(status, 200)
            token = json.loads(body)["scan_id"]
            self.assertTrue(token)
            status, stream = s.stream(f"/api/scans/{token}/events", until="event: scan_done")
            self.assertEqual(status, 200)
            self.assertIn("event: scan_done", stream)

    def test_unknown_scan_token_is_404(self):
        with _Server() as s:
            status, _ = s.request("GET", "/api/scans/deadbeef/events")
            self.assertEqual(status, 404)

    def test_scan_token_is_single_use(self):
        with _Server() as s:
            _, body = s.request("POST", "/api/scans",
                                headers={"Content-Type": "application/json"},
                                body=json.dumps({"sample": "php_native"}))
            token = json.loads(body)["scan_id"]
            s.stream(f"/api/scans/{token}/events", until="event: scan_done")  # consume
            status, _ = s.request("GET", f"/api/scans/{token}/events")        # again
            self.assertEqual(status, 404)


class TestOsvScanFlow(unittest.TestCase):
    """The opt-in `osv` flag folds a known-CVE lookup into a scan: advisories are
    merged into the findings and the scan-level report is attached. The lookup
    itself is stubbed (no network)."""

    @staticmethod
    def _read_scan_done(server, token, timeout=30):
        """Return the parsed scan_done payload. Reads the SSE line by line
        (``readline`` returns at each newline, so it does not block waiting for an
        EOF the long-lived stream never sends) and returns the data of the
        scan_done record."""
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=timeout)
        try:
            conn.request("GET", f"/api/scans/{token}/events")
            resp = conn.getresponse()
            seen_done = False
            while True:
                raw = resp.readline()
                if not raw:
                    break
                line = raw.decode("utf-8", "replace")
                if line.startswith("event: scan_error"):
                    raise AssertionError("scan_error emitted")
                if line.startswith("event: scan_done"):
                    seen_done = True
                elif seen_done and line.startswith("data: "):
                    return json.loads(line[len("data: "):])
            raise AssertionError("no scan_done payload received")
        finally:
            conn.close()

    def _fake_lockfiles(self, root, *, on_step=None, **kw):
        report = {"queried": 1, "lockfiles": ["requirements.txt"], "dependencies": 1,
                  "advisories": 1, "truncated": False}
        return [{"vuln": "vulnerable_dependency", "file": "requirements.txt", "line": 1,
                 "code": "GHSA-stub", "confidence": "possible",
                 "osv": {"id": "GHSA-stub", "severity": "high", "fixed": ["2.0.0"],
                         "ecosystem": "PyPI", "package": "demo", "version": "1.0.0"}}], report

    def test_osv_flag_merges_advisories(self):
        from unittest import mock
        stub = mock.Mock(side_effect=self._fake_lockfiles)
        with _Server() as s, mock.patch("sbvf.sast.osv.scan_lockfiles", stub):
            _, body = s.request("POST", "/api/scans",
                                headers={"Content-Type": "application/json"},
                                body=json.dumps({"sample": "php_native", "osv": True}))
            token = json.loads(body)["scan_id"]
            payload = TestOsvScanFlow._read_scan_done(s, token)
            stub.assert_called_once()                     # the flag wired the lookup in
            vd = [f for f in payload["findings"] if f["vuln"] == "vulnerable_dependency"]
            self.assertEqual(len(vd), 1)                  # advisory folded into findings
            self.assertEqual(vd[0]["osv"]["id"], "GHSA-stub")
            self.assertEqual(payload["osv"]["advisories"], 1)   # scan-level report attached
            self.assertGreaterEqual(                      # counts re-derived over the merge
                payload["counts"]["by_vuln"].get("vulnerable_dependency", 0), 1)

    def test_no_osv_flag_runs_no_lookup(self):
        from unittest import mock
        stub = mock.Mock(side_effect=self._fake_lockfiles)
        with _Server() as s, mock.patch("sbvf.sast.osv.scan_lockfiles", stub):
            _, body = s.request("POST", "/api/scans",
                                headers={"Content-Type": "application/json"},
                                body=json.dumps({"sample": "php_native"}))
            token = json.loads(body)["scan_id"]
            payload = TestOsvScanFlow._read_scan_done(s, token)
            stub.assert_not_called()
            self.assertNotIn("osv", payload)

    def test_maven_transitive_flag_implies_osv_and_forwards(self):
        # Selecting the Maven transitive walk turns on the OSV lookup (Maven
        # resolution only feeds it) and forwards both maven kwargs as True.
        from unittest import mock
        stub = mock.Mock(side_effect=self._fake_lockfiles)
        with _Server() as s, mock.patch("sbvf.sast.osv.scan_lockfiles", stub):
            _, body = s.request("POST", "/api/scans",
                                headers={"Content-Type": "application/json"},
                                body=json.dumps({"sample": "php_native",
                                                 "maven_transitive": True}))
            token = json.loads(body)["scan_id"]
            payload = TestOsvScanFlow._read_scan_done(s, token)
            stub.assert_called_once()                       # OSV ran despite no osv flag
            self.assertTrue(stub.call_args.kwargs["maven_resolve"])
            self.assertTrue(stub.call_args.kwargs["maven_transitive"])
            self.assertIn("osv", payload)

    def test_maven_resolve_flag_does_not_imply_transitive(self):
        from unittest import mock
        stub = mock.Mock(side_effect=self._fake_lockfiles)
        with _Server() as s, mock.patch("sbvf.sast.osv.scan_lockfiles", stub):
            _, body = s.request("POST", "/api/scans",
                                headers={"Content-Type": "application/json"},
                                body=json.dumps({"sample": "php_native",
                                                 "maven_resolve": True}))
            token = json.loads(body)["scan_id"]
            TestOsvScanFlow._read_scan_done(s, token)
            stub.assert_called_once()
            self.assertTrue(stub.call_args.kwargs["maven_resolve"])
            self.assertFalse(stub.call_args.kwargs["maven_transitive"])

    def test_no_maven_flags_resolve_off(self):
        from unittest import mock
        stub = mock.Mock(side_effect=self._fake_lockfiles)
        with _Server() as s, mock.patch("sbvf.sast.osv.scan_lockfiles", stub):
            _, body = s.request("POST", "/api/scans",
                                headers={"Content-Type": "application/json"},
                                body=json.dumps({"sample": "php_native", "osv": True}))
            token = json.loads(body)["scan_id"]
            TestOsvScanFlow._read_scan_done(s, token)
            self.assertFalse(stub.call_args.kwargs["maven_resolve"])
            self.assertFalse(stub.call_args.kwargs["maven_transitive"])


class TestSlopsquatScanFlow(unittest.TestCase):
    """The opt-in `slopsquat` flag folds a dependency-hallucination check into a
    scan: its findings (which feed the AI-risk panel's AI-specific tier) are merged
    into the findings and counts re-derived. The check is stubbed (no network)."""

    def _fake_declared(self, root, *, on_step=None, **kw):
        report = {"queried": 1, "resolved": 0, "skipped": 0, "missing": 1,
                  "suspicious": 0, "unknown": 0, "unknown_names": []}
        return [{"vuln": "hallucinated_dependency", "file": "requirements.txt",
                 "line": 2, "code": "PyPI:leftpad-py", "confidence": "possible"}], report

    def test_slopsquat_flag_merges_findings(self):
        from unittest import mock
        stub = mock.Mock(side_effect=self._fake_declared)
        with _Server() as s, mock.patch("sbvf.sast.slopsquat.scan_declared", stub):
            _, body = s.request("POST", "/api/scans",
                                headers={"Content-Type": "application/json"},
                                body=json.dumps({"sample": "php_native", "slopsquat": True}))
            token = json.loads(body)["scan_id"]
            payload = TestOsvScanFlow._read_scan_done(s, token)
            stub.assert_called_once()
            hd = [f for f in payload["findings"] if f["vuln"] == "hallucinated_dependency"]
            self.assertEqual(len(hd), 1)
            self.assertEqual(payload["slopsquat"]["missing"], 1)   # report attached
            self.assertGreaterEqual(
                payload["counts"]["by_vuln"].get("hallucinated_dependency", 0), 1)

    def test_no_slopsquat_flag_runs_no_check(self):
        from unittest import mock
        stub = mock.Mock(side_effect=self._fake_declared)
        with _Server() as s, mock.patch("sbvf.sast.slopsquat.scan_declared", stub):
            _, body = s.request("POST", "/api/scans",
                                headers={"Content-Type": "application/json"},
                                body=json.dumps({"sample": "php_native"}))
            token = json.loads(body)["scan_id"]
            payload = TestOsvScanFlow._read_scan_done(s, token)
            stub.assert_not_called()
            self.assertNotIn("slopsquat", payload)


class TestRunFlow(unittest.TestCase):
    def test_get_run_no_longer_starts_a_benchmark(self):
        # The old GET /api/run start route is gone, so a forced cross-site GET
        # (an <img>/<script> with a valid Host and no Origin) cannot drive the load.
        with _Server() as s:
            status, _ = s.request("GET", "/api/run?split=all&runs=5")
            self.assertEqual(status, 404)

    def test_post_run_creates_job(self):
        with _Server() as s:
            status, body = s.request(
                "POST", "/api/runs",
                headers={"Content-Type": "application/json"},
                body=json.dumps({"split": "all", "runs": 3, "budget": 50}))
            self.assertEqual(status, 200)
            d = json.loads(body)
            self.assertTrue(d["run_id"])
            self.assertEqual(d["events_url"], f"/api/runs/{d['run_id']}/events")

    def test_post_run_then_sse_streams_it(self):
        # An empty split lets the benchmark complete offline (no target apps needed):
        # _stream emits `start` then `done` with no per-run events in between.
        server.SPLITS["_test_empty"] = lambda: []
        try:
            with _Server() as s:
                _, body = s.request(
                    "POST", "/api/runs",
                    headers={"Content-Type": "application/json"},
                    body=json.dumps({"split": "_test_empty"}))
                token = json.loads(body)["run_id"]
                status, stream = s.stream(f"/api/runs/{token}/events", until="event: done")
                self.assertEqual(status, 200)
                self.assertIn("event: start", stream)
                self.assertIn("event: done", stream)
        finally:
            server.SPLITS.pop("_test_empty", None)

    def test_unknown_run_token_is_404(self):
        with _Server() as s:
            status, _ = s.request("GET", "/api/runs/deadbeef/events")
            self.assertEqual(status, 404)

    def test_non_object_json_body_is_treated_as_empty(self):
        # A valid-but-non-object body must not crash the handler; it falls back
        # to defaults and still registers a job.
        with _Server() as s:
            status, body = s.request("POST", "/api/runs",
                                     headers={"Content-Type": "application/json"},
                                     body=json.dumps([1, 2, 3]))
            self.assertEqual(status, 200)
            self.assertTrue(json.loads(body)["run_id"])

    def test_run_token_is_single_use(self):
        server.SPLITS["_test_empty"] = lambda: []
        try:
            with _Server() as s:
                _, body = s.request("POST", "/api/runs",
                                    headers={"Content-Type": "application/json"},
                                    body=json.dumps({"split": "_test_empty"}))
                token = json.loads(body)["run_id"]
                s.stream(f"/api/runs/{token}/events", until="event: done")   # consume
                status, _ = s.request("GET", f"/api/runs/{token}/events")    # again
                self.assertEqual(status, 404)
        finally:
            server.SPLITS.pop("_test_empty", None)


class TestBoundedParams(unittest.TestCase):
    def test_non_integer_run_param_is_400(self):
        with _Server() as s:
            status, _ = s.request("POST", "/api/runs",
                                  headers={"Content-Type": "application/json"},
                                  body=json.dumps({"runs": "abc"}))
            self.assertEqual(status, 400)

    def test_out_of_range_run_param_is_400(self):
        with _Server() as s:
            status, _ = s.request("POST", "/api/runs",
                                  headers={"Content-Type": "application/json"},
                                  body=json.dumps({"runs": 99999}))
            self.assertEqual(status, 400)

    def test_out_of_range_budget_is_400(self):
        with _Server() as s:
            status, _ = s.request("POST", "/api/runs",
                                  headers={"Content-Type": "application/json"},
                                  body=json.dumps({"budget": 1}))
            self.assertEqual(status, 400)


class TestConcurrencyLimit(unittest.TestCase):
    def test_scan_post_429_when_at_capacity(self):
        orig = common.MAX_ACTIVE["scan"]
        common.MAX_ACTIVE["scan"] = 1
        try:
            with _Server() as s:                # __enter__ zeroes the counters
                with server._JOBS_LOCK:
                    common._active["scan"] = 1  # pretend one scan is already running
                status, body = s.request(
                    "POST", "/api/scans",
                    headers={"Content-Type": "application/json"},
                    body=json.dumps({"sample": "php_native"}))
                self.assertEqual(status, 429)
                self.assertIn("message", json.loads(body))
        finally:
            common.MAX_ACTIVE["scan"] = orig

    def test_run_post_429_when_at_capacity(self):
        orig = common.MAX_ACTIVE["run"]
        common.MAX_ACTIVE["run"] = 1
        try:
            with _Server() as s:
                with server._JOBS_LOCK:
                    common._active["run"] = 1
                status, _ = s.request(
                    "POST", "/api/runs",
                    headers={"Content-Type": "application/json"},
                    body=json.dumps({"split": "all"}))
                self.assertEqual(status, 429)
        finally:
            common.MAX_ACTIVE["run"] = orig

    def _wait_slot_zero(self, kind, timeout=5.0):
        # The server frees the slot in a finally block just after it sends the final
        # event, which can land a hair after the client sees it and closes; poll.
        end = time.time() + timeout
        while time.time() < end and common._active[kind] != 0:
            time.sleep(0.02)
        self.assertEqual(common._active[kind], 0)

    def test_scan_slot_released_after_stream(self):
        with _Server() as s:
            _, body = s.request("POST", "/api/scans",
                                headers={"Content-Type": "application/json"},
                                body=json.dumps({"sample": "php_native"}))
            token = json.loads(body)["scan_id"]
            self.assertEqual(common._active["scan"], 1)        # held while registered
            s.stream(f"/api/scans/{token}/events", until="event: scan_done")
            self._wait_slot_zero("scan")                       # freed when the stream ends

    def test_abandoned_scan_slot_is_pruned(self):
        # A job that is POSTed but never streamed must not leak its slot: pruning
        # the expired job frees it.
        with _Server() as s:
            _, body = s.request("POST", "/api/scans",
                                headers={"Content-Type": "application/json"},
                                body=json.dumps({"sample": "php_native"}))
            token = json.loads(body)["scan_id"]
            self.assertEqual(common._active["scan"], 1)
            with server._JOBS_LOCK:
                server._SCAN_JOBS[token]["created"] -= common.JOB_TTL + 1
                server._prune_jobs(server._SCAN_JOBS, "scan")
            self.assertNotIn(token, server._SCAN_JOBS)
            self.assertEqual(common._active["scan"], 0)


class TestCloneSizeLimit(unittest.TestCase):
    def test_tree_size_over_detects_excess(self):
        d = tempfile.mkdtemp(prefix="sbvf_sizetest_")
        try:
            with open(os.path.join(d, "big.bin"), "wb") as fh:
                fh.write(b"\0" * 4096)
            self.assertTrue(repo._tree_size_over(d, 1024))    # 4 KiB > 1 KiB cap
            self.assertFalse(repo._tree_size_over(d, 8192))   # 4 KiB < 8 KiB cap
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_empty_tree_is_never_over(self):
        d = tempfile.mkdtemp(prefix="sbvf_sizetest_")
        try:
            self.assertFalse(repo._tree_size_over(d, 0))
        finally:
            shutil.rmtree(d, ignore_errors=True)


class TestScanCancel(unittest.TestCase):
    """A scan whose dashboard client goes away (tab close, Cancel, navigation) must
    stop and free its execution slot within a few seconds — in a silent phase too —
    instead of running to completion for a browser that is no longer listening."""

    def _wait_slot_zero(self, kind, timeout=5.0):
        end = time.time() + timeout
        while time.time() < end and common._active[kind] != 0:
            time.sleep(0.02)
        self.assertEqual(common._active[kind], 0,
                         f"{kind} slot not freed within {timeout}s of disconnect")

    def _raw_stream_until(self, port, path, needle, timeout=10):
        """Open a raw socket, send a bare SSE GET, read until *needle* is seen, and
        return the still-open socket for the caller to close (simulating a client
        that disconnects mid-stream). Returns None if *needle* never arrives."""
        sk = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        sk.sendall(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                   f"Accept: text/event-stream\r\n\r\n".encode())
        sk.settimeout(timeout)
        buf = b""
        end = time.time() + timeout
        while needle not in buf and time.time() < end:
            try:
                chunk = sk.recv(256)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
        if needle not in buf:
            sk.close()
            return None
        return sk

    def test_client_gone_watcher_sets_event_on_close(self):
        # The watcher primitive: when the peer closes the socket, it flips the event.
        a, b = socket.socketpair()
        gone, stop = threading.Event(), threading.Event()
        stub = type("H", (), {"connection": a})()
        t = threading.Thread(target=server.UIHandler._watch_client_gone,
                             args=(stub, gone, stop), daemon=True)
        t.start()
        try:
            self.assertFalse(gone.is_set())
            b.close()                                    # peer disconnects
            self.assertTrue(self._flag_within(gone, 3.0), "watcher missed the close")
        finally:
            stop.set()
            a.close()

    def test_watch_clone_aborts_process_when_event_set(self):
        # With the abort event set, the clone watcher kills git and flags 'aborted'.
        class _FakeProc:
            def __init__(self): self.killed = False
            def poll(self): return None
            def kill(self): self.killed = True
        proc, flag = _FakeProc(), {"over": False, "aborted": False}
        stop, abort = threading.Event(), threading.Event()
        abort.set()
        repo._watch_clone(proc, ".", 0, flag, stop, abort)
        self.assertTrue(flag["aborted"])
        self.assertTrue(proc.killed)

    def test_clone_repo_aborts_and_cleans_up(self):
        # Real clone_repo with a pre-set abort: the watcher kills the (stubbed)
        # git within ~0.5s, clone_repo raises, and the temp dir is removed — so a
        # disconnected dashboard clone cannot hang or leak a directory. _kill_tree
        # is patched to proc.kill() so the test never signals a real process tree.
        from unittest import mock

        class _BlockingPopen:
            def __init__(self, *a, **k):
                self.pid = -1
                self.returncode = None
                self._killed = threading.Event()
                # clone_repo passes the destination as the last argv element.
                self.dest = a[0][-1] if a and isinstance(a[0], (list, tuple)) else None
            def poll(self):
                return -9 if self._killed.is_set() else None
            def communicate(self, timeout=None):
                if not self._killed.wait(timeout if timeout else 9999):
                    raise subprocess.TimeoutExpired("git", timeout)
                self.returncode = -9
                return ("", "")
            def kill(self):
                self._killed.set()

        holder = {}
        def make(*a, **k):
            holder["proc"] = _BlockingPopen(*a, **k)
            return holder["proc"]

        abort = threading.Event()
        abort.set()
        t0 = time.time()
        with mock.patch.object(repo.subprocess, "Popen", side_effect=make), \
             mock.patch.object(repo, "_kill_tree",
                               lambda p, own_session=False: p.kill()):
            with self.assertRaises(RuntimeError):
                repo.clone_repo("https://github.com/o/r", abort=abort)
        self.assertLess(time.time() - t0, 5.0, "aborted clone did not return promptly")
        self.assertIsNotNone(holder.get("proc"))
        self.assertFalse(os.path.exists(holder["proc"].dest), "temp clone dir leaked")

    def test_slot_freed_when_client_disconnects_midstream(self):
        # End to end: start a scan that keeps emitting for far longer than the
        # assertion window, read its first event, then drop the socket. The slot
        # must free promptly — not after the (long) scan would have finished. A fast
        # bundled sample would end within the window and make this vacuous, so stand
        # in a slow emitter for scan_path.
        import types
        from unittest import mock

        def slow_scan_path(target, on_step=None):
            end = time.time() + 20
            while time.time() < end:
                if on_step:
                    on_step(types.SimpleNamespace(kind="file", text="scanning…", data={}))
                time.sleep(0.05)
            return {"findings": [], "counts": {}, "files_scanned": 0, "root": target}

        with mock.patch.object(scan_stream, "scan_path", slow_scan_path):
            with _Server() as s:
                _, body = s.request("POST", "/api/scans",
                                    headers={"Content-Type": "application/json"},
                                    body=json.dumps({"sample": "php_native"}))
                token = json.loads(body)["scan_id"]
                self.assertEqual(common._active["scan"], 1)
                sk = self._raw_stream_until(s.port, f"/api/scans/{token}/events",
                                            b"event: scan_step")
                self.assertIsNotNone(sk, "no scan_step streamed")
                sk.close()                               # client disconnects mid-stream
                self._wait_slot_zero("scan")

    def test_slot_freed_when_client_disconnects_at_branch_prompt(self):
        # The hardest case: a silent phase. A multi-branch local repo makes the scan
        # emit branch_prompt and then block waiting for a choice. A disconnect there
        # must still free the slot (the watcher wakes the branch wait).
        repo_dir = self._two_branch_repo()
        if repo_dir is None:
            self.skipTest("git not available")
        try:
            with _Server() as s:
                _, body = s.request("POST", "/api/scans",
                                    headers={"Content-Type": "application/json"},
                                    body=json.dumps({"path": repo_dir,
                                                     "branch_select": True}))
                token = json.loads(body)["scan_id"]
                sk = self._raw_stream_until(s.port, f"/api/scans/{token}/events",
                                            b"event: branch_prompt")
                self.assertIsNotNone(sk, "no branch_prompt streamed")
                sk.close()                               # disconnect while it waits
                self._wait_slot_zero("scan")
        finally:
            shutil.rmtree(repo_dir, ignore_errors=True)

    @staticmethod
    def _flag_within(event, timeout):
        return event.wait(timeout)

    @staticmethod
    def _two_branch_repo():
        d = tempfile.mkdtemp(prefix="sbvf_branchtest_")
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")
        def git(*args):
            return subprocess.run(["git", "-C", d, *args], env=env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            if subprocess.run(["git", "init", d], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL).returncode != 0:
                shutil.rmtree(d, ignore_errors=True)
                return None
            with open(os.path.join(d, "app.py"), "w") as fh:
                fh.write("import os\nos.system(input())\n")     # a finding to scan
            git("add", "-A")
            git("commit", "-m", "init")
            git("branch", "feature")
            return d
        except (OSError, FileNotFoundError):
            shutil.rmtree(d, ignore_errors=True)
            return None


class TestSingleBranchClone(unittest.TestCase):
    """Item F: the branch picker lists branches with ``git ls-remote`` (no content
    download), then shallow-clones only the chosen branch. These drive the server
    with ``list_remote_branches``/``clone_repo`` patched, so no network is touched."""

    @staticmethod
    def _open_stream(port, path):
        sk = socket.create_connection(("127.0.0.1", port), timeout=10)
        sk.sendall(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                   f"Accept: text/event-stream\r\n\r\n".encode())
        sk.settimeout(10)
        return sk

    @staticmethod
    def _drain_until(sk, buf, needles, timeout):
        end = time.time() + timeout
        while time.time() < end and not any(n in buf for n in needles):
            try:
                chunk = sk.recv(512)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
        return buf

    @staticmethod
    def _prepared_clone_dir():
        d = tempfile.mkdtemp(prefix="sbvf_fakeclone_")
        with open(os.path.join(d, "app.py"), "w") as fh:
            fh.write("import os\nos.system(input())\n")     # a finding to scan
        return d

    def test_remote_select_lists_then_clones_chosen(self):
        # The core ordering guarantee: no clone happens until the user has picked,
        # and then exactly the chosen branch is cloned (single-branch).
        from unittest import mock
        calls = {"branches": [], "cloned_before_pick": None}
        picked = threading.Event()

        def fake_list(url, timeout=60, abort=None):
            return (["main", "feature", "dev"], "main")

        def fake_clone(url, branch=None, abort=None, timeout=300):
            calls["branches"].append(branch)
            calls["cloned_before_pick"] = not picked.is_set()
            return self._prepared_clone_dir()

        with mock.patch.object(scan_stream, "list_remote_branches", fake_list), \
             mock.patch.object(scan_stream, "clone_repo", fake_clone):
            with _Server() as s:
                _, body = s.request("POST", "/api/scans",
                                    headers={"Content-Type": "application/json"},
                                    body=json.dumps({"path": "https://github.com/o/r",
                                                     "branch_select": True}))
                token = json.loads(body)["scan_id"]
                sk = self._open_stream(s.port, f"/api/scans/{token}/events")
                # Drain through the whole branch_prompt data line (ends with the
                # "current" field) so the JSON — token included — is fully buffered.
                buf = self._drain_until(sk, b"", [b'"current":'], 10)
                self.assertIn(b"event: branch_prompt", buf, "no branch_prompt streamed")
                self.assertEqual(calls["branches"], [], "cloned before the user picked")
                m = re.search(rb'data: (\{[^\n]*"token"[^\n]*\})', buf)
                self.assertIsNotNone(m, "no branch_prompt payload")
                ptoken = json.loads(m.group(1).decode())["token"]

                picked.set()
                st, _ = s.request("POST", "/api/scan/branch",
                                  headers={"Content-Type": "application/json"},
                                  body=json.dumps({"token": ptoken, "branch": "feature"}))
                self.assertEqual(st, 200)
                buf = self._drain_until(sk, buf, [b"event: scan_done",
                                                  b"event: scan_error"], 15)
                sk.close()
        self.assertIn(b"event: scan_done", buf, "scan did not finish cleanly")
        self.assertNotIn(b"event: scan_error", buf)
        self.assertEqual(calls["branches"], ["feature"],
                         "did not clone exactly the chosen branch")
        self.assertFalse(calls["cloned_before_pick"], "clone started before the pick")

    def test_remote_unknown_branch_errors_without_cloning(self):
        # A named branch that isn't in the repo's branch list is a clean error, and
        # no clone is attempted (so `--branch` can't silently check out a tag).
        from unittest import mock
        cloned = []
        with mock.patch.object(scan_stream, "list_remote_branches",
                               lambda url, timeout=60, abort=None: (["main", "dev"], "main")), \
             mock.patch.object(scan_stream, "clone_repo",
                               lambda *a, **k: cloned.append(k.get("branch")) or "x"):
            with _Server() as s:
                _, body = s.request("POST", "/api/scans",
                                    headers={"Content-Type": "application/json"},
                                    body=json.dumps({"path": "https://github.com/o/r",
                                                     "branch": "nope"}))
                token = json.loads(body)["scan_id"]
                sk = self._open_stream(s.port, f"/api/scans/{token}/events")
                buf = self._drain_until(sk, b"", [b"event: scan_error"], 10)
                sk.close()
        self.assertIn(b"event: scan_error", buf, "no scan_error for an unknown branch")
        self.assertIn(b"not found", buf)
        self.assertEqual(cloned, [], "attempted a clone for an unknown branch")

    def test_remote_prompt_disconnect_frees_slot_without_cloning(self):
        # Disconnecting while the remote branch picker is open (a silent phase, now
        # BEFORE any clone) frees the slot within ~5s and never starts a clone.
        from unittest import mock
        cloned = []
        with mock.patch.object(scan_stream, "list_remote_branches",
                               lambda url, timeout=60, abort=None: (["main", "feature", "dev"], "main")), \
             mock.patch.object(scan_stream, "clone_repo",
                               lambda *a, **k: cloned.append(1) or "x"):
            with _Server() as s:
                _, body = s.request("POST", "/api/scans",
                                    headers={"Content-Type": "application/json"},
                                    body=json.dumps({"path": "https://github.com/o/r",
                                                     "branch_select": True}))
                token = json.loads(body)["scan_id"]
                sk = self._open_stream(s.port, f"/api/scans/{token}/events")
                buf = self._drain_until(sk, b"", [b"event: branch_prompt"], 10)
                self.assertIn(b"event: branch_prompt", buf)
                sk.close()                               # disconnect at the picker
                end = time.time() + 6
                while common._active.get("scan", 0) != 0 and time.time() < end:
                    time.sleep(0.05)
                self.assertEqual(common._active.get("scan", 0), 0,
                                 "slot not freed after a disconnect at the remote prompt")
        self.assertEqual(cloned, [], "cloned despite a disconnect at the prompt")

    def test_list_remote_branches_aborts_promptly(self):
        # ls-remote is a new silent network phase; a pre-set abort must kill it and
        # raise within ~5s (so the slot frees) — mirrors the clone-abort test.
        from unittest import mock

        class _BlockingPopen:
            def __init__(self, *a, **k):
                self.pid = -1
                self.returncode = None
                self._killed = threading.Event()
            def poll(self):
                return -9 if self._killed.is_set() else None
            def communicate(self, timeout=None):
                if not self._killed.wait(timeout if timeout else 9999):
                    raise subprocess.TimeoutExpired("git", timeout)
                self.returncode = -9
                return ("", "")
            def kill(self):
                self._killed.set()

        abort = threading.Event()
        abort.set()
        t0 = time.time()
        with mock.patch.object(repo.subprocess, "Popen", side_effect=_BlockingPopen), \
             mock.patch.object(repo, "_kill_tree",
                               lambda p, own_session=False: p.kill()):
            with self.assertRaises(RuntimeError):
                repo.list_remote_branches("https://github.com/o/r", abort=abort)
        self.assertLess(time.time() - t0, 5.0, "aborted ls-remote did not return promptly")

    def test_slot_freed_when_client_disconnects_during_ls_remote(self):
        # Server-level: a client that disconnects while branches are being listed
        # (a silent network phase, before any clone) frees the slot and never clones.
        from unittest import mock
        cloned = []

        def blocking_list(url, timeout=60, abort=None):
            # Stand in for a slow ls-remote that honours the abort event.
            while abort is None or not abort.is_set():
                time.sleep(0.05)
            raise RuntimeError(f"listing branches of {url} was cancelled")

        with mock.patch.object(scan_stream, "list_remote_branches", blocking_list), \
             mock.patch.object(scan_stream, "clone_repo",
                               lambda *a, **k: cloned.append(1) or "x"):
            with _Server() as s:
                _, body = s.request("POST", "/api/scans",
                                    headers={"Content-Type": "application/json"},
                                    body=json.dumps({"path": "https://github.com/o/r",
                                                     "branch_select": True}))
                token = json.loads(body)["scan_id"]
                sk = self._open_stream(s.port, f"/api/scans/{token}/events")
                buf = self._drain_until(sk, b"", [b"Listing branches"], 10)
                self.assertIn(b"Listing branches", buf, "ls-remote step never streamed")
                sk.close()                               # disconnect during ls-remote
                end = time.time() + 6
                while common._active.get("scan", 0) != 0 and time.time() < end:
                    time.sleep(0.05)
                self.assertEqual(common._active.get("scan", 0), 0,
                                 "slot not freed after a disconnect during ls-remote")
        self.assertEqual(cloned, [], "cloned despite a disconnect during ls-remote")

    def test_kill_tree_group_kills_only_with_own_session(self):
        # The #138 POSIX fix: _kill_tree must group-kill only when the child has its
        # own session; otherwise (the CLI path) it shares the scanner's group and a
        # killpg would take the scanner down, so it must kill just the child.
        from unittest import mock

        class _Proc:
            pid = 4321
            def __init__(self): self.killed = False
            def kill(self): self.killed = True

        for own in (True, False):
            killpg_calls, getpgid_calls = [], []
            p = _Proc()
            # os.getpgid / os.killpg don't exist on Windows, so create them for the
            # patch (the real else-branch only ever runs on POSIX).
            with mock.patch.object(repo.os, "name", "posix"), \
                 mock.patch.object(repo.os, "getpgid",
                                   lambda pid: getpgid_calls.append(pid) or pid,
                                   create=True), \
                 mock.patch.object(repo.os, "killpg",
                                   lambda pg, sig: killpg_calls.append((pg, sig)),
                                   create=True):
                repo._kill_tree(p, own_session=own)
            if own:
                self.assertEqual(killpg_calls, [(4321, 9)], "own session must killpg")
                self.assertFalse(p.killed)
            else:
                self.assertEqual(killpg_calls, [], "shared group must NOT killpg")
                self.assertTrue(p.killed, "shared group must kill just the child")


class TestCredentialScrubbing(unittest.TestCase):
    def test_scrub_removes_userinfo_from_urls(self):
        dirty = "fatal: could not read from https://alice:ghp_secret@git.example/x.git"
        clean = repo.scrub_credentials(dirty)
        self.assertNotIn("ghp_secret", clean)
        self.assertNotIn("alice", clean)
        self.assertIn("https://***@git.example/x.git", clean)

    def test_scrub_leaves_plain_urls_untouched(self):
        self.assertEqual(repo.scrub_credentials("clone of https://github.com/o/r.git"),
                         "clone of https://github.com/o/r.git")

    def test_uses_credentials_follows_extra_hosts_env(self):
        os.environ["SBVF_EXTRA_GIT_HOSTS"] = "git.internal.test"
        try:
            self.assertTrue(repo.uses_credentials("https://git.internal.test/g/r"))
            self.assertFalse(repo.uses_credentials("https://github.com/o/r"))
        finally:
            os.environ.pop("SBVF_EXTRA_GIT_HOSTS", None)


class TestAuthDisabledByDefault(unittest.TestCase):
    """With SBVF_AUTH unset (the default), the server stays open and auth endpoints
    are inert — so the single-user behaviour is unchanged."""

    def test_auth_me_reports_disabled(self):
        with _Server() as s:
            status, body = s.request("GET", "/api/auth/me")
            self.assertEqual(status, 200)
            data = json.loads(body)
            self.assertFalse(data["auth_enabled"])
            self.assertFalse(data["authenticated"])

    def test_login_is_404_when_auth_off(self):
        with _Server() as s:
            status, _ = s.request("POST", "/api/auth/login",
                                  headers={"Content-Type": "application/json"},
                                  body='{"username":"a","password":"password123"}')
            self.assertEqual(status, 404)

    def test_protected_endpoints_not_gated_when_auth_off(self):
        # /api/scans must still respond (503 "history off" without a DB), NOT 401.
        with _Server() as s:
            status, _ = s.request("GET", "/api/scans")
            self.assertIn(status, (200, 503))


class TestRouting(unittest.TestCase):
    """Characterization of the full GET/POST/DELETE route map, with the DB off.

    These pin behaviour that the route-table refactor (reviewer 6.3) must preserve:
    the exact routes, the DB-off 503s, the pre-parse DB gate, and the 404 fallthroughs.
    No database is required (persistence stays disabled)."""

    def test_index_served(self):
        with _Server() as s:
            for path in ("/", "/index.html"):
                status, body = s.request("GET", path)
                self.assertEqual(status, 200, path)
                self.assertIn("<", body)                       # looks like HTML

    def test_db_endpoints_503_when_off(self):
        # Every persistence-backed GET answers 503 (not 404/500) with the DB off.
        with _Server() as s:
            for path in ("/api/scans", "/api/scans/1", "/api/scans/1/ai",
                         "/api/scans/1/export", "/api/activity", "/api/chat"):
                status, _ = s.request("GET", path)
                self.assertEqual(status, 503, path)

    def test_bad_scan_id_still_hits_db_gate_first(self):
        # The DB-off check runs before the id parse, so a non-numeric id is 503
        # (not 400) while persistence is disabled — pinned so the refactor keeps
        # the decorator ordering.
        with _Server() as s:
            status, _ = s.request("GET", "/api/scans/abc")
            self.assertEqual(status, 503)

    def test_delete_scan_503_when_off(self):
        with _Server() as s:
            status, _ = s.request("DELETE", "/api/scans/1")
            self.assertEqual(status, 503)

    def test_runs_events_malformed_is_404(self):
        with _Server() as s:
            status, _ = s.request("GET", "/api/runs/x/y")      # not <token>/events
            self.assertEqual(status, 404)

    def test_unknown_paths_are_404(self):
        with _Server() as s:
            self.assertEqual(s.request("GET", "/api/nope")[0], 404)
            self.assertEqual(s.request("DELETE", "/api/runs/1")[0], 404)
            status, _ = s.request("POST", "/api/nope",
                                  headers={"Content-Type": "application/json"},
                                  body="{}")
            self.assertEqual(status, 404)

    def test_ask_empty_question_is_400(self):
        with _Server() as s:
            status, _ = s.request("POST", "/api/ask",
                                  headers={"Content-Type": "application/json"},
                                  body=json.dumps({"question": "  "}))
            self.assertEqual(status, 400)

    def test_ask_with_question_is_503_when_db_off(self):
        with _Server() as s:
            status, body = s.request("POST", "/api/ask",
                                     headers={"Content-Type": "application/json"},
                                     body=json.dumps({"question": "what is vulnerable?"}))
            self.assertEqual(status, 503)
            self.assertIn("Q&A requires", json.loads(body)["message"])

    def test_pick_branch_unknown_token_is_404(self):
        with _Server() as s:
            status, _ = s.request("POST", "/api/scan/branch",
                                  headers={"Content-Type": "application/json"},
                                  body=json.dumps({"token": "nope", "branch": "main"}))
            self.assertEqual(status, 404)

    def test_run_agents_route_reaches_handler(self):
        # POST /api/scans/<id>/agents must dispatch to `_run_agents` with the id
        # captured from the path. Stub the handler so the route binding is tested
        # without the AI/SSE machinery (that behaviour has its own coverage).
        calls = []
        orig = server.UIHandler._run_agents

        def fake(self, raw_id):
            calls.append(raw_id)
            self._read_json_body()            # drain the body (Windows reset guard)
            self._json({"stub": True, "id": raw_id})

        server.UIHandler._run_agents = fake
        try:
            with _Server() as s:
                status, body = s.request(
                    "POST", "/api/scans/7/agents",
                    headers={"Content-Type": "application/json"},
                    body=json.dumps({}))
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(body)["id"], "7")
        finally:
            server.UIHandler._run_agents = orig
        self.assertEqual(calls, ["7"])


class TestAuthOnDispatch(unittest.TestCase):
    """With auth forced on and no session, every non-public route (including an
    unknown one) must answer 401 — while the public trio never does. Patches the
    auth layer so no database is needed."""

    def setUp(self):
        self._enabled = server.store.auth.auth_enabled
        self._get_user = server.store.repository.get_session_user
        server.store.auth.auth_enabled = lambda: True
        server.store.repository.get_session_user = lambda token: None

    def tearDown(self):
        server.store.auth.auth_enabled = self._enabled
        server.store.repository.get_session_user = self._get_user

    def test_public_routes_never_401(self):
        with _Server() as s:
            for path in ("/", "/index.html", "/api/auth/me", "/api/ai/status"):
                status, _ = s.request("GET", path)
                self.assertNotEqual(status, 401, path)

    def test_protected_routes_401(self):
        with _Server() as s:
            for path in ("/api/scans", "/api/scans/1", "/api/activity", "/api/chat"):
                status, _ = s.request("GET", path)
                self.assertEqual(status, 401, path)

    def test_unknown_protected_path_is_401_not_404(self):
        # The auth gate runs before the 404 fallthrough, so an unknown path leaks
        # nothing about what exists — it is 401 like any other protected route.
        with _Server() as s:
            self.assertEqual(s.request("GET", "/api/nope")[0], 401)

    def test_protected_post_is_401(self):
        with _Server() as s:
            status, _ = s.request("POST", "/api/scans",
                                  headers={"Content-Type": "application/json"},
                                  body=json.dumps({"sample": "php_native"}))
            self.assertEqual(status, 401)


class TestRunStreamSurfacesErrors(unittest.TestCase):
    """reviewer 6.3: the benchmark stream must not swallow a non-BrokenPipe error.
    Patching the run generator to raise must produce a `run_error` SSE frame."""

    def test_stream_emits_run_error_on_exception(self):
        def boom(*a, **k):
            raise RuntimeError("benchmark exploded")
        server.SPLITS["_test_empty"] = lambda: []
        orig = server.iter_runs
        server.iter_runs = boom
        try:
            with _Server() as s:
                _, body = s.request("POST", "/api/runs",
                                    headers={"Content-Type": "application/json"},
                                    body=json.dumps({"split": "_test_empty"}))
                token = json.loads(body)["run_id"]
                # Match the event header and stop there: the stream has no
                # Content-Length, so reading past the final frame would block for
                # an EOF that never comes (every SSE test here stops at its last
                # event). Seeing `run_error` at all is what proves the fix — on
                # the old code the exception propagated and no frame was sent.
                status, stream = s.stream(f"/api/runs/{token}/events",
                                          until="event: run_error")
                self.assertEqual(status, 200)
                self.assertIn("event: run_error", stream)
        finally:
            server.iter_runs = orig
            server.SPLITS.pop("_test_empty", None)


class TestRouteTableIntegrity(unittest.TestCase):
    """Every route's handler name must resolve to a real method, so a typo in the
    table fails here rather than at request time. Inert until the table exists."""

    def test_handler_names_resolve(self):
        routes = getattr(server, "_ROUTES", None) or getattr(server.UIHandler, "_ROUTES", None)
        if routes is None:
            self.skipTest("route table not introduced yet")
        for entry in routes:
            name = entry[2]
            self.assertTrue(hasattr(server.UIHandler, name),
                            f"route handler {name!r} is missing")


class TestExportRoute(unittest.TestCase):
    """GET /api/scans/<id>/export?format=... downloads a stored scan as
    JSON/SARIF/CSV/HTML (reviewer 7.9). Persistence is faked so the route runs
    without a real database."""

    FAKE = {
        "id": 5, "root": "/app", "frameworks": ["flask"], "files_scanned": 3,
        "counts": {}, "status": "done",
        "findings": [
            {"vuln": "xss", "file": "a.php", "line": 2,
             "code": "echo $_GET['q'];", "sink": "echo", "source": "$_GET",
             "severity": "high", "message": "reflected"},
            {"vuln": "sqli", "file": "b.py", "line": 9, "code": "q='SELECT '+x",
             "sink": "execute", "source": "request.args", "severity": "high"},
        ],
    }

    def setUp(self):
        self._orig_enabled = server.store.is_enabled
        self._orig_get = server.store.repository.get_scan
        server.store.is_enabled = lambda: True
        server.store.repository.get_scan = (
            lambda scan_id, **kw: dict(self.FAKE) if scan_id == 5 else None)

    def tearDown(self):
        server.store.is_enabled = self._orig_enabled
        server.store.repository.get_scan = self._orig_get

    def _get(self, path):
        """GET returning (status, headers dict, body text)."""
        conn = http.client.HTTPConnection("127.0.0.1", self._port, timeout=30)
        try:
            conn.request("GET", path)
            resp = conn.getresponse()
            return (resp.status, {k.lower(): v for k, v in resp.getheaders()},
                    resp.read().decode("utf-8", "replace"))
        finally:
            conn.close()

    def test_formats(self):
        with _Server() as s:
            self._port = s.port

            status, hdrs, body = self._get("/api/scans/5/export?format=csv")
            self.assertEqual(status, 200)
            self.assertIn("text/csv", hdrs["content-type"])
            self.assertIn('attachment; filename="sbvf-scan-5.csv"',
                          hdrs["content-disposition"])
            self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
            # BOM + header row with the OWASP columns
            self.assertIn("owasp_2025", body.splitlines()[0])

            status, hdrs, body = self._get("/api/scans/5/export?format=html")
            self.assertEqual(status, 200)
            self.assertIn("text/html", hdrs["content-type"])
            self.assertIn("<!DOCTYPE html>", body)
            self.assertIn("Content-Security-Policy", body)
            self.assertNotIn("<script>", body)          # code echoed as text only

            status, hdrs, body = self._get("/api/scans/5/export?format=sarif")
            self.assertEqual(status, 200)
            self.assertIn("sarif", hdrs["content-type"])
            self.assertEqual(json.loads(body)["version"], "2.1.0")

            # default format is json
            status, hdrs, body = self._get("/api/scans/5/export")
            self.assertEqual(status, 200)
            self.assertIn("application/json", hdrs["content-type"])
            self.assertEqual(json.loads(body)["id"], 5)

    def test_bad_format_is_400(self):
        with _Server() as s:
            self._port = s.port
            status, _, _ = self._get("/api/scans/5/export?format=xml")
            self.assertEqual(status, 400)

    def test_unknown_scan_is_404(self):
        with _Server() as s:
            self._port = s.port
            status, _, _ = self._get("/api/scans/9/export?format=csv")
            self.assertEqual(status, 404)


class TestBranchExportCleanup(unittest.TestCase):
    """A local-branch scan exports the chosen branch to a temp dir. If the client
    disconnects exactly on the "Exported branch ..." step, that export must still be
    deleted — so it is appended to the scan's cleanup list the instant it is created,
    before that step is streamed."""

    def test_export_tracked_before_start_step(self):
        from unittest import mock

        class _H(scan_stream.ScanStreamMixin):
            def _sse(self, event, data):
                raise BrokenPipeError("client gone on the export step")

            def _local_target_error(self, target):
                return None                      # accept the folder

        handler = _H()
        cleanup = []
        with mock.patch.object(scan_stream, "is_repo_url", lambda s: False), \
             mock.patch.object(scan_stream, "is_git_repo", lambda t: True), \
             mock.patch.object(scan_stream, "list_branches",
                               lambda d: (["main", "dev"], "main")), \
             mock.patch.object(scan_stream, "export_branch",
                               lambda d, b: "/tmp/sbvf-export-dev"):
            with self.assertRaises(BrokenPipeError):
                handler._resolve_local("/repo", want_select=False, want_branch="dev",
                                       gone=None, cleanup=cleanup)
        self.assertIn("/tmp/sbvf-export-dev", cleanup,
                      "the branch export must be tracked for cleanup before its "
                      "start step is streamed, so a disconnect there still deletes it")


if __name__ == "__main__":
    unittest.main(verbosity=2)
