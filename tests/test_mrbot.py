"""Tests for the MR/PR review bot (sbvf.sast.mrbot, mrbot_platforms, review_bot).

No network: a local HTTP server emulates the GitHub and GitLab REST APIs closely
enough to exercise payload shape, de-duplication across runs, pagination, rejected
anchors, read-only tokens and the CI gate. Tokens in these tests are plain
placeholders, never token-shaped strings.
"""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sbvf import review_bot                                       # noqa: E402
from sbvf.sast import mrbot                                       # noqa: E402
from sbvf.sast.sarif import finding_fingerprint                   # noqa: E402

TOKEN = "test-token"
VULN_PHP = ('<?php\n$id = $_GET["id"];\n'
            '$r = mysqli_query($c, "SELECT * FROM t WHERE id=" . $id);\n')


def _finding(vuln="sqli", file="a.php", line=3, severity="high", code="q($x)", **kw):
    f = {"vuln": vuln, "file": file, "line": line, "severity": severity, "code": code,
         "source": "$_GET", "sink": "mysqli_query", "title": "SQL Injection", "cwe": "CWE-89"}
    f.update(kw)
    return f


# ---------------------------------------------------------------------------
# Pure core
# ---------------------------------------------------------------------------
class TestMrBotCore(unittest.TestCase):
    def test_comment_carries_roundtrippable_fingerprint(self):
        f = _finding()
        body = mrbot.render_finding_comment(f)
        self.assertEqual(mrbot.FP_RE.findall(body), [finding_fingerprint(f)])
        self.assertIn("HIGH", body)
        self.assertIn("CWE-89", body)

    def test_code_fence_expands_around_backticks(self):
        f = _finding(code="echo ```evil```;")
        body = mrbot.render_finding_comment(f)
        self.assertIn("````", body)                       # fence longer than the content's run
        self.assertEqual(mrbot.FP_RE.findall(body), [finding_fingerprint(f)])

    def test_plan_splits_inline_and_summary_with_repo_prefix(self):
        on = _finding(file="a.php", line=3)
        off_line = _finding(file="a.php", line=99, code="other()")
        off_file = _finding(file="b.php", line=3, code="third()")
        plan = mrbot.plan_comments([on, off_line, off_file], {"a.php": {3}}, set(), prefix="svc/")
        self.assertEqual([(i["path"], i["line"]) for i in plan["inline"]], [("svc/a.php", 3)])
        self.assertEqual(len(plan["extra"]), 2)

    def test_plan_skips_already_commented_and_in_run_duplicates(self):
        f = _finding()
        fp = finding_fingerprint(f)
        plan = mrbot.plan_comments([f], {"a.php": {3}}, {fp})
        self.assertEqual((plan["inline"], plan["already"]), ([], 1))
        twin = _finding(line=8)                           # same flow, different line
        plan = mrbot.plan_comments([f, twin], {"a.php": {3, 8}}, set())
        self.assertEqual(len(plan["inline"]), 1)          # identical fingerprint: commented once
        self.assertEqual(plan["already"], 1)

    def test_plan_caps_inline_and_overflows_to_summary(self):
        fs = [_finding(line=i, code=f"q{i}()") for i in range(1, 5)]
        plan = mrbot.plan_comments(fs, {"a.php": {1, 2, 3, 4}}, set(), max_inline=2)
        self.assertEqual((len(plan["inline"]), len(plan["extra"])), (2, 2))

    def test_plan_gives_inline_slots_to_first_party_before_third_party(self):
        # Two third-party library findings come first in the list, then two
        # first-party ones. With only 2 inline slots, the first-party findings
        # must claim them — the library findings overflow to the summary.
        lib = [_finding(file="vendor/lib/x.php", line=i, code=f"l{i}()") for i in (1, 2)]
        own = [_finding(file="app/ctrl.php", line=i, code=f"o{i}()") for i in (3, 4)]
        changed = {"vendor/lib/x.php": {1, 2}, "app/ctrl.php": {3, 4}}
        vendored = {"vendor/lib/x.php": "third-party library: vendor/lib"}
        plan = mrbot.plan_comments(lib + own, changed, set(), max_inline=2,
                                   vendored=vendored)
        inline_files = {c["finding"]["file"] for c in plan["inline"]}
        self.assertEqual(inline_files, {"app/ctrl.php"})         # first-party won the slots
        self.assertEqual({f["file"] for f in plan["extra"]}, {"vendor/lib/x.php"})

    def test_exit_code_thresholds(self):
        high, low = [_finding(severity="high")], [_finding(severity="low")]
        self.assertEqual([mrbot.exit_code(high, x) for x in ("none", "low", "medium", "high", "critical")],
                         [0, 1, 1, 1, 0])
        self.assertEqual(mrbot.exit_code(low, "high"), 0)
        self.assertEqual(mrbot.exit_code(low, "low"), 1)
        self.assertEqual(mrbot.exit_code([], "low"), 0)

    def test_summary_marker_counts_and_table(self):
        fs = [_finding(), _finding(severity="medium", line=9, code="z()")]
        s = mrbot.render_summary(fs, fs[1:], posted=1, already=0)
        self.assertIn(mrbot.SUMMARY_MARK, s)
        self.assertIn("2 new finding(s)", s)
        self.assertIn("a.php:9", s)
        self.assertIn("No new findings", mrbot.render_summary([], [], 0, 0))

    def test_connection_failure_is_an_api_error_not_a_crash(self):
        # nothing listens on port 1: must surface as ApiError(0), the warn-and-continue path
        with self.assertRaises(mrbot.ApiError) as cm:
            mrbot.http_json("GET", "http://127.0.0.1:1/x", {"Authorization": f"Bearer {TOKEN}"},
                            timeout=3)
        self.assertEqual(cm.exception.status, 0)
        self.assertNotIn(TOKEN, str(cm.exception))

    def test_redirect_is_refused_and_token_not_in_error(self):
        class Redirect(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:1/elsewhere")
                self.end_headers()
        srv = ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with self.assertRaises(mrbot.ApiError) as cm:
                mrbot.http_json("GET", f"http://127.0.0.1:{srv.server_address[1]}/x",
                                {"Authorization": f"Bearer {TOKEN}"})
            self.assertEqual(cm.exception.status, 302)
            self.assertNotIn(TOKEN, str(cm.exception))
        finally:
            srv.shutdown()
            srv.server_close()


# ---------------------------------------------------------------------------
# --min-confidence: route below-threshold findings to the summary, show confidence
# ---------------------------------------------------------------------------
class TestMinConfidence(unittest.TestCase):
    def test_comment_shows_confidence_label(self):
        # a taint flow (no rule) -> likely; a pattern rule -> possible
        self.assertIn("likely confidence", mrbot.render_finding_comment(_finding()))
        self.assertIn("possible confidence",
                      mrbot.render_finding_comment(_finding(rule="php.eval")))

    def test_below_threshold_routes_to_summary_not_inline(self):
        taint = _finding(file="a.php", line=3, code="q1()")            # likely
        rule = _finding(file="a.php", line=4, code="q2()", rule="php.x")  # possible
        plan = mrbot.plan_comments([taint, rule], {"a.php": {3, 4}}, set(),
                                   min_confidence="likely")
        self.assertEqual([i["finding"]["code"] for i in plan["inline"]], ["q1()"])
        self.assertEqual([f["code"] for f in plan["extra"]], ["q2()"])
        self.assertEqual(plan["below_threshold"], 1)

    def test_below_threshold_does_not_consume_an_inline_slot(self):
        # a 'possible' critical listed first must NOT take the single slot at min=likely;
        # the 'likely' low gets it even though its severity is lower.
        crit = _finding(severity="critical", line=3, code="c()", rule="php.x")   # possible
        low = _finding(severity="low", line=4, code="d()")                       # likely
        plan = mrbot.plan_comments([crit, low], {"a.php": {3, 4}}, set(),
                                   max_inline=1, min_confidence="likely")
        self.assertEqual([i["finding"]["code"] for i in plan["inline"]], ["d()"])
        self.assertEqual([f["code"] for f in plan["extra"]], ["c()"])

    def test_below_threshold_already_commented_counts_as_already(self):
        rule = _finding(rule="php.x")                                  # possible
        fp = finding_fingerprint(rule)
        plan = mrbot.plan_comments([rule], {"a.php": {3}}, {fp}, min_confidence="likely")
        self.assertEqual((plan["inline"], plan["extra"], plan["already"]), ([], [], 1))
        self.assertEqual(plan["below_threshold"], 0)                   # skipped before routing

    def test_confirmed_finding_is_proven_and_passes_every_threshold(self):
        confirmed = _finding(rule="php.x", dynamic={"confirmed": True})  # evidence wins -> proven
        for mc in ("possible", "likely", "proven"):
            plan = mrbot.plan_comments([confirmed], {"a.php": {3}}, set(), min_confidence=mc)
            self.assertEqual(len(plan["inline"]), 1, mc)
        self.assertIn("proven confidence", mrbot.render_finding_comment(confirmed))

    def test_same_fingerprint_twins_post_the_qualifying_one(self):
        # identical flow (same fingerprint) but different confidence: at min=likely the
        # qualifying 'likely' twin is commented, the 'possible' twin counts as already.
        likely = _finding(confidence="likely")
        possible = _finding(confidence="possible")
        self.assertEqual(finding_fingerprint(likely), finding_fingerprint(possible))
        plan = mrbot.plan_comments([possible, likely], {"a.php": {3}}, set(),
                                   min_confidence="likely")
        self.assertEqual(len(plan["inline"]), 1)
        self.assertEqual(plan["inline"][0]["finding"]["confidence"], "likely")
        self.assertEqual(plan["already"], 1)

    def test_summary_has_confidence_column_and_threshold_note(self):
        rule = _finding(rule="php.x")                                  # possible -> below likely
        plan = mrbot.plan_comments([rule], {"a.php": {3}}, set(), min_confidence="likely")
        s = mrbot.render_summary([rule], plan["extra"], posted=0, already=0,
                                 min_confidence="likely",
                                 below_threshold=plan["below_threshold"])
        self.assertIn("| Severity | Confidence | Location | Issue |", s)
        self.assertIn("| possible ", s)
        self.assertIn("below the `likely` confidence threshold", s)

    def test_default_possible_keeps_routing_and_adds_no_note(self):
        taint = _finding(line=3, code="q1()")
        rule = _finding(line=99, code="q2()", rule="php.x")            # off a changed line
        plan = mrbot.plan_comments([taint, rule], {"a.php": {3}}, set())  # default: possible
        self.assertEqual(len(plan["inline"]), 1)                       # taint inline
        self.assertEqual(plan["below_threshold"], 0)                   # nothing below 'possible'
        s = mrbot.render_summary([taint, rule], plan["extra"], posted=1, already=0)
        self.assertNotIn("confidence threshold", s)


# ---------------------------------------------------------------------------
# Fake GitHub + GitLab API
# ---------------------------------------------------------------------------
class _Fake(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    # -- helpers
    @property
    def st(self):
        return self.server.state

    def _body(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        return json.loads(self.rfile.read(n) or b"{}") if n else {}

    def _send(self, code, obj=None, headers=None):
        raw = json.dumps(obj).encode() if obj is not None else b""
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _page(self, items):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        page, size = int(q.get("page", ["1"])[0]), self.st["page_size"]
        return items[(page - 1) * size: page * size], page, page * size < len(items)

    def _auth_ok(self):
        self.st["requests"].append((self.command, self.path))
        got = self.headers.get("Authorization") or self.headers.get("PRIVATE-TOKEN") or ""
        self.st["auth_seen"].append(got)
        if self.st.get("forbid") and self.command != "GET":
            self._body()        # drain first: replying before reading resets the connection
            self._send(403, {"message": "Resource not accessible by integration"})
            return False
        return True

    def _valid(self, path, line):
        return (not self.st["strict"]) or (path, line) in self.st["valid"]

    # -- dispatch
    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")

    def do_PATCH(self):
        self._route("PATCH")

    def do_PUT(self):
        self._route("PUT")

    def _route(self, method):
        if not self._auth_ok():
            return
        path = urllib.parse.urlparse(self.path).path
        port = self.server.server_address[1]
        st = self.st
        # ---- GitHub
        if path == "/repos/o/r/pulls/7/comments" and method == "GET":
            chunk, page, more = self._page(st["gh_inline"])
            link = (f'<http://127.0.0.1:{port}{path}?per_page=100&page={page + 1}>; rel="next"'
                    if more else "")
            return self._send(200, chunk, {"Link": link} if link else None)
        if path == "/repos/o/r/issues/7/comments" and method == "GET":
            chunk, page, more = self._page(st["gh_issue"])
            link = (f'<http://127.0.0.1:{port}{path}?per_page=100&page={page + 1}>; rel="next"'
                    if more else "")
            return self._send(200, chunk, {"Link": link} if link else None)
        if path == "/repos/o/r/pulls/7/reviews" and method == "POST":
            body = self._body()
            st["reviews"].append(body)
            if not all(self._valid(c["path"], c["line"]) for c in body["comments"]):
                return self._send(422, {"message": "Unprocessable: line not in diff"})
            for c in body["comments"]:
                st["gh_inline"].append({"id": len(st["gh_inline"]) + 100, **c})
            return self._send(200, {"id": 1})
        if path == "/repos/o/r/pulls/7/comments" and method == "POST":
            body = self._body()
            if not self._valid(body["path"], body["line"]):
                return self._send(422, {"message": "Unprocessable: line not in diff"})
            st["gh_inline"].append({"id": len(st["gh_inline"]) + 100, **body})
            return self._send(201, {"id": 2})
        if path == "/repos/o/r/issues/7/comments" and method == "POST":
            c = {"id": 500 + len(st["gh_issue"]), **self._body()}
            st["gh_issue"].append(c)
            return self._send(201, c)
        m = re.match(r"/repos/o/r/issues/comments/(\d+)$", path)
        if m and method == "PATCH":
            for c in st["gh_issue"]:
                if c["id"] == int(m.group(1)):
                    c["body"] = self._body()["body"]
            return self._send(200, {})
        # ---- GitLab
        mr = "/api/v4/projects/5/merge_requests/3"
        if path == mr and method == "GET":
            return self._send(200, {"diff_refs": {"base_sha": "b", "start_sha": "s", "head_sha": "h"}})
        if path == mr + "/discussions" and method == "GET":
            chunk, page, more = self._page(st["gl_disc"])
            return self._send(200, chunk, {"X-Next-Page": str(page + 1) if more else ""})
        if path == mr + "/discussions" and method == "POST":
            body = self._body()
            pos = body["position"]
            if not self._valid(pos["new_path"], pos["new_line"]):
                return self._send(400, {"message": "line_code can't be blank"})
            st["gl_posted"].append(body)
            st["gl_disc"].append({"id": f"d{len(st['gl_disc'])}",
                                  "notes": [{"id": 700 + len(st["gl_disc"]), "body": body["body"]}]})
            return self._send(201, {})
        if path == mr + "/notes" and method == "POST":
            n = {"id": 900 + len(st["gl_disc"]), "body": self._body()["body"]}
            st["gl_disc"].append({"id": f"d{len(st['gl_disc'])}", "notes": [n]})
            return self._send(201, n)
        m = re.match(re.escape(mr) + r"/notes/(\d+)$", path)
        if m and method == "PUT":
            for d in st["gl_disc"]:
                for n in d["notes"]:
                    if n["id"] == int(m.group(1)):
                        n["body"] = self._body()["body"]
            return self._send(200, {})
        self._send(404, {"message": f"no route {method} {path}"})


class _Harness(unittest.TestCase):
    """A temp git repo with a base commit and a change commit adding a SQLi, plus the
    fake API server."""

    subdir = ""

    def setUp(self):
        if not shutil.which("git"):
            self.skipTest("git not available")
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), _Fake)
        self.srv.state = {"gh_inline": [], "gh_issue": [], "gl_disc": [], "gl_posted": [],
                          "reviews": [], "requests": [], "auth_seen": [], "page_size": 100,
                          "strict": False, "valid": set(), "forbid": False}
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.port = self.srv.server_address[1]
        self.tmp = tempfile.mkdtemp()
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(os.path.join(self.repo, self.subdir) if self.subdir else self.repo)
        self.root = os.path.join(self.repo, self.subdir) if self.subdir else self.repo
        self._git("init", "-q")
        self._git("config", "user.email", "t@t.t")
        self._git("config", "user.name", "t")
        with open(os.path.join(self.root, "ok.php"), "w") as fh:
            fh.write("<?php\n$x = 1;\n")
        self._git("add", "-A")
        self._git("commit", "-q", "-m", "base")
        self.base = self._git("rev-parse", "HEAD").strip()
        with open(os.path.join(self.root, "vuln.php"), "w") as fh:
            fh.write(VULN_PHP)
        self._git("add", "-A")
        self._git("commit", "-q", "-m", "change")
        event = os.path.join(self.tmp, "event.json")
        with open(event, "w") as fh:
            json.dump({"pull_request": {"number": 7, "head": {"sha": "abc123"},
                                        "base": {"sha": self.base}}}, fh)
        self.st = self.srv.state
        self.base_env = {k: v for k, v in os.environ.items()
                         if not k.startswith(("GITHUB_", "GITLAB_", "CI", "SBVF_"))
                         and k.lower() not in ("http_proxy", "https_proxy", "all_proxy")}
        self.base_env["NO_PROXY"] = "127.0.0.1,localhost"
        self.gh_env = dict(self.base_env, GITHUB_REPOSITORY="o/r", GITHUB_EVENT_PATH=event,
                           GITHUB_API_URL=f"http://127.0.0.1:{self.port}", SBVF_GITHUB_TOKEN=TOKEN)
        self.gl_env = dict(self.base_env, CI_API_V4_URL=f"http://127.0.0.1:{self.port}/api/v4",
                           CI_PROJECT_ID="5", CI_MERGE_REQUEST_IID="3",
                           CI_MERGE_REQUEST_DIFF_BASE_SHA=self.base, SBVF_GITLAB_TOKEN=TOKEN)

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _git(self, *a):
        return subprocess.run(["git", "-C", self.repo, *a], check=True,
                              capture_output=True, text=True).stdout

    def run_bot(self, env, *args):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = review_bot.main([self.root, *args])
        self.last_out, self.last_err = out.getvalue(), err.getvalue()
        return code


class TestGitHubFlow(_Harness):
    def setUp(self):
        super().setUp()
        self.st["valid"] = {("vuln.php", 3)}

    def run_gh(self, *args):
        return self.run_bot(self.gh_env, "--platform", "github", *args)

    def test_first_run_posts_inline_and_summary(self):
        self.assertEqual(self.run_gh(), 0)
        self.assertEqual(len(self.st["gh_inline"]), 1)
        c = self.st["gh_inline"][0]
        self.assertEqual((c["path"], c["line"], c["side"]), ("vuln.php", 3, "RIGHT"))
        self.assertTrue(mrbot.FP_RE.search(c["body"]))
        self.assertEqual(self.st["reviews"][0]["commit_id"], "abc123")
        self.assertEqual(len(self.st["gh_issue"]), 1)
        self.assertIn(mrbot.SUMMARY_MARK, self.st["gh_issue"][0]["body"])
        self.assertTrue(all(a == f"Bearer {TOKEN}" for a in self.st["auth_seen"]))

    def test_token_never_printed(self):
        self.run_gh()
        self.assertNotIn(TOKEN, self.last_out + self.last_err)

    def test_second_run_is_idempotent_and_edits_summary(self):
        self.run_gh()
        self.run_gh()
        self.assertEqual(len(self.st["gh_inline"]), 1)          # not re-posted
        self.assertEqual(len(self.st["gh_issue"]), 1)           # edited, not duplicated
        self.assertTrue(any(m == "PATCH" for m, _ in self.st["requests"]))
        self.assertEqual(len(self.st["reviews"]), 1)

    def test_pagination_is_followed_when_deduplicating(self):
        self.run_gh()
        self.st["gh_inline"][:0] = [{"id": i, "body": "filler"} for i in range(3)]
        self.st["page_size"] = 1                                 # our comment is on page 4
        self.run_gh()
        self.assertEqual(len(self.st["reviews"]), 1)             # still only the first review

    def test_anchor_outside_diff_falls_back_to_summary(self):
        self.st["strict"], self.st["valid"] = True, set()        # platform rejects every anchor
        self.assertEqual(self.run_gh(), 0)
        self.assertEqual(self.st["gh_inline"], [])
        self.assertIn("vuln.php:3", self.st["gh_issue"][0]["body"])

    def test_fail_on_gate(self):
        self.assertEqual(self.run_gh("--fail-on", "high"), 1)
        self.assertEqual(self.run_gh("--fail-on", "critical"), 0)

    def test_min_confidence_routes_to_summary_but_gate_still_fires(self):
        # the SQLi is a traced flow (likely); at --min-confidence proven it is below
        # threshold, so nothing is commented inline, it is listed in the summary, and
        # --fail-on high still exits 1 because the gate sees every finding.
        self.assertEqual(self.run_gh("--fail-on", "high", "--min-confidence", "proven"), 1)
        self.assertEqual(self.st["gh_inline"], [])                       # no inline comment
        self.assertEqual(self.st["reviews"], [])
        body = self.st["gh_issue"][0]["body"]
        self.assertIn("vuln.php:3", body)                                # listed in the summary
        self.assertIn("below the `proven` confidence threshold", body)

    def test_readonly_token_warns_but_does_not_fail(self):
        self.st["forbid"] = True                                 # e.g. a fork pull request
        self.assertEqual(self.run_gh(), 0)
        self.assertIn("could not post", self.last_err)
        self.assertIn("SQL Injection", self.last_out + self.last_err)   # findings still shown
        self.assertEqual(self.run_gh("--require-post"), 3)

    def test_missing_token_is_a_config_error(self):
        env = {k: v for k, v in self.gh_env.items() if k != "SBVF_GITHUB_TOKEN"}
        self.assertEqual(self.run_bot(env, "--platform", "github"), 2)
        self.assertIn("token", self.last_err)

    def test_dry_run_posts_nothing_and_needs_no_token(self):
        env = {k: v for k, v in self.gh_env.items() if k != "SBVF_GITHUB_TOKEN"}
        self.assertEqual(self.run_bot(env, "--platform", "github", "--dry-run"), 0)
        self.assertEqual(self.st["requests"], [])
        self.assertIn('"inline"', self.last_out)


class TestGitHubMinConfidenceE2E(_Harness):
    """A changed file adds both a traced SQLi (likely) and an md5() weak-hash
    (a pattern rule -> possible). At --min-confidence likely the SQLi is commented
    inline and the weak-hash is routed to the summary, through the real CLI."""

    def setUp(self):
        super().setUp()
        with open(os.path.join(self.root, "crypto.php"), "w") as fh:
            fh.write("<?php\n$h = md5($x);\n")           # weak_crypto, rule -> possible
        self._git("add", "-A")
        self._git("commit", "-q", "-m", "crypto")
        self.st["valid"] = {("vuln.php", 3), ("crypto.php", 2)}

    def test_likely_comments_flow_inline_and_routes_rule_to_summary(self):
        code = self.run_bot(self.gh_env, "--platform", "github", "--min-confidence", "likely")
        self.assertEqual(code, 0)
        inline_paths = [c["path"] for c in self.st["gh_inline"]]
        self.assertEqual(inline_paths, ["vuln.php"])          # the SQLi (likely) only
        body = self.st["gh_issue"][0]["body"]
        self.assertIn("crypto.php:2", body)                   # the md5 (possible) listed
        self.assertIn("| possible ", body)
        self.assertIn("below the `likely` confidence threshold", body)


class TestGitHubSubdir(_Harness):
    subdir = "svc"

    def test_inline_path_is_repo_relative_for_a_subdirectory_scan(self):
        self.st["valid"] = {("svc/vuln.php", 3)}
        self.assertEqual(self.run_bot(self.gh_env, "--platform", "github"), 0)
        self.assertEqual([c["path"] for c in self.st["gh_inline"]], ["svc/vuln.php"])


class TestGitLabFlow(_Harness):
    def setUp(self):
        super().setUp()
        self.st["valid"] = {("vuln.php", 3)}

    def run_gl(self, *args):
        return self.run_bot(self.gl_env, "--platform", "gitlab", *args)

    def test_first_run_posts_discussion_with_position_and_summary(self):
        self.assertEqual(self.run_gl(), 0)
        self.assertEqual(len(self.st["gl_posted"]), 1)
        pos = self.st["gl_posted"][0]["position"]
        self.assertEqual((pos["position_type"], pos["new_path"], pos["new_line"]),
                         ("text", "vuln.php", 3))
        self.assertEqual((pos["base_sha"], pos["start_sha"], pos["head_sha"]), ("b", "s", "h"))
        bodies = [n["body"] for d in self.st["gl_disc"] for n in d["notes"]]
        self.assertTrue(any(mrbot.SUMMARY_MARK in b for b in bodies))
        self.assertTrue(all(a == TOKEN for a in self.st["auth_seen"]))
        self.assertNotIn(TOKEN, self.last_out + self.last_err)

    def test_second_run_is_idempotent_and_updates_summary(self):
        self.run_gl()
        self.run_gl()
        self.assertEqual(len(self.st["gl_posted"]), 1)
        self.assertEqual(len(self.st["gl_disc"]), 2)            # one finding + one summary note
        self.assertTrue(any(m == "PUT" for m, _ in self.st["requests"]))

    def test_pagination_is_followed_when_deduplicating(self):
        self.run_gl()
        self.st["gl_disc"][:0] = [{"id": f"f{i}", "notes": [{"id": i, "body": "filler"}]}
                                  for i in range(3)]
        self.st["page_size"] = 1
        self.run_gl()
        self.assertEqual(len(self.st["gl_posted"]), 1)

    def test_rejected_line_falls_back_to_summary(self):
        self.st["strict"], self.st["valid"] = True, set()
        self.assertEqual(self.run_gl(), 0)
        self.assertEqual(self.st["gl_posted"], [])
        self.assertTrue(any("vuln.php:3" in n["body"] for d in self.st["gl_disc"] for n in d["notes"]))

    def test_job_token_fallback_warns(self):
        env = {k: v for k, v in self.gl_env.items() if k != "SBVF_GITLAB_TOKEN"}
        env["CI_JOB_TOKEN"] = TOKEN
        self.run_bot(env, "--platform", "gitlab")
        self.assertIn("CI_JOB_TOKEN", self.last_err)

    def test_not_a_merge_request_pipeline_is_a_config_error(self):
        env = {k: v for k, v in self.gl_env.items() if k != "CI_MERGE_REQUEST_IID"}
        self.assertEqual(self.run_bot(env, "--platform", "gitlab"), 2)


class TestCli(unittest.TestCase):
    def test_help_exits_zero(self):
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as cm:
            review_bot.main(["--help"])
        self.assertEqual(cm.exception.code, 0)

    def test_detect_platform(self):
        self.assertEqual(review_bot.detect_platform({"GITHUB_ACTIONS": "true"}), "github")
        self.assertEqual(review_bot.detect_platform({"GITLAB_CI": "true"}), "gitlab")
        self.assertIsNone(review_bot.detect_platform({}))


if __name__ == "__main__":
    unittest.main(verbosity=2)
