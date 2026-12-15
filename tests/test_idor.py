"""Tests for two-identity IDOR confirmation (sbvf/idorscan.py, reviewer 7.4).

A small in-process app with two accounts (alice, bob) and several object endpoints
exercises the three-response token differential and every negative control the
design must not trip over: a 403, an endpoint that ignores the id and returns the
caller's own data (the similarity trap), a public endpoint, a shared object, a
state-changing method, and identical credentials.

Runnable with pytest or `python -m tests.test_idor`.
"""
import os
import sys
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sbvf import idorscan                                   # noqa: E402
from sbvf.authscan import AuthSession, LoginRecipe          # noqa: E402
from sbvf.oracles import Target                             # noqa: E402

# object id -> (owner, secret). alice owns 1,2; bob owns 3,4.
_OBJECTS = {
    "1": ("alice", "ALPHA-RIVER-KITE"),
    "2": ("alice", "BRAVO-MOUNTAIN-FOX"),
    "3": ("bob", "CHARLIE-DESERT-OWL"),
    "4": ("bob", "DELTA-FOREST-HAWK"),
}
_CREDS = {"alice": "alice-pass-one", "bob": "bob-pass-two"}


def _render(obj_id):
    owner, secret = _OBJECTS[obj_id]
    return f"id={obj_id} owner={owner} secret={secret} balance={1000 + int(obj_id)}"


class _Handler(BaseHTTPRequestHandler):
    methods_seen = []            # class-level: every (method, path) the app received

    def log_message(self, *a):
        pass

    def _user(self):
        for part in (self.headers.get("Cookie", "") or "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == "sid":
                return value
        return None

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        type(self).methods_seen.append(("POST", self.path.split("?")[0]))
        length = int(self.headers.get("Content-Length", 0) or 0)
        form = urllib.parse.parse_qs(self.rfile.read(length).decode())
        user = form.get("username", [""])[0]
        pw = form.get("password", [""])[0]
        if _CREDS.get(user) == pw:
            data = b"ok"
            self.send_response(200)
            self.send_header("Set-Cookie", f"sid={user}; Path=/")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        else:
            self._send(401, "bad credentials")

    def do_DELETE(self):
        type(self).methods_seen.append(("DELETE", self.path.split("?")[0]))
        self._send(200, "deleted")

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        type(self).methods_seen.append(("GET", parsed.path))
        qs = urllib.parse.parse_qs(parsed.query)
        obj_id = qs.get("id", [""])[0]
        user = self._user()
        path = parsed.path

        if path == "/list":                     # a page A can harvest ids from
            if user is None:
                return self._send(401, "login required")
            owned = [i for i, (o, _) in _OBJECTS.items() if o == user]
            links = " ".join(f'<a href="/vuln?id={i}">obj {i}</a>' for i in owned)
            return self._send(200, f"<html>{links}</html>")

        if obj_id not in _OBJECTS:
            return self._send(404, "no such object")

        if path == "/vuln":                      # IDOR: serves any object to any user
            if user is None:
                return self._send(401, "login required")
            return self._send(200, _render(obj_id))
        if path == "/secure":                    # ownership enforced
            if user is None:
                return self._send(401, "login required")
            if _OBJECTS[obj_id][0] != user:
                return self._send(403, "forbidden")
            return self._send(200, _render(obj_id))
        if path == "/self":                      # ignores id, returns caller's own object
            if user is None:
                return self._send(401, "login required")
            own = next((i for i, (o, _) in _OBJECTS.items() if o == user), obj_id)
            return self._send(200, _render(own))
        if path == "/public":                    # no auth required at all
            return self._send(200, _render(obj_id))
        if path == "/shared":                    # same content for everyone
            return self._send(200, "id=shared owner=system secret=PUBLIC-NOTICE balance=0")
        return self._send(404, "unknown")


class _App:
    def __enter__(self):
        _Handler.methods_seen = []
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.port = self.srv.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        time.sleep(0.05)
        return self

    def __exit__(self, *a):
        self.srv.shutdown()
        self.srv.server_close()

    def session(self, user):
        recipe = LoginRecipe(path="/login",
                             credentials={"username": user, "password": _CREDS[user]},
                             kind="form")
        return AuthSession(self.base, recipe).login()

    def targets(self):
        a = Target(self.base, auth=self.session("alice"))
        b = Target(self.base, auth=self.session("bob"))
        anon = Target(self.base)
        return a, b, anon


class TestTokenDifferential(unittest.TestCase):
    def test_a_specific_tokens_isolated(self):
        a = "id=1 owner=alice secret=ALPHA balance=1001 city=paris"
        ctl = "id=3 owner=bob secret=CHARLIE balance=1003 city=paris"
        u = idorscan._tokens(a, drop=("1", "3")) - idorscan._tokens(ctl, drop=("1", "3"))
        self.assertIn("alice", u)
        self.assertIn("ALPHA", u)
        self.assertNotIn("paris", u)            # shared field excluded
        self.assertNotIn("owner", u)            # shared key excluded

    def test_json_leaf_values(self):
        toks = idorscan._tokens('{"owner": "alice", "n": 4200, "ok": true, "x": null}')
        self.assertIn("alice", toks)
        self.assertIn("4200", toks)
        self.assertNotIn("true", toks)          # booleans/null are not identifying
        # very short leaves (< 3 chars) are dropped as too weak to identify an object
        self.assertNotIn("42", idorscan._tokens('{"n": 42}'))


class TestCheckIdor(unittest.TestCase):
    def _spec(self, path):
        return idorscan.IdorSpec(path=path, param="id", method="GET", where="query")

    def test_confirmed_when_b_reads_as_object(self):
        with _App() as app:
            a, b, anon = app.targets()
            checks = idorscan.check_idor(self._spec("/vuln"), a, b, ["1", "2"],
                                         ids_b=["3"], target_anon=anon)
            statuses = {c.obj_id: c.status for c in checks}
            self.assertEqual(statuses.get("1"), "confirmed")
            self.assertEqual(statuses.get("2"), "confirmed")
            hit = next(c for c in checks if c.obj_id == "1")
            self.assertEqual(hit.proof["status"], 200)
            self.assertIn("alice", hit.proof["leaked_tokens"])

    def test_not_confirmed_on_403(self):
        with _App() as app:
            a, b, anon = app.targets()
            checks = idorscan.check_idor(self._spec("/secure"), a, b, ["1"],
                                         ids_b=["3"], target_anon=anon)
            self.assertNotEqual(checks[0].status, "confirmed")

    def test_similarity_trap_rejected(self):
        # /self ignores the id and returns the caller's OWN object, so B sees bob's
        # data at alice's url -- a whole-body similarity would wrongly confirm; the
        # token differential must not.
        with _App() as app:
            a, b, anon = app.targets()
            checks = idorscan.check_idor(self._spec("/self"), a, b, ["1"],
                                         ids_b=["3"], target_anon=anon)
            self.assertNotEqual(checks[0].status, "confirmed")

    def test_public_endpoint_not_reported_as_idor(self):
        with _App() as app:
            a, b, anon = app.targets()
            checks = idorscan.check_idor(self._spec("/public"), a, b, ["1"],
                                         ids_b=["3"], target_anon=anon)
            self.assertEqual(checks[0].status, "skipped")
            self.assertIn("anonymous", checks[0].reason)

    def test_shared_object_is_inconclusive(self):
        with _App() as app:
            a, b, anon = app.targets()
            checks = idorscan.check_idor(self._spec("/shared"), a, b, ["1"],
                                         ids_b=["3"], target_anon=anon)
            self.assertNotEqual(checks[0].status, "confirmed")

    def test_state_changing_method_skipped_and_never_sent(self):
        with _App() as app:
            a, b, anon = app.targets()
            spec = idorscan.IdorSpec(path="/del", param="id", method="DELETE",
                                     where="query")
            checks = idorscan.check_idor(spec, a, b, ["1"], ids_b=["3"],
                                         target_anon=anon)
            self.assertEqual(checks[0].status, "skipped")
            self.assertIn("state-changing", checks[0].reason)
            self.assertNotIn("DELETE", [m for m, _ in _Handler.methods_seen])

    def test_shared_id_dropped(self):
        # An id both accounts can see is not an IDOR; it is dropped before testing.
        with _App() as app:
            a, b, anon = app.targets()
            checks = idorscan.check_idor(self._spec("/vuln"), a, b, ["1", "3"],
                                         ids_b=["3"], target_anon=anon)
            self.assertNotIn("3", [c.obj_id for c in checks])


class TestHarvest(unittest.TestCase):
    def test_harvest_query_ids_from_listing(self):
        with _App() as app:
            a = Target(app.base, auth=app.session("alice"))
            spec = idorscan.IdorSpec(path="/vuln", param="id", method="GET",
                                     where="query")
            ids = idorscan.harvest_ids(a, spec, start_paths=("/list",))
            self.assertEqual(set(ids), {"1", "2"})      # only alice's own objects


class TestConfirmIdorAccounts(unittest.TestCase):
    def test_end_to_end_confirms_vuln_endpoint(self):
        with _App() as app:
            a, b, anon = app.targets()
            spec = idorscan.IdorSpec(path="/vuln", param="id", method="GET",
                                     where="query")
            results = idorscan.confirm_idor_accounts(
                [spec], a, b, target_anon=anon,
                ids={"a": ["1"], "b": ["3"]})
            self.assertEqual(len(results), 1)
            self.assertTrue(results[0]["checks"])


class TestConfirmFindingsGuards(unittest.TestCase):
    """Identity guards in confirm_findings' two-account path."""

    def test_same_credentials_rejected(self):
        from sbvf.sast.confirm import _sessions_differ
        with _App() as app:
            a1 = app.session("alice")
            a2 = app.session("alice")            # same creds
            self.assertIsNotNone(_sessions_differ(a1, a2))

    def test_distinct_accounts_pass(self):
        from sbvf.sast.confirm import _sessions_differ
        with _App() as app:
            self.assertIsNone(_sessions_differ(app.session("alice"),
                                               app.session("bob")))

    def test_cookies_plus_auth_b_rejected(self):
        from sbvf.sast import confirm
        with _App() as app:
            with self.assertRaises(ValueError):
                confirm.confirm_findings(
                    [], app.base, cookies={"x": "y"},
                    auth=app.session("alice"), auth_b=app.session("bob"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
