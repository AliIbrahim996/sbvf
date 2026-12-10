"""Unit and integration tests for SBVF.

Runnable with either pytest or plain `python -m tests.test_framework`.
The integration tests start the testbed in a background thread on a free port.
"""
import os
import random
import sys
import threading
import time
import unittest
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sbvf import fitness, stats                              # noqa: E402
from sbvf.individual import GRAMMARS, Individual, crossover  # noqa: E402
from sbvf.algorithms import ALGORITHMS                       # noqa: E402
from sbvf.oracles import Oracle, Target                      # noqa: E402
from sbvf.sast import (                                       # noqa: E402
    scan_path, derive_endpoints, extract_routes, confirm_findings, TargetUnreachable)
import testbed.app as app                                    # noqa: E402
import testbed.apps.authapp as authapp                        # noqa: E402

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestIndividual(unittest.TestCase):
    def test_render_within_grammar(self):
        rng = random.Random(0)
        for _ in range(50):
            ind = Individual.random("xss", rng)
            self.assertIsInstance(ind.render(), str)

    def test_crossover_preserves_length(self):
        rng = random.Random(1)
        a = Individual.random("sqli", rng)
        b = Individual.random("sqli", rng)
        c1, c2 = crossover(a, b, rng)
        self.assertEqual(len(c1.genome), len(a.genome))
        self.assertEqual(len(c2.genome), len(b.genome))

    def test_mutation_stays_in_bounds(self):
        rng = random.Random(2)
        ind = Individual.random("xss", rng)
        for _ in range(100):
            ind.mutate(rng, pm=1.0)
            self.assertTrue(0 <= ind.genome[1] < len(GRAMMARS["xss"]["core"]))


class TestFitness(unittest.TestCase):
    def test_xss_confirmed_on_raw_reflection(self):
        payload = "<script>alert(1)</script>"
        fit, conf = fitness.xss_fitness(payload, f"<p>{payload}</p>")
        self.assertEqual(fit, 1.0)
        self.assertTrue(conf)

    def test_xss_zero_when_escaped(self):
        fit, conf = fitness.xss_fitness("<script>alert(1)</script>",
                                        "<p>&lt;script&gt;</p>")
        self.assertFalse(conf)
        self.assertLess(fit, 1.0)

    def test_clickjacking_protected(self):
        fit, conf = fitness.clickjacking_fitness({"X-Frame-Options": "DENY"})
        self.assertEqual(fit, 0.0)
        self.assertFalse(conf)

    def test_clickjacking_vulnerable(self):
        fit, conf = fitness.clickjacking_fitness({})
        self.assertTrue(conf)

    def test_idor_confirmed_on_other_owner(self):
        fit, conf = fitness.idor_fitness("owner=u2 secret=x", 200, my_token="u1")
        self.assertEqual(fit, 1.0)
        self.assertTrue(conf)

    def test_idor_not_confirmed_on_own_record(self):
        fit, conf = fitness.idor_fitness("owner=u1 secret=x", 200, my_token="u1")
        self.assertFalse(conf)

    def test_idor_forbidden_is_dead_end(self):
        fit, conf = fitness.idor_fitness("forbidden", 403, my_token="u1")
        self.assertEqual(fit, 0.0)
        self.assertFalse(conf)

    def test_rbac_confirmed_on_admin_content(self):
        fit, conf = fitness.rbac_fitness("ADMIN_ONLY dashboard", 200)
        self.assertTrue(conf)

    def test_rbac_forbidden_not_confirmed(self):
        fit, conf = fitness.rbac_fitness("forbidden", 403)
        self.assertFalse(conf)

    def test_missing_auth_public_endpoint_confirmed(self):
        fit, conf = fitness.missing_auth_fitness("owner=u2 secret=x", 200)
        self.assertEqual(fit, 1.0)
        self.assertTrue(conf)

    def test_missing_auth_unauthorized_not_confirmed(self):
        for status in (401, 403):
            fit, conf = fitness.missing_auth_fitness("forbidden", status)
            self.assertEqual(fit, 0.0)
            self.assertFalse(conf)

    def test_missing_auth_login_redirect_not_confirmed(self):
        fit, conf = fitness.missing_auth_fitness("", 302)
        self.assertFalse(conf)

    def test_missing_auth_login_prompt_body_not_confirmed(self):
        # A 200 that is actually a login page, not the protected data.
        fit, conf = fitness.missing_auth_fitness("<p>login required</p>", 200)
        self.assertFalse(conf)

    def test_missing_auth_benign_200_not_confirmed(self):
        # Reachable with no auth but carries nothing sensitive -> not a finding.
        fit, conf = fitness.missing_auth_fitness("<p>home</p>", 200)
        self.assertFalse(conf)

    def test_missing_auth_sensitive_data_wins_over_nav_login_link(self):
        # Data served with no auth is public even if the page has a 'Sign in' nav link.
        body = "<nav><a href='/login'>Sign in</a></nav><p>owner=u2 secret=x</p>"
        fit, conf = fitness.missing_auth_fitness(body, 200)
        self.assertEqual(fit, 1.0)
        self.assertTrue(conf)


class TestStats(unittest.TestCase):
    def test_a12_symmetry(self):
        a, b = [5, 6, 7, 8], [1, 2, 3, 4]
        self.assertAlmostEqual(stats.vargha_delaney_a12(a, b), 1.0)
        self.assertAlmostEqual(stats.vargha_delaney_a12(b, a), 0.0)

    def test_identical_no_significance(self):
        a = [3, 3, 3, 3, 3]
        _, p = stats.mann_whitney_u(a, list(a))
        self.assertGreater(p, 0.05)


class TestIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), app.H)
        cls.port = cls.srv.server_address[1]
        cls.t = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.t.start()
        time.sleep(0.2)
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def test_target_rejects_remote(self):
        with self.assertRaises(ValueError):
            Target("http://example.com")

    def test_ga_finds_raw_xss(self):
        t = Target(self.base)
        o = Oracle(t, "/xss/reflect_raw", "q", "xss")
        res = ALGORITHMS["GA"](o, budget=200, seed=0)
        self.assertTrue(res.confirmed)
        # proof-of-exploit pack: the exchange that confirmed it, ready to replay
        from sbvf.proof import build_proof
        p = build_proof("xss", o.proof, param="q")
        self.assertEqual(p["status"], 200)
        self.assertIn("/xss/reflect_raw", p["curl"])
        self.assertIn(str(o.proof["payload"]), p["evidence"])
        self.assertRegex(p["timestamp"], r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z$")

    def test_sqli_proof_carries_the_baseline(self):
        o = Oracle(Target(self.base), "/sqli/error", "name", "sqli")
        self.assertTrue(ALGORITHMS["CS"](o, budget=200, seed=0).confirmed)
        from sbvf.proof import build_proof
        p = build_proof("sqli", o.proof, param="name")
        self.assertIn("baseline", p)
        self.assertIn("length", p)

    def test_proof_pins_the_first_confirmation_and_redacts_cookies(self):
        class _Ind:
            def __init__(self, text):
                self.text = text

            def render(self):
                return self.text
        o = Oracle(Target(self.base, cookies={"sess": "sess-placeholder"}),
                   "/xss/reflect_raw", "q", "xss")
        self.assertTrue(o.evaluate(_Ind("<script>alert(1)</script>"))[1])
        self.assertTrue(o.evaluate(_Ind("<img src=x onerror=alert(1)>"))[1])
        self.assertEqual(o.proof["payload"], "<script>alert(1)</script>")    # never overwritten
        self.assertIn("Cookie", o.proof["resp"].request["headers"])          # captured as sent
        from sbvf.proof import build_proof
        p = build_proof("xss", o.proof, param="q")
        self.assertNotIn("sess-placeholder", repr(p))
        self.assertIn("sess=<redacted>", p["curl"])

    def test_no_false_positive_on_safe_xss(self):
        t = Target(self.base)
        o = Oracle(t, "/xss/safe", "q", "xss")
        res = ALGORITHMS["GA"](o, budget=200, seed=0)
        self.assertFalse(res.confirmed)

    def test_sqli_error_detected(self):
        t = Target(self.base)
        o = Oracle(t, "/sqli/error", "name", "sqli")
        res = ALGORITHMS["CS"](o, budget=200, seed=0)
        self.assertTrue(res.confirmed)

    def test_sqli_safe_clean(self):
        t = Target(self.base)
        o = Oracle(t, "/sqli/safe", "name", "sqli")
        res = ALGORITHMS["RS"](o, budget=200, seed=0)
        self.assertFalse(res.confirmed)

    def test_clickjacking_vuln_vs_safe(self):
        t = Target(self.base)
        self.assertTrue(ALGORITHMS["RS"](
            Oracle(t, "/clickjacking/vuln", None, "clickjacking"), 10, 0).confirmed)
        self.assertFalse(ALGORITHMS["RS"](
            Oracle(t, "/clickjacking/safe", None, "clickjacking"), 10, 0).confirmed)


class TestAccessControl(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), authapp.H)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        time.sleep(0.2)
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def test_idor_vulnerable_detected(self):
        o = Oracle(Target(self.base), "/idor/account", "id", "idor")
        self.assertTrue(ALGORITHMS["GA"](o, 200, 0).confirmed)

    def test_idor_safe_clean(self):
        o = Oracle(Target(self.base), "/idor/account_safe", "id", "idor")
        self.assertFalse(ALGORITHMS["RS"](o, 200, 0).confirmed)

    def test_rbac_missing_check_detected(self):
        o = Oracle(Target(self.base), "/rbac/admin", None, "rbac")
        self.assertTrue(ALGORITHMS["RS"](o, 50, 0).confirmed)

    def test_rbac_tampering_detected(self):
        o = Oracle(Target(self.base), "/rbac/dashboard", None, "rbac")
        self.assertTrue(ALGORITHMS["GA"](o, 200, 0).confirmed)

    def test_rbac_safe_clean(self):
        o = Oracle(Target(self.base), "/rbac/admin_safe", None, "rbac")
        self.assertFalse(ALGORITHMS["CS"](o, 200, 0).confirmed)

    def test_missing_auth_public_endpoint_detected(self):
        # /idor/account never checks the token, so it serves a secret with no auth.
        o = Oracle(Target(self.base), "/idor/account", "id", "missing_auth")
        self.assertTrue(ALGORITHMS["GA"](o, 200, 0).confirmed)

    def test_missing_auth_owner_scoped_endpoint_clean(self):
        # /idor/account_safe requires ownership, so an anonymous caller gets 403.
        o = Oracle(Target(self.base), "/idor/account_safe", "id", "missing_auth")
        self.assertFalse(ALGORITHMS["RS"](o, 200, 0).confirmed)

    def test_missing_auth_login_required_endpoint_clean(self):
        # /rbac/admin returns 401 without a token -> not a public endpoint.
        o = Oracle(Target(self.base), "/rbac/admin", None, "missing_auth")
        self.assertFalse(ALGORITHMS["RS"](o, 50, 0).confirmed)

    def test_missing_auth_does_not_use_supplied_session(self):
        # Even with a valid session cookie, the public-endpoint probe drops it, so a
        # properly protected endpoint is not misreported as public.
        o = Oracle(Target(self.base, cookies={"token": "u1"}),
                   "/idor/account_safe", "id", "missing_auth")
        self.assertFalse(ALGORITHMS["RS"](o, 200, 0).confirmed)


class TestSastToDynamicBridge(unittest.TestCase):
    """The static->dynamic bridge turns an IDOR finding into search-ready endpoints."""

    SAMPLE = os.path.join(_ROOT, "testbed", "sast_samples", "idor_django")

    def test_idor_bridges_to_idor_and_missing_auth(self):
        res = scan_path(self.SAMPLE)
        routes = extract_routes(self.SAMPLE)
        eps, skipped = derive_endpoints(res["findings"], routes=routes)
        self.assertEqual(sorted({e.vuln for e in eps}), ["idor", "missing_auth"])
        for e in eps:                         # both drive the recovered path-segment route
            self.assertEqual(e.where, "path")
            self.assertIn("__SBVF__", e.path_template or "")
            self.assertEqual(e.param, "order_id")

    def test_non_http_class_stays_static_only(self):
        finding = {"vuln": "weak_crypto", "param": "", "method": "GET",
                   "framework": "python", "file": "x.py", "location": "x.py:1",
                   "function": ""}
        eps, skipped = derive_endpoints([finding])
        self.assertEqual(eps, [])
        self.assertEqual(len(skipped), 1)
        self.assertIn("not dynamically confirmable", skipped[0]["reason"])


import re                                                     # noqa: E402
from http.server import BaseHTTPRequestHandler                # noqa: E402


class _OrdersApp(BaseHTTPRequestHandler):
    """Serves /orders/<id>/ with no auth and no ownership check (public IDOR),
    matching the routes the idor_django SAST sample recovers."""
    ORDERS = {"1": ("u1", "s-alice"), "2": ("u2", "FLAG-bob")}

    def log_message(self, *a):
        pass

    def do_GET(self):
        m = re.match(r"/orders/(\w+)/?$", self.path.split("?")[0])
        body, code = b"<p>not found</p>", 404
        if m and m.group(1) in self.ORDERS:
            owner, secret = self.ORDERS[m.group(1)]
            body, code = f"<p>owner={owner} secret={secret}</p>".encode(), 200
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body)


class TestLiveConfirmation(unittest.TestCase):
    """The dashboard's live-confirm step: drive the search against a running app."""

    SAMPLE = os.path.join(_ROOT, "testbed", "sast_samples", "idor_django")

    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), _OrdersApp)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        time.sleep(0.2)
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def test_rejects_non_local_host(self):
        with self.assertRaises(ValueError):
            confirm_findings([], "http://example.com")

    def test_unreachable_target_raises(self):
        # Bind a port, free it, then point at it so the connection is refused.
        s = ThreadingHTTPServer(("127.0.0.1", 0), _OrdersApp)
        port = s.server_address[1]
        s.server_close()
        with self.assertRaises(TargetUnreachable):
            confirm_findings([], f"http://127.0.0.1:{port}")

    def test_idor_sample_confirmed_end_to_end(self):
        res = scan_path(self.SAMPLE)
        summary = confirm_findings(res["findings"], self.base,
                                   routes=extract_routes(self.SAMPLE))
        # One finding (the IDOR), confirmed by two probes (idor + missing_auth).
        self.assertEqual(summary["findings"], 1)
        self.assertEqual((summary["attempted"], summary["confirmed"]), (2, 2))
        f = next(x for x in res["findings"] if x["vuln"] == "idor")
        self.assertTrue(f["dynamic"]["confirmed"])
        self.assertEqual(f["confidence"], "proven")      # static "likely" -> reproduced live
        kinds = sorted({c["vuln"] for c in f["dynamic"]["checks"]})
        self.assertEqual(kinds, ["idor", "missing_auth"])
        # The id was enumerated in the URL path, reaching another owner's record.
        idor = next(c for c in f["dynamic"]["checks"] if c["vuln"] == "idor")
        self.assertEqual(idor["where"], "path")
        self.assertEqual(idor["payload"], "2")
        # every confirmed check carries a proof; the low-priv token is redacted
        for c in f["dynamic"]["checks"]:
            self.assertIn("proof", c)
            self.assertEqual(c["proof"]["status"], 200)
            self.assertIn("/orders/", c["proof"]["curl"])
        self.assertIn("owner=", idor["proof"]["evidence"])
        self.assertIn("token=<redacted>", idor["proof"]["curl"])

    def test_code_level_finding_gets_no_confirmation(self):
        # A weak-crypto finding has no HTTP signal, so confirmation leaves it alone.
        res = scan_path(os.path.join(_ROOT, "testbed", "sast_samples", "crypto_py"))
        confirm_findings(res["findings"], self.base)
        self.assertTrue(all("dynamic" not in f for f in res["findings"]))
        # ...so it never becomes "proven": a pattern rule stays "possible"
        self.assertTrue(all(f["confidence"] == "possible" for f in res["findings"]))


class TestProofPack(unittest.TestCase):
    """The proof builder (sbvf/proof.py): shell-safe, redacted, minimal."""

    HOSTILE = "x'; $(touch pwned) \"`id`\" @/etc/passwd"

    def _resp(self, request, body="", status=200, headers=None, elapsed=0.05):
        from sbvf.oracles import Resp
        return Resp(status, body, headers or {}, elapsed, request)

    def test_curl_round_trips_a_hostile_payload_exactly(self):
        import shlex
        import urllib.parse
        from sbvf.proof import curl_command
        for method, req in (
                ("GET", {"method": "GET", "headers": {}, "body": None,
                         "url": "http://127.0.0.1:1/q?" + urllib.parse.urlencode({"q": self.HOSTILE})}),
                ("POST", {"method": "POST", "url": "http://127.0.0.1:1/q", "headers": {},
                          "body": urllib.parse.urlencode({"q": self.HOSTILE})})):
            argv = shlex.split(curl_command(req, keep="q"))
            self.assertEqual(argv[:4], ["curl", "-i", "-X", method])
            if method == "GET":
                got = urllib.parse.parse_qs(urllib.parse.urlsplit(argv[-1]).query)["q"][0]
            else:
                self.assertIn("--data-raw", argv)        # never --data: '@' would read a file
                got = urllib.parse.parse_qs(argv[argv.index("--data-raw") + 1])["q"][0]
            self.assertEqual(got, self.HOSTILE)

    def test_credentials_are_redacted_but_names_and_payload_kept(self):
        from sbvf.proof import curl_command
        cmd = curl_command({"method": "GET", "body": None,
                            "url": "http://127.0.0.1:1/a?session_id=s-value&q=payload",
                            "headers": {"Cookie": "sid=sess-placeholder; theme=dark",
                                        "Authorization": "Bearer auth-placeholder"}}, keep="q")
        for secret in ("sess-placeholder", "auth-placeholder", "s-value"):
            self.assertNotIn(secret, cmd)
        self.assertIn("sid=<redacted>", cmd)
        self.assertIn("session_id=<redacted>", cmd)
        self.assertIn("q=payload", cmd)

    def test_injected_parameter_is_never_redacted(self):
        from sbvf.proof import redact_pairs
        self.assertEqual(redact_pairs("token=abc", keep="token"), "token=abc")
        self.assertEqual(redact_pairs("token=abc"), "token=<redacted>")

    def test_excerpt_is_capped_and_centred_on_the_payload(self):
        from sbvf.proof import excerpt
        self.assertEqual(excerpt("short", "x"), "short")
        body = "a" * 2000 + "PAYLOAD" + "b" * 2000
        ex = excerpt(body, "PAYLOAD", limit=100)
        self.assertIn("PAYLOAD", ex)
        self.assertTrue(ex.startswith("…") and ex.endswith("…"))
        self.assertLessEqual(len(ex), 102)
        self.assertEqual(len(excerpt("z" * 900, "absent", limit=100)), 101)

    def test_per_class_fields_and_timestamp(self):
        from datetime import datetime, timezone
        from sbvf.proof import build_proof
        req = {"method": "GET", "url": "http://127.0.0.1:1/r?next=evil", "headers": {}, "body": None}
        when = datetime(2026, 12, 10, 8, 0, 0, tzinfo=timezone.utc)
        redir = build_proof("open_redirect", {"resp": self._resp(req, status=302,
                            headers={"Location": "https://evil.example"}), "payload": "evil"}, now=when)
        self.assertEqual(redir["location"], "https://evil.example")
        self.assertEqual(redir["timestamp"], "2026-12-10T08:00:00Z")
        cmd = build_proof("command_injection", {"resp": self._resp(req, elapsed=3.2),
                          "payload": "x", "baseline": 0.01})
        self.assertEqual((cmd["elapsed_ms"], cmd["baseline_ms"]), (3200, 10))
        click = build_proof("clickjacking", {"resp": self._resp(req, body="<html>"), "payload": ""})
        self.assertIn("X-Frame-Options: absent", click["evidence"])

    def test_response_headers_are_not_stored(self):
        from sbvf.proof import build_proof
        req = {"method": "GET", "url": "http://127.0.0.1:1/", "headers": {}, "body": None}
        p = build_proof("xss", {"resp": self._resp(req, body="<p>x</p>",
                        headers={"Set-Cookie": "sid=sess-placeholder"}), "payload": "x"})
        self.assertNotIn("sess-placeholder", repr(p))


if __name__ == "__main__":
    unittest.main(verbosity=2)
