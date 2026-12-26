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



class _TemplateApp(BaseHTTPRequestHandler):
    """Tiny stand-ins for template-rendering endpoints (SSTI oracle tests).

    /render.php  evaluates {{ a*b }} in the input (Jinja-style SSTI, vulnerable)
    /dollar.php  evaluates ${a*b} only (a different engine, vulnerable)
    /echo.php    HTML-escapes and echoes the input (safe: reflection only)
    /static.php  echoes escaped input on a page that always shows the product
                 number (safe: the number is in the baseline too)
    /error.php   reports a template syntax error for {{ but never evaluates (safe)
    """

    def log_message(self, *a):
        pass

    def _out(self, text, code=200):
        body = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        import html as _html
        import urllib.parse as up
        u = up.urlparse(self.path)
        q = up.parse_qs(u.query).get("q", [""])[0]
        mul = lambda m: str(int(m.group(1)) * int(m.group(2)))   # noqa: E731
        if u.path == "/render.php":
            return self._out("<p>Hello " + re.sub(r"\{\{\s*(\d+)\*(\d+)\s*\}\}", mul, q) + "</p>")
        if u.path == "/dollar.php":
            return self._out("<p>" + re.sub(r"\$\{(\d+)\*(\d+)\}", mul, q) + "</p>")
        if u.path == "/echo.php":
            return self._out("<p>" + _html.escape(q) + "</p>")
        if u.path == "/static.php":
            return self._out("<p>order 9801547: " + _html.escape(q) + "</p>")
        if u.path == "/error.php":
            if "{{" in q:
                return self._out("<p>TemplateSyntaxError: unexpected end of template</p>", 500)
            return self._out("<p>" + _html.escape(q) + "</p>")
        return self._out("<p>not found</p>", 404)


class TestSSTIOracle(unittest.TestCase):
    """Live confirmation of server-side template injection (5.x)."""

    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), _TemplateApp)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        time.sleep(0.2)
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def _search(self, path, algo="GA", budget=120, seed=0):
        o = Oracle(Target(self.base), path, "q", "ssti")
        return o, ALGORITHMS[algo](o, budget=budget, seed=seed)

    def test_fitness_requires_the_product_not_in_baseline(self):
        from sbvf.oracles import Resp
        hit = Resp(200, "<p>9801547</p>", {}, 0.01)
        self.assertEqual(fitness.ssti_fitness("{{1337*7331}}", hit,
                                              Resp(200, "<p></p>", {}, 0.01)), (1.0, True))
        # the number was already on the page: not evidence of evaluation
        self.assertFalse(fitness.ssti_fitness("{{1337*7331}}", hit, hit)[1])
        # an echo of the expression is reflection, not evaluation
        echo = Resp(200, "<p>{{1337*7331}}</p>", {}, 0.01)
        self.assertEqual(fitness.ssti_fitness("{{1337*7331}}", echo, None), (0.3, False))

    def test_every_core_computes_the_same_product(self):
        self.assertEqual(str(1337 * 7331), fitness.SSTI_PRODUCT)
        for core in GRAMMARS["ssti"]["core"]:
            self.assertIn("1337*7331", core)
            self.assertNotIn(fitness.SSTI_PRODUCT, core)
            # arithmetic only: no object traversal or shell access in the payloads
            self.assertNotRegex(core, r"__|class|import|system|exec|popen|config")

    def test_baseline_grammars_are_untouched(self):
        # The baseline results are seeded searches over these exact lists; adding an
        # element to any of them would silently change every reported number.
        import hashlib
        import json
        from sbvf.individual import TRANSFORMS

        def fp(x):
            return hashlib.sha256(json.dumps(x).encode()).hexdigest()[:16]
        self.assertEqual({k: fp(GRAMMARS[k]) for k in
                          ("xss", "sqli", "clickjacking", "idor", "rbac")},
                         {"xss": "5f9fa7a6f9e3e0f0", "sqli": "f9c751286bcf0e8d",
                          "clickjacking": "c957ab7173c1c16b", "idor": "ecc459d7f4d7c966",
                          "rbac": "2e7c566a76b418e5"})
        self.assertEqual(fp(TRANSFORMS), "3ba83cff186e0f03")

    def test_jinja_style_endpoint_confirmed_with_proof(self):
        o, res = self._search("/render.php")
        self.assertTrue(res.confirmed)
        self.assertIn("1337*7331", res.best_payload)
        from sbvf.proof import build_proof
        p = build_proof("ssti", o.proof, param="q")
        self.assertEqual(p["expected"], "9801547")
        self.assertIn("9801547", p["evidence"])
        self.assertIn("/render.php", p["curl"])
        self.assertIn("length", p)
        self.assertIn("baseline", p)

    def test_other_engine_syntax_found_by_the_search(self):
        for algo in ("GA", "CS", "RS"):
            self.assertTrue(self._search("/dollar.php", algo, budget=200)[1].confirmed, algo)

    def test_safe_twins_are_not_confirmed(self):
        for path in ("/echo.php", "/static.php", "/error.php"):
            o, res = self._search(path, budget=150)
            self.assertFalse(res.confirmed, path)
            self.assertIsNone(o.proof, path)
        # a template error raises the gradient but never confirms
        self.assertEqual(self._search("/error.php", budget=150)[1].best_fitness, 0.6)

    def test_static_finding_proven_end_to_end(self):
        def finding(file):
            return {"vuln": "ssti", "method": "GET", "param": "q", "framework": "php-native",
                    "file": file, "line": 3, "location": f"{file}:3",
                    "confidence": "likely"}
        vuln, safe = finding("render.php"), finding("echo.php")
        summary = confirm_findings([vuln, safe], self.base, budget=120)
        self.assertEqual((summary["attempted"], summary["confirmed"]), (2, 1))
        self.assertEqual(vuln["confidence"], "proven")
        check = vuln["dynamic"]["checks"][0]
        self.assertEqual((check["vuln"], check["path"]), ("ssti", "/render.php"))
        self.assertEqual(check["proof"]["expected"], "9801547")
        self.assertNotIn("dynamic", safe)
        self.assertEqual(safe["confidence"], "likely")



class _HardeningApp(BaseHTTPRequestHandler):
    """Endpoints that fooled the pre-5.x oracles, plus real vulnerable controls.

    /login_redirect  ignores ?next= and always redirects to its own login page
    /static_alert    escapes the input, but the page always ships an alert script
    /echo_found      escapes and echoes the input after "found:" (no database)
    /mssql           SQL Server-style error when the input has a quote (vulnerable)
    /always_error    shows an SQLSTATE error on every request (not input-driven)
    """

    def log_message(self, *a):
        pass

    def _out(self, text, code=200, headers=None):
        body = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        import html as _html
        import urllib.parse as up
        u = up.urlparse(self.path)
        qs = up.parse_qs(u.query)
        q = qs.get("q", [""])[0]
        port = self.server.server_address[1]
        if u.path == "/login_redirect":
            return self._out("", 302, {"Location": f"http://127.0.0.1:{port}/login"})
        if u.path == "/allowlist_redirect":
            # Redirects only when the target *contains* an allow-listed URL, like
            # Juice Shop: bypassable with http://evil/?x=<allow-listed>. Also allows
            # same-site (so a {SELF} payload bypasses it).
            to = qs.get("to", [""])[0]
            if to and ("trusted.example" in to or f"127.0.0.1:{port}" in to):
                return self._out("", 302, {"Location": to})
            return self._out("<p>redirect blocked</p>")
        if u.path == "/blind_user":
            # Boolean-blind oracle that answers in words (DVWA-style): a row match
            # says "exists", otherwise "MISSING". Real sqlite, string-concatenated
            # query, so a tautology genuinely injects.
            import sqlite3
            db = sqlite3.connect(":memory:")
            db.execute("CREATE TABLE users(name TEXT)")
            db.execute("INSERT INTO users VALUES ('alice')")
            try:
                rows = db.execute(
                    "SELECT 1 FROM users WHERE name = '%s'" % q).fetchall()
            except Exception:
                rows = []
            db.close()
            msg = ("User ID exists in the database."
                   if rows else "User ID is MISSING from the database.")
            return self._out("<p>" + msg + "</p>")
        if u.path == "/static_alert":
            return self._out("<script>alert(1)</script><p>" + _html.escape(q) + "</p>")
        if u.path == "/echo_found":
            return self._out("<p>found: " + _html.escape(q) + "</p>")
        if u.path == "/mssql":
            if "'" in q:
                return self._out("<p>Unclosed quotation mark after the character string</p>", 500)
            return self._out("<p>no rows</p>")
        if u.path == "/slow":
            time.sleep(1.0)
            return self._out("<p>late</p>")
        if u.path == "/time_sqli":
            # Blind time-based point: the page never changes, but a payload carrying
            # a SLEEP/pg_sleep/WAITFOR primitive makes the "database" pause. Real
            # sleep so the search drives genuine timing over HTTP.
            import re as _re
            if _re.search(r"sleep\s*\(|pg_sleep\s*\(|waitfor\s+delay", q, _re.I):
                time.sleep(2.0)
            return self._out("<p>ok</p>")
        if u.path == "/always_error":
            return self._out("<p>SQLSTATE[HY000] maintenance</p><p>" + _html.escape(q) + "</p>")
        return self._out("<p>not found</p>", 404)


class _Fixed:
    def __init__(self, text):
        self.text = text

    def render(self):
        return self.text


class TestOracleHardening(unittest.TestCase):
    """5.x oracle hardening: fewer false confirmations, real bugs still found."""

    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), _HardeningApp)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.bank = ThreadingHTTPServer(("127.0.0.1", 0), app.H)
        threading.Thread(target=cls.bank.serve_forever, daemon=True).start()
        time.sleep(0.2)
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        cls.bank_base = f"http://127.0.0.1:{cls.bank.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        for s in (cls.srv, cls.bank):
            s.shutdown()
            s.server_close()

    def _search(self, base, path, param, vuln, strict, algo="GA", budget=120):
        o = Oracle(Target(base), path, param, vuln, strict=strict)
        return o, ALGORITHMS[algo](o, budget=budget, seed=0)

    # --- open redirect -------------------------------------------------------

    def test_redirect_must_go_to_the_payload_host(self):
        from sbvf.oracles import Resp

        def verdict(loc, payload="//example.com"):
            return fitness.open_redirect_fitness(payload, Resp(302, "", {"Location": loc}, 0.0))[1]
        self.assertTrue(verdict("//example.com"))
        self.assertTrue(verdict("https://www.example.com/x"))
        self.assertTrue(verdict("//eXaMpLe.cOm%2F", "//eXaMpLe.cOm%2F"))
        self.assertTrue(verdict("/\\example.com", "/\\example.com"))
        self.assertFalse(verdict("http://127.0.0.1:8080/login"))      # app's own login page
        self.assertFalse(verdict("/login"))                           # relative
        self.assertFalse(verdict("https://example.com.attacker.test/"))  # look-alike host

    def test_fixed_login_redirect_is_not_an_open_redirect(self):
        for algo in ("RS", "GA", "CS"):
            o, res = self._search(self.base, "/login_redirect", "next", "open_redirect",
                                  False, algo, budget=40)
            self.assertFalse(res.confirmed, algo)
            self.assertIsNone(o.proof, algo)

    # --- command injection timing ------------------------------------------

    def _cmdi_oracle(self, delays):
        """Oracle whose responses take the given times, in order (no network)."""
        from sbvf.oracles import Resp
        o = Oracle(Target(self.base), "/x", "host", "command_injection")
        seq = iter(delays)
        o._dispatch = lambda payload, follow_redirects=True: Resp(200, "ok", {}, next(seq))
        return o

    def test_one_slow_response_is_not_enough(self):
        # baseline fast, payload slow once (jitter), then the repeat is fast
        o = self._cmdi_oracle([0.05, 1.8, 0.05, 0.05])
        self.assertEqual(o.evaluate(_Fixed("; sleep 3")), (0.5, False))
        self.assertIsNone(o.proof)

    def test_reproducible_delay_is_confirmed(self):
        o = self._cmdi_oracle([0.05, 3.0, 3.0, 0.05])
        self.assertTrue(o.evaluate(_Fixed("; sleep 3"))[1])
        self.assertIsNotNone(o.proof)

    # --- time-based (blind) SQL injection ----------------------------------

    def test_sqli_time_fitness_needs_a_delay_primitive(self):
        from sbvf.oracles import Resp
        slow = Resp(200, "", {}, 3.2)
        # a payload that carries SLEEP and ran slow -> confirmed
        self.assertEqual(
            fitness.sqli_time_fitness("1' OR SLEEP(3)-- ", slow, 0.05), (1.0, True))
        # the same slow response, but no delay primitive -> jitter, never confirmed
        self.assertEqual(
            fitness.sqli_time_fitness("1' OR 1=1-- ", slow, 0.05), (0.0, False))
        # a delay primitive but a fast response -> not confirmed (small gradient)
        fit, ok = fitness.sqli_time_fitness("1' OR SLEEP(3)-- ", Resp(200, "", {}, 0.06), 0.05)
        self.assertFalse(ok)
        self.assertLess(fit, 0.6)

    def _time_oracle(self, delays):
        """sqli_time oracle whose responses take the given times, in order."""
        from sbvf.oracles import Resp
        o = Oracle(Target(self.base), "/x", "id", "sqli_time", strict=True)
        seq = iter(delays)
        o._dispatch = lambda payload, follow_redirects=True: Resp(200, "ok", {}, next(seq))
        return o

    def test_sqli_time_one_slow_response_is_not_enough(self):
        # baseline fast, payload slow once (jitter), repeat fast -> rejected
        o = self._time_oracle([0.05, 2.4, 0.05, 0.05])
        self.assertEqual(o.evaluate(_Fixed("1' OR SLEEP(3)-- ")), (0.5, False))
        self.assertIsNone(o.proof)

    def test_sqli_time_reproducible_delay_is_confirmed(self):
        o = self._time_oracle([0.05, 3.0, 3.0, 0.05])
        self.assertTrue(o.evaluate(_Fixed("1' OR SLEEP(3)-- "))[1])
        self.assertIsNotNone(o.proof)
        # the pinned baseline is the benign elapsed (a float) -> timing proof
        from sbvf.proof import build_proof
        p = build_proof("sqli_time", o.proof, param="id")
        self.assertIn("baseline_ms", p)
        self.assertIn("slower", p["why"])

    def test_sqli_time_confirmed_live_over_http(self):
        o, res = self._search(self.base, "/time_sqli", "q", "sqli_time", True,
                              algo="GA", budget=80)
        self.assertTrue(res.confirmed)
        self.assertRegex(res.best_payload.lower(), r"sleep\(|pg_sleep\(|waitfor delay")
        self.assertIsNotNone(o.proof)

    def test_sqli_time_is_strict_only_not_a_research_class(self):
        # The baseline experiments and the external runner must never drive it.
        from sbvf.sast.bridge import DYNAMIC_VULNS
        self.assertNotIn("sqli_time", DYNAMIC_VULNS)

    # --- XSS ---------------------------------------------------------------

    def test_alert_already_on_the_page_is_not_proof(self):
        # the research oracle accepts it (unchanged for the baseline) ...
        self.assertTrue(self._search(self.base, "/static_alert", "q", "xss", False)[1].confirmed)
        # ... the strict oracle used by live confirmation does not
        o, res = self._search(self.base, "/static_alert", "q", "xss", True, budget=60)
        self.assertFalse(res.confirmed)
        self.assertIsNone(o.proof)

    def test_strict_still_confirms_real_xss(self):
        for path in ("/xss/reflect_raw", "/xss/reflect_lt", "/xss/attr"):
            res = self._search(self.bank_base, path, "q", "xss", True, budget=200)[1]
            self.assertTrue(res.confirmed, path)

    # --- SQL injection -----------------------------------------------------

    def test_reflected_payload_is_not_a_boolean_difference(self):
        self.assertTrue(self._search(self.base, "/echo_found", "q", "sqli", False)[1].confirmed)
        o, res = self._search(self.base, "/echo_found", "q", "sqli", True, budget=60)
        self.assertFalse(res.confirmed)
        self.assertIsNone(o.proof)

    def test_strict_still_confirms_real_sqli(self):
        for path in ("/sqli/error", "/sqli/blind"):
            res = self._search(self.bank_base, path, "name", "sqli", True, "CS", budget=200)[1]
            self.assertTrue(res.confirmed, path)
        self.assertFalse(self._search(self.bank_base, "/sqli/safe", "name", "sqli",
                                      True, "RS", budget=200)[1].confirmed)

    def test_more_database_error_signatures(self):
        self.assertFalse(self._search(self.base, "/mssql", "q", "sqli", False)[1].confirmed)
        self.assertTrue(self._search(self.base, "/mssql", "q", "sqli", True)[1].confirmed)
        # an error that is on every page is not caused by the payload
        self.assertFalse(self._search(self.base, "/always_error", "q", "sqli", True,
                                      budget=60)[1].confirmed)

    # --- review follow-ups --------------------------------------------------

    def _stub(self, vuln, bodies):
        """Strict oracle answering from a function of the payload (no network)."""
        from sbvf.oracles import Resp
        o = Oracle(Target(self.base), "/x", "q", vuln, strict=True)
        o._dispatch = lambda payload, follow_redirects=True: Resp(200, bodies(payload), {}, 0.0)
        return o

    def test_redirect_to_own_host_or_ipv6_is_handled(self):
        from sbvf.oracles import Resp

        def verdict(loc, payload="//example.com", own=None):
            r = Resp(302, "", {"Location": loc}, 0.0)
            return fitness.open_redirect_fitness(payload, r, own_host=own)[1]
        # the app is itself served under the payload's domain and redirects home
        self.assertFalse(verdict("http://app.example.com/login", own="app.example.com"))
        self.assertTrue(verdict("http://evil.example.com/", own="app.example.com"))
        self.assertEqual(fitness._redirect_host("http://[::1]:8080/x"), "::1")
        self.assertFalse(verdict("http://[::1]:8080/login", "//[fe80::1]/"))

    def test_php_escaped_echo_is_stripped(self):
        payload = "' or 1=1-- -"
        for echoed in ("&#039; or 1=1-- -", "&#39; or 1=1-- -", "%27+or+1%3D1--+-"):
            self.assertEqual(Oracle._strip("found: " + echoed, payload), "found: ")
        # a PHP page that echoes the input after "found:" (no database behind it)
        o = self._stub("sqli", lambda p: "<p>found: %s</p>" % p.replace("'", "&#039;"))
        self.assertFalse(o.evaluate(_Fixed("' or 1=1-- -"))[1])

    def test_boolean_sqli_survives_per_request_tokens(self):
        import secrets

        def page(p):
            token = secrets.token_hex(16)
            rows = "<p>rows: 3</p>" if "1=1" in p else "<p>rows: 0</p>"
            return f'<input name="csrf" value="{token}">{rows}'
        self.assertTrue(self._stub("sqli", page).evaluate(_Fixed("' or 1=1-- -"))[1])

    def test_second_copy_of_a_static_proof_is_new(self):
        static = "<script>alert(1)</script>"

        def page(p):
            return static + "<p>" + (p if p != Oracle._BENIGN else "") + "</p>"
        o = self._stub("xss", page)
        self.assertTrue(o.evaluate(_Fixed("<script>alert(1)</script>"))[1])

    def test_a_timed_out_request_is_a_slow_response_not_a_crash(self):
        r = Target(self.base, timeout=0.3).get("/slow")
        self.assertEqual(r.status, 0)
        self.assertGreaterEqual(r.elapsed, 0.3)
        with self.assertRaises(Exception):          # other network errors still raise
            Target("http://127.0.0.1:1", timeout=0.3).get("/")

    # --- recall gaps found on real apps -------------------------------------

    def test_blind_boolean_sqli_answered_in_words_is_found(self):
        # a benign name is "MISSING"; a tautology makes every row "exists"
        self.assertFalse(fitness._looks_positive("User ID is MISSING from the database."))
        self.assertTrue(fitness._looks_positive("User ID exists in the database."))
        for algo in ("RS", "GA", "CS"):
            res = self._search(self.base, "/blind_user", "q", "sqli", False, algo,
                               budget=200)[1]
            self.assertTrue(res.confirmed, algo)

    def test_allowlist_redirect_bypassed_with_a_decoy(self):
        for algo in ("RS", "GA", "CS"):
            o = Oracle(Target(self.base), "/allowlist_redirect", "to", "open_redirect",
                       redirect_decoy="https://trusted.example/ok")
            res = ALGORITHMS[algo](o, budget=200, seed=0)
            self.assertTrue(res.confirmed, algo)

    def test_allowlist_redirect_bypassed_via_self_origin(self):
        # a filter that allows same-site is bypassed generically (no decoy needed)
        o = Oracle(Target(self.base), "/allowlist_redirect", "to", "open_redirect")
        res = ALGORITHMS["GA"](o, budget=200, seed=0)
        self.assertTrue(res.confirmed)

    def test_decoy_slot_is_skipped_when_no_decoy_is_configured(self):
        o = Oracle(Target(self.base), "/allowlist_redirect", "to", "open_redirect")
        self.assertIsNone(o._resolve_redirect("//example.com/?next={DECOY}"))
        self.assertEqual(o._resolve_redirect("//example.com/?url={SELF}"),
                         "//example.com/?url=" + self.base)

    def test_live_confirmation_uses_the_strict_oracle(self):
        def finding(file, vuln):
            return {"vuln": vuln, "method": "GET", "param": "q", "framework": "php-native",
                    "file": file, "line": 1, "location": f"{file}:1", "confidence": "likely"}
        fs = [finding("static_alert", "xss"), finding("echo_found", "sqli"),
              finding("mssql", "sqli")]
        summary = confirm_findings(fs, self.base, budget=60)
        self.assertEqual(summary["findings"], 1)
        self.assertEqual([f.get("confidence") for f in fs], ["likely", "likely", "proven"])


class _AuthApp(BaseHTTPRequestHandler):
    """A login-protected app for authenticated-scanning tests.

    - GET  /login       login form carrying a hidden CSRF token and a username field
    - POST /login       form login: checks creds + CSRF, sets a `session` cookie
    - POST /api/login    JSON login: returns {"authentication": {"token": ...}} (bearer)
    - GET  /secret?q=    reflected-XSS endpoint, served only to a valid session/bearer;
                         otherwise serves the login page (so it "looks logged out")
    - GET  /safe403      always 403 (a safe endpoint that must NOT trigger re-login)

    A session/bearer token is valid for ``max_uses`` authenticated GET /secret hits
    (None = unlimited); after that the endpoint answers as logged out, which drives
    the re-login path. Credentials are keyword-free (GitGuardian).
    """
    USER, PASSWORD = "scanner", "orange-river-kite"
    CSRF = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0"

    # mutable per-test state (class-level; reset() before each test)
    sessions: dict = {}
    max_uses = None
    logins = 0
    _counter = 0

    @classmethod
    def reset(cls, max_uses=None):
        cls.sessions = {}
        cls.max_uses = max_uses
        cls.logins = 0
        cls._counter = 0

    @classmethod
    def _new_token(cls) -> str:
        cls._counter += 1
        cls.logins += 1
        tok = f"tok{cls._counter}"
        cls.sessions[tok] = cls.max_uses
        return tok

    def log_message(self, *a):
        pass

    def _out(self, text, code=200, headers=None):
        body = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    _LOGIN_PAGE = ("<form action='login.php' method='post'>"
                   "<input name='username'>"
                   "<input type='hidden' name='user_token' value='%s'></form>")

    def _credentials_ok(self, data) -> bool:
        return (data.get("username") == self.USER
                and data.get("password") == self.PASSWORD)

    def _valid_token(self, tok) -> bool:
        """True if tok is a known session with remaining uses (decrements it)."""
        left = self.sessions.get(tok)
        if left is None and tok in self.sessions:        # unlimited
            return True
        if not left:                                      # None/0 -> logged out
            return False
        self.sessions[tok] = left - 1
        return True

    def _authed(self) -> bool:
        cookie = self.headers.get("Cookie", "") or ""
        for part in cookie.split(";"):
            if part.strip().startswith("session="):
                return self._valid_token(part.strip()[len("session="):])
        auth = self.headers.get("Authorization", "") or ""
        if auth.startswith("Bearer "):
            return self._valid_token(auth[len("Bearer "):])
        return False

    def do_GET(self):
        import urllib.parse as up
        u = up.urlparse(self.path)
        qs = up.parse_qs(u.query)
        q = qs.get("q", [""])[0]
        if u.path == "/login":
            return self._out(self._LOGIN_PAGE % self.CSRF)
        if u.path == "/safe403":
            return self._out("<p>forbidden</p>", 403)
        if u.path == "/secret":
            if not self._authed():
                return self._out(self._LOGIN_PAGE % self.CSRF)   # looks logged out
            # authenticated: reflect q unescaped (real XSS) and leak a secret marker
            return self._out(f"<p>secret=FLAG hello {q}</p>")
        return self._out("<p>404</p>", 404)

    def do_POST(self):
        import json as _json
        import urllib.parse as up
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        u = up.urlparse(self.path)
        if u.path == "/api/login":
            try:
                data = _json.loads(raw)
            except ValueError:
                data = {}
            if data.get("email") == self.USER and data.get("password") == self.PASSWORD:
                tok = self._new_token()
                return self._out(_json.dumps({"authentication": {"token": tok}}))
            return self._out("{}", 401)
        if u.path == "/login":
            data = {k: v[0] for k, v in up.parse_qs(raw).items()}
            if self._credentials_ok(data) and data.get("user_token") == self.CSRF:
                tok = self._new_token()
                return self._out("<p>welcome</p>",
                                 headers={"Set-Cookie": f"session={tok}; Path=/"})
            return self._out(self._LOGIN_PAGE % self.CSRF, 401)
        return self._out("<p>404</p>", 404)


class TestAuthenticatedScanning(unittest.TestCase):
    """5.x authenticated scanning: login recipes, bearer, re-login, session safety."""

    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), _AuthApp)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        time.sleep(0.2)
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        _AuthApp.reset()

    def _form_recipe(self):
        from sbvf.authscan import LoginRecipe
        return LoginRecipe(
            path="/login",
            credentials={"username": _AuthApp.USER, "password": _AuthApp.PASSWORD,
                         "Login": "Login"},
            kind="form", csrf_field="user_token",
            csrf_regex=r"user_token'?\s*value='?([0-9a-f]{20,})",
            logged_out_body=r"name=['\"]username['\"]",
        )

    def _json_recipe(self):
        from sbvf.authscan import LoginRecipe
        return LoginRecipe(
            path="/api/login",
            credentials={"email": _AuthApp.USER, "password": _AuthApp.PASSWORD},
            kind="json", token_json_path="authentication.token",
            logged_out_body=r"name=['\"]username['\"]",
        )

    def test_form_login_scrapes_csrf_and_sets_cookie(self):
        from sbvf.authscan import AuthSession
        s = AuthSession(self.base, self._form_recipe()).login()
        self.assertIn("session", s.cookies())
        # the secret endpoint serves data with the session cookie
        from sbvf.oracles import Target
        t = Target(self.base, auth=s)
        self.assertIn("secret=FLAG", t.get("/secret").body)

    def test_json_login_yields_a_bearer_header(self):
        from sbvf.authscan import AuthSession
        s = AuthSession(self.base, self._json_recipe()).login()
        self.assertEqual(s.auth_headers().get("Authorization"), "Bearer tok1")
        from sbvf.oracles import Target
        t = Target(self.base, auth=s)
        self.assertIn("secret=FLAG", t.get("/secret").body)

    def test_expired_session_triggers_relogin_and_retry(self):
        from sbvf.authscan import AuthSession
        from sbvf.oracles import Target
        _AuthApp.reset(max_uses=1)          # each token good for one /secret hit
        s = AuthSession(self.base, self._form_recipe()).login()
        t = Target(self.base, auth=s)
        self.assertIn("secret=FLAG", t.get("/secret").body)   # 1st hit: token still valid
        self.assertEqual(t.requests, 1)
        # 2nd hit: token is now spent -> server looks logged out -> re-login + retry
        self.assertIn("secret=FLAG", t.get("/secret").body)
        self.assertEqual(t.requests, 2)       # retry did NOT re-count as an evaluation
        self.assertEqual(s.relogins, 1)       # exactly one re-login happened
        self.assertEqual(_AuthApp.logins, 2)

    def test_relogin_cap_raises_when_session_cannot_be_restored(self):
        from sbvf.authscan import AuthSession, AuthError
        from sbvf.oracles import Target
        _AuthApp.reset(max_uses=0)          # every token is born already spent
        s = AuthSession(self.base, self._form_recipe()).login()
        t = Target(self.base, auth=s, max_relogin=1)
        with self.assertRaises(AuthError):
            t.get("/secret")

    def test_a_403_on_a_safe_endpoint_does_not_trigger_relogin(self):
        from sbvf.authscan import AuthSession
        from sbvf.oracles import Target
        s = AuthSession(self.base, self._form_recipe()).login()
        t = Target(self.base, auth=s)
        r = t.get("/safe403")
        self.assertEqual(r.status, 403)
        self.assertEqual(s.relogins, 0)       # a safe 403 is not a logout signal

    def test_unauthenticated_block_drops_cookies_and_bearer(self):
        from sbvf.authscan import AuthSession
        from sbvf.oracles import Target
        s = AuthSession(self.base, self._json_recipe()).login()
        t = Target(self.base, auth=s, cookies={"extra": "1"})
        with t.unauthenticated():
            h = t._request_headers()
            self.assertNotIn("Authorization", h)
            self.assertNotIn("Cookie", h)
        # restored afterwards
        self.assertIn("Authorization", t._request_headers())

    def test_login_traffic_is_not_counted_as_evaluations(self):
        from sbvf.authscan import AuthSession
        from sbvf.oracles import Target
        s = AuthSession(self.base, self._form_recipe())
        s.login()
        self.assertGreater(s.auth_requests, 0)    # GET /login + POST /login
        t = Target(self.base, auth=s)
        self.assertEqual(t.requests, 0)           # login did not touch the eval counter

    def test_search_confirms_xss_behind_authentication(self):
        from sbvf.authscan import AuthSession
        from sbvf.external import run_external, ExternalEndpoint
        s = AuthSession(self.base, self._form_recipe())
        rows = run_external(self.base, [ExternalEndpoint("/secret", "q", "xss")],
                            runs=1, budget=200, auth=s)
        self.assertGreaterEqual(rows[0]["methods"]["GA"]["detections"], 1)

    def test_missing_auth_probe_strips_the_bearer(self):
        # With the bearer dropped on the anonymous probe, /secret looks protected,
        # so a missing-auth scan does NOT confirm (it would if the token leaked).
        from sbvf.authscan import AuthSession
        from sbvf.oracles import Oracle, Target
        s = AuthSession(self.base, self._json_recipe()).login()
        o = Oracle(Target(self.base, auth=s), "/secret", "id", "missing_auth")
        self.assertFalse(ALGORITHMS["RS"](o, budget=20, seed=0).confirmed)


class TestProofRedactsCustomAuthHeaders(unittest.TestCase):
    """Proof packs must redact credential headers by name, not only Authorization."""

    def test_custom_credential_headers_are_redacted(self):
        from sbvf.proof import redact_headers, REDACTED
        out = redact_headers({"X-Api-Key": "k-123", "X-Auth-Token": "t-456",
                              "Authorization": "Bearer abc", "Accept": "text/html"})
        self.assertEqual(out["X-Api-Key"], REDACTED)
        self.assertEqual(out["X-Auth-Token"], REDACTED)
        self.assertEqual(out["Authorization"], REDACTED)
        self.assertEqual(out["Accept"], "text/html")     # ordinary header kept


if __name__ == "__main__":
    unittest.main(verbosity=2)
