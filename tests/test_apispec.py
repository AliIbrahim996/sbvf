"""Tests for OpenAPI / Swagger / Postman import (reviewer item 7.7).

Pure parser tests always run. One live-server end-to-end test spins a reflecting
app, imports a spec for it, and drives the real strict confirm path -- so the
suite proves the import is *wired*, not merely parsed."""
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

from sbvf import apispec
from sbvf.apispec import candidate_classes, load_doc, load_openapi, load_postman
from sbvf.oracles import Oracle
from sbvf.sast.confirm import confirm_endpoints


def _by(eps):
    """Map (param, vuln) -> ExternalEndpoint for easy assertions."""
    return {(e.param, e.vuln): e for e in eps}


class TestSentinelContract(unittest.TestCase):
    def test_path_sentinel_matches_oracle(self):
        # _fill_path injects this literal; drift from the Oracle would silently
        # break every path-parameter probe.
        self.assertEqual(apispec.PATH_SENTINEL, Oracle.PATH_SENTINEL)


class TestClassExpansion(unittest.TestCase):
    def test_string_gets_xss_and_sqli(self):
        self.assertEqual(candidate_classes("q", "string"), ["xss", "sqli"])

    def test_integer_gets_sqli_only(self):
        self.assertEqual(candidate_classes("id", "integer"), ["sqli"])

    def test_redirect_name_adds_open_redirect(self):
        self.assertIn("open_redirect", candidate_classes("redirect_uri", "string"))
        self.assertIn("open_redirect", candidate_classes("returnUrl", "string"))
        self.assertNotIn("open_redirect", candidate_classes("comment", "string"))

    def test_cmd_and_template_only_on_hint_or_all_classes(self):
        self.assertNotIn("command_injection", candidate_classes("note", "string"))
        self.assertIn("command_injection", candidate_classes("host", "string"))
        self.assertIn("ssti", candidate_classes("template", "string"))
        allc = candidate_classes("note", "string", all_classes=True)
        self.assertIn("command_injection", allc)
        self.assertIn("ssti", allc)

    def test_identity_classes_never_emitted(self):
        for name in ("id", "user_id", "role", "page"):
            classes = candidate_classes(name, "integer", all_classes=True)
            for forbidden in ("idor", "rbac", "missing_auth", "clickjacking"):
                self.assertNotIn(forbidden, classes)


class TestOpenApi(unittest.TestCase):
    SPEC = {
        "openapi": "3.0.0",
        "servers": [{"url": "https://api.example.com/v2"}],
        "paths": {
            "/users/{id}": {
                "parameters": [{"name": "id", "in": "path", "required": True,
                                "schema": {"type": "integer"}}],
                "get": {"parameters": [
                    {"name": "q", "in": "query", "schema": {"type": "string"}},
                    {"name": "X-Trace", "in": "header", "schema": {"type": "string"}}]},
                "put": {"parameters": [
                    {"name": "q", "in": "query", "schema": {"type": "string"}}]},
            },
            "/login": {"post": {"requestBody": {"content": {
                "application/x-www-form-urlencoded": {"schema": {
                    "type": "object", "required": ["username"],
                    "properties": {"username": {"type": "string"},
                                   "code": {"type": "string"}}}}}}}},
            "/profile": {"post": {"requestBody": {"content": {
                "application/json": {"schema": {"$ref": "#/components/schemas/U"}}}}}},
        },
        "components": {"schemas": {"U": {"type": "object",
                                         "properties": {"name": {"type": "string"}}}}},
    }

    def setUp(self):
        self.eps, self.skipped = load_openapi(self.SPEC)
        self.by = _by(self.eps)

    def test_base_path_prepended(self):
        self.assertTrue(all(e.path.startswith("/v2/") for e in self.eps))

    def test_path_param_becomes_template(self):
        e = self.by[("id", "sqli")]
        self.assertEqual(e.where, "path")
        self.assertEqual(e.path_template, "/v2/users/__SBVF__")

    def test_query_param_fills_other_path_params(self):
        e = self.by[("q", "xss")]
        self.assertEqual(e.where, "query")
        self.assertEqual(e.path, "/v2/users/1")   # {id} filled from its value

    def test_form_body_required_sibling_in_extra(self):
        e = self.by[("code", "sqli")]
        self.assertEqual(e.where, "body")
        self.assertEqual(e.method, "POST")
        self.assertEqual(e.extra, {"username": "test"})

    def test_header_skipped(self):
        self.assertTrue(any(s["param"] == "X-Trace" and "header" in s["reason"]
                            for s in self.skipped))

    def test_json_body_skipped_not_dropped(self):
        self.assertTrue(any("json" in s["reason"].lower() for s in self.skipped))
        self.assertNotIn(("name", "xss"), self.by)  # the $ref JSON prop is not a probe

    def test_state_changing_method_skipped(self):
        # PUT /users/{id}?q= must not become a probe.
        self.assertNotIn(("q", "xss"),
                         {(e.param, e.vuln) for e in self.eps if e.method == "PUT"})
        self.assertTrue(any(s.get("method") == "PUT" for s in self.skipped))

    def test_ref_cycle_does_not_hang(self):
        spec = {"openapi": "3.0.0",
                "paths": {"/x": {"get": {"parameters": [{"$ref": "#/a"}]}}},
                "a": {"$ref": "#/a"}}
        eps, _ = load_openapi(spec)   # must return, not spin
        self.assertEqual(eps, [])

    def test_remote_ref_refused(self):
        spec = {"openapi": "3.0.0", "paths": {"/x": {"get": {"parameters": [
            {"$ref": "https://evil.example/a.json#/P"}]}}}}
        with self.assertRaises(ValueError):
            load_openapi(spec)


class TestSwagger2(unittest.TestCase):
    SPEC = {
        "swagger": "2.0", "basePath": "/api",
        "paths": {
            "/search": {"get": {"parameters": [
                {"name": "term", "in": "query", "type": "string"},
                {"name": "page", "in": "query", "type": "integer"}]}},
            "/items": {"post": {"parameters": [
                {"name": "body", "in": "body", "schema": {"type": "object"}},
                {"name": "tag", "in": "formData", "type": "string"}]}},
        },
    }

    def test_query_and_formdata_and_body(self):
        eps, skipped = load_openapi(self.SPEC)
        by = _by(eps)
        self.assertEqual(by[("term", "xss")].path, "/api/search")
        self.assertEqual(by[("page", "sqli")].where, "query")
        self.assertNotIn(("page", "xss"), by)        # integer -> sqli only
        self.assertEqual(by[("tag", "sqli")].where, "body")   # formData -> body
        self.assertTrue(any(s["param"] == "body" and "json" in s["reason"].lower()
                            for s in skipped))       # in: body -> skipped


class TestPostman(unittest.TestCase):
    SPEC = {
        "info": {"name": "c",
                 "schema": "https://schema.getpostman.com/json/collection/v2.1.0/"},
        "variable": [{"key": "baseUrl", "value": "http://localhost:3000"}],
        "item": [
            {"name": "folder", "item": [
                {"name": "get user", "request": {"method": "GET", "url": {
                    "raw": "{{baseUrl}}/users/:id?verbose=1",
                    "path": ["users", ":id"],
                    "query": [{"key": "verbose", "value": "1"}]}}}]},
            {"name": "login", "request": {"method": "POST",
                "url": {"raw": "{{baseUrl}}/login", "path": ["login"]},
                "body": {"mode": "urlencoded",
                         "urlencoded": [{"key": "user", "value": "x"},
                                        {"key": "note", "value": "y"}]}}},
            {"name": "raw", "request": {"method": "POST",
                "url": {"raw": "{{baseUrl}}/graphql", "path": ["graphql"]},
                "body": {"mode": "raw", "raw": "{\"q\":1}"}}},
        ],
    }

    def setUp(self):
        self.eps, self.skipped = load_postman(self.SPEC)
        self.by = _by(self.eps)

    def test_folder_recursed_and_var_substituted(self):
        self.assertIn(("verbose", "xss"), self.by)

    def test_colon_path_var_becomes_template(self):
        e = self.by[("id", "sqli")]
        self.assertEqual(e.where, "path")
        self.assertEqual(e.path_template, "/users/__SBVF__")

    def test_urlencoded_body_params(self):
        self.assertEqual(self.by[("user", "sqli")].where, "body")
        self.assertEqual(self.by[("note", "sqli")].extra, {"user": "x"})

    def test_raw_body_skipped(self):
        self.assertTrue(any("raw" in s["reason"] for s in self.skipped))

    def test_host_ignored(self):
        # Every path is site-relative; the {{baseUrl}} host never leaks into it.
        for e in self.eps:
            self.assertTrue(e.path.startswith("/"))
            self.assertNotIn("localhost", e.path)
            self.assertNotIn("http", e.path)

    def test_string_url_with_var_host_and_path_variable_values(self):
        # No collection variable[]; host kept in {{baseUrl}}; url.variable binds :id.
        spec = {"info": {"name": "c"}, "item": [
            {"name": "u", "request": {"method": "GET", "url": {
                "raw": "{{baseUrl}}/users/:id",
                "variable": [{"key": "id", "value": "42"}]}}}]}
        eps, _ = load_postman(spec)
        by = _by(eps)
        self.assertEqual(by[("id", "sqli")].path_template, "/users/__SBVF__")
        # The bound value, not the generic "test" fallback, fills a sibling path var.
        spec2 = {"info": {"name": "c"}, "item": [
            {"name": "u", "request": {"method": "GET", "url": {
                "raw": "{{baseUrl}}/org/:org/users/:id?f=1",
                "path": ["org", ":org", "users", ":id"],
                "query": [{"key": "f", "value": "1"}],
                "variable": [{"key": "org", "value": "acme"},
                             {"key": "id", "value": "42"}]}}}]}
        f = _by(load_postman(spec2)[0])[("f", "sqli")]
        self.assertIn("/org/acme/users/42", f.path)

    def test_unresolved_variable_skips_request(self):
        spec = {"info": {"name": "c"}, "item": [
            {"name": "u", "request": {"method": "GET", "url": {
                "path": ["{{apiVersion}}", "users"]}}}]}
        eps, skipped = load_postman(spec)
        self.assertEqual(eps, [])
        self.assertTrue(any("unresolved" in s["reason"] for s in skipped))


class TestPostQueryDowngrade(unittest.TestCase):
    def test_query_param_on_post_route_is_skipped_not_downgraded(self):
        spec = {"openapi": "3.0.0", "paths": {"/search": {"post": {"parameters": [
            {"name": "term", "in": "query", "schema": {"type": "string"}}]}}}}
        eps, skipped = load_openapi(spec)
        self.assertEqual(eps, [])  # no silent GET downgrade
        self.assertTrue(any(s["param"] == "term" and "non-GET" in s["reason"]
                            for s in skipped))


class TestDispatch(unittest.TestCase):
    def test_yaml_rejected(self):
        with self.assertRaises(ValueError):
            apispec.load_spec("spec.yaml")

    def test_unknown_shape_rejected(self):
        with self.assertRaises(ValueError):
            load_doc({"nope": 1})

    def test_autodetect(self):
        o, _ = load_doc({"openapi": "3.0.0", "paths": {}})
        self.assertEqual(o, [])
        p, _ = load_doc({"info": {}, "item": []})
        self.assertEqual(p, [])


# --------------------------------------------------------------------------- #
# End-to-end: import a spec and confirm it against a running reflecting app.
# --------------------------------------------------------------------------- #
class _ReflectApp(BaseHTTPRequestHandler):
    """Reflects a query param, a path segment and a POST form field verbatim into
    the HTML body -> three real reflected-XSS sinks (one per injection site)."""
    def log_message(self, *a):  # silence
        pass

    def _html(self, value):
        body = f"<html><body>Results for: {value}</body></html>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path.startswith("/echo/"):                # path-segment sink
            self._html(unquote(parsed.path[len("/echo/"):]))
            return
        self._html(parse_qs(parsed.query).get("q", [""])[0])  # query sink

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        self._html(form.get("c", [""])[0])                  # POST-body sink


class TestConfirmEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), _ReflectApp)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    SPEC = {
        "openapi": "3.0.0",
        "paths": {
            "/": {"get": {"parameters": [
                {"name": "q", "in": "query", "schema": {"type": "string"}}]}},
            "/echo/{seg}": {"get": {"parameters": [
                {"name": "seg", "in": "path", "required": True,
                 "schema": {"type": "string"}}]}},
            "/submit": {"post": {"requestBody": {"content": {
                "application/x-www-form-urlencoded": {"schema": {
                    "type": "object", "properties": {"c": {"type": "string"}}}}}}}},
        },
    }

    def test_imported_spec_confirms_xss_on_every_site(self):
        eps, _ = load_openapi(self.SPEC)
        # one XSS probe per site (query / path / body)
        report = confirm_endpoints(eps, self.base, budget=60, algorithm="GA")
        wins = {(r["where"]): r for r in report["results"]
                if r["vuln"] == "xss" and r.get("confirmed")}
        for site in ("query", "path", "body"):
            self.assertIn(site, wins, f"reflected XSS via {site} should confirm")
            self.assertIn("proof", wins[site])

    def test_no_false_positive_on_non_vulnerable_class(self):
        eps, _ = load_openapi(self.SPEC)
        report = confirm_endpoints(eps, self.base, budget=60, algorithm="GA")
        sqli = [r for r in report["results"] if r["vuln"] == "sqli"]
        self.assertTrue(sqli)
        self.assertTrue(all(not r["confirmed"] for r in sqli),
                        "a reflecting-only app must not confirm SQL injection")


if __name__ == "__main__":
    unittest.main(verbosity=2)
