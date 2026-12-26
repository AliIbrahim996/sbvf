"""Tests for opt-in OSV dependency scanning (sbvf/sast/osv.py, reviewer 7.5).

A local ThreadingHTTPServer stands in for api.osv.dev so the whole suite runs
offline. Fixtures are real-shaped: a GHSA record whose severity is only in
database_specific, a record whose severity is a CVSS vector string, and an alias
pair (GHSA + CVE) that must collapse to a single finding.

Runnable with pytest or `python -m tests.test_osv`.
"""
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sbvf.sast import osv                                   # noqa: E402

# advisory detail fixtures, keyed by id
_VULNS = {
    "GHSA-p6mc-m468-83gw": {                                # lodash, label-only severity
        "id": "GHSA-p6mc-m468-83gw",
        "aliases": ["CVE-2020-8203"],
        "database_specific": {"severity": "MODERATE"},
        "affected": [{"ranges": [{"events": [{"introduced": "0"},
                                             {"fixed": "4.17.21"}]}]}],
    },
    "CVE-2020-8203": {                                      # same bug, alias of the GHSA
        "id": "CVE-2020-8203",
        "aliases": ["GHSA-p6mc-m468-83gw"],
        "database_specific": {"severity": "MODERATE"},
        "affected": [{"ranges": [{"events": [{"fixed": "4.17.21"}]}]}],
    },
    "PYSEC-2019-217": {                                     # jinja2, CVSS-vector severity
        "id": "PYSEC-2019-217",
        "aliases": ["CVE-2019-10906"],
        "severity": [{"type": "CVSS_V3",
                      "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [{"ranges": [{"events": [{"fixed": "2.10.1"}]}]}],
    },
}
# querybatch answers keyed by package name
_HITS = {
    "lodash": ["GHSA-p6mc-m468-83gw", "CVE-2020-8203"],      # alias pair -> 1 finding
    "jinja2": ["PYSEC-2019-217"],
}


class _OSVHandler(BaseHTTPRequestHandler):
    fail = False                       # flip to simulate a server error

    def log_message(self, *a):
        pass

    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if type(self).fail:
            return self._json(500, {"error": "boom"})
        length = int(self.headers.get("Content-Length", 0) or 0)
        payload = json.loads(self.rfile.read(length) or b"{}")
        results = []
        for q in payload.get("queries", []):
            name = q.get("package", {}).get("name", "")
            ids = _HITS.get(name, [])
            results.append({"vulns": [{"id": i} for i in ids]} if ids else {})
        self._json(200, {"results": results})

    def do_GET(self):
        if type(self).fail:
            return self._json(500, {"error": "boom"})
        vid = self.path.rsplit("/", 1)[-1]
        if vid in _VULNS:
            return self._json(200, _VULNS[vid])
        self._json(404, {"error": "not found"})


class _Server:
    def __enter__(self):
        _OSVHandler.fail = False
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), _OSVHandler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        time.sleep(0.05)
        return self

    def __exit__(self, *a):
        self.srv.shutdown()
        self.srv.server_close()


def _project(files):
    d = tempfile.mkdtemp(prefix="sbvf_osv_")
    for rel, content in files.items():
        p = os.path.join(d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(content)
    return d


_LODASH_LOCK = ('{"lockfileVersion":3,"packages":{"":{"name":"app"},'
                '"node_modules/lodash":{"version":"4.17.19"}}}')


class TestCvss(unittest.TestCase):
    def test_known_vectors(self):
        self.assertEqual(osv.cvss3_base(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(osv.cvss3_base(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1)
        self.assertIsNone(osv.cvss3_base("CVSS:4.0/AV:N"))   # v4 not computed
        self.assertIsNone(osv.cvss3_base(""))

    def test_severity_precedence(self):
        self.assertEqual(osv.advisory_severity(
            {"database_specific": {"severity": "MODERATE"}})[0], "medium")
        self.assertEqual(osv.advisory_severity(
            {"severity": [{"type": "CVSS_V3",
                           "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]})[0],
            "critical")
        self.assertEqual(osv.advisory_severity({})[0], "unknown")


class TestParsers(unittest.TestCase):
    def test_npm_skips_root_and_links(self):
        deps = osv.parse_package_lock(
            "package-lock.json",
            '{"packages":{"":{"name":"root"},'
            '"node_modules/lodash":{"version":"4.17.19"},'
            '"node_modules/dev-dep":{"version":"1.0.0","dev":true},'
            '"node_modules/linked":{"link":true,"version":"9.9.9"}}}')
        got = {(d.name, d.version, d.dev) for d in deps}
        self.assertIn(("lodash", "4.17.19", False), got)
        self.assertIn(("dev-dep", "1.0.0", True), got)
        self.assertNotIn("linked", {d.name for d in deps})
        self.assertNotIn("root", {d.name for d in deps})

    def test_requirements_exact_only(self):
        deps = osv.parse_requirements(
            "requirements.txt",
            "Flask==1.0\nrequests>=2.0\nfoo[extra]==2.3 ; python_version<'3.9'\n"
            "-r other.txt\n# comment\n")
        self.assertEqual({(d.name, d.version) for d in deps},
                         {("Flask", "1.0"), ("foo", "2.3")})

    def test_composer_strips_v_and_platform(self):
        deps = osv.parse_composer_lock(
            "composer.lock",
            '{"packages":[{"name":"monolog/monolog","version":"v2.1.0"}],'
            '"packages-dev":[{"name":"phpunit/phpunit","version":"9.5.0"},'
            '{"name":"php","version":"8.0"}]}')
        got = {(d.name, d.version, d.dev) for d in deps}
        self.assertIn(("monolog/monolog", "2.1.0", False), got)
        self.assertIn(("phpunit/phpunit", "9.5.0", True), got)
        self.assertNotIn("php", {d.name for d in deps})

    def test_poetry_category(self):
        deps = osv.parse_poetry_lock(
            "poetry.lock",
            '[[package]]\nname="jinja2"\nversion="2.10"\ncategory="main"\n\n'
            '[[package]]\nname="pytest"\nversion="7.0"\ncategory="dev"\n')
        got = {(d.name, d.version, d.dev) for d in deps}
        self.assertEqual(got, {("jinja2", "2.10", False), ("pytest", "7.0", True)})

    def test_gradle_lockfile(self):
        deps = osv.parse_gradle_lockfile(
            "gradle.lockfile",
            "# Gradle lockfile\n"
            "com.fasterxml.jackson.core:jackson-databind:2.9.8=compileClasspath,runtimeClasspath\n"
            "org.apache.commons:commons-lang3:3.12.0=runtimeClasspath\n"
            "not-a-coordinate\n"
            "empty=annotationProcessor\n")
        got = {(d.ecosystem, d.name, d.version) for d in deps}
        self.assertEqual(got, {
            ("Maven", "com.fasterxml.jackson.core:jackson-databind", "2.9.8"),
            ("Maven", "org.apache.commons:commons-lang3", "3.12.0")})

    def test_pom_namespace_properties_and_management(self):
        # Real poms declare an xmlns; the parser must still find dependencies.
        pom = ('<?xml version="1.0"?>\n'
               '<project xmlns="http://maven.apache.org/POM/4.0.0">\n'
               '  <version>1.4.2</version>\n'
               '  <properties><jackson.version>2.9.8</jackson.version></properties>\n'
               '  <dependencies>\n'
               '    <dependency><groupId>com.fasterxml.jackson.core</groupId>'
               '<artifactId>jackson-databind</artifactId>'
               '<version>${jackson.version}</version></dependency>\n'
               '    <dependency><groupId>org.springframework.boot</groupId>'
               '<artifactId>spring-boot-starter-web</artifactId></dependency>\n'
               '    <dependency><groupId>junit</groupId><artifactId>junit</artifactId>'
               '<version>4.13.2</version><scope>test</scope></dependency>\n'
               '    <dependency><groupId>com.example</groupId><artifactId>self</artifactId>'
               '<version>${project.version}</version></dependency>\n'
               '    <dependency><groupId>org.foo</groupId><artifactId>ranged</artifactId>'
               '<version>[1.0,2.0)</version></dependency>\n'
               '  </dependencies>\n'
               '  <dependencyManagement><dependencies>\n'
               '    <dependency><groupId>mgmt</groupId><artifactId>skip</artifactId>'
               '<version>9.9</version></dependency>\n'
               '  </dependencies></dependencyManagement>\n'
               '</project>\n')
        got = {(d.name, d.version, d.dev) for d in osv.parse_pom("pom.xml", pom)}
        self.assertEqual(got, {
            ("com.fasterxml.jackson.core:jackson-databind", "2.9.8", False),  # ${prop}
            ("junit:junit", "4.13.2", True),                                   # test scope
            ("com.example:self", "1.4.2", False)})                            # ${project.version}
        # managed (no version), unresolved property, range, and
        # dependencyManagement entries are all skipped.
        names = {d.name for d in osv.parse_pom("pom.xml", pom)}
        self.assertNotIn("org.springframework.boot:spring-boot-starter-web", names)
        self.assertNotIn("org.foo:ranged", names)
        self.assertNotIn("mgmt:skip", names)

    def test_pom_refuses_xxe(self):
        xxe = ('<?xml version="1.0"?>\n'
               '<!DOCTYPE project [<!ENTITY e SYSTEM "file:///etc/passwd">]>\n'
               '<project xmlns="http://maven.apache.org/POM/4.0.0"><dependencies>'
               '<dependency><groupId>a</groupId><artifactId>b</artifactId>'
               '<version>1.0</version></dependency></dependencies></project>')
        self.assertEqual(osv.parse_pom("pom.xml", xxe), [])

    def test_pom_routes_to_maven_parser(self):
        # A pom.xml must not fall through to the pip requirements parser.
        self.assertIs(osv._PARSERS.get("pom.xml"), osv.parse_pom)
        self.assertIs(osv._PARSERS.get("gradle.lockfile"), osv.parse_gradle_lockfile)
        root = _project({"pom.xml":
                         '<project xmlns="http://maven.apache.org/POM/4.0.0">'
                         '<dependencies><dependency><groupId>g</groupId>'
                         '<artifactId>a</artifactId><version>1.2.3</version>'
                         '</dependency></dependencies></project>'})
        deps = osv.collect_deps(root)
        self.assertEqual([(d.ecosystem, d.name, d.version) for d in deps],
                         [("Maven", "g:a", "1.2.3")])


class TestLookup(unittest.TestCase):
    def test_alias_pair_collapses_to_one_finding(self):
        root = _project({"package-lock.json": _LODASH_LOCK})
        with _Server() as s:
            findings, report = osv.scan_lockfiles(root, base_api=s.base,
                                                  reachability=False)
        self.assertEqual(len(findings), 1)                   # not 2, despite 2 ids
        f = findings[0]
        self.assertEqual(f["vuln"], "vulnerable_dependency")
        self.assertEqual(f["sink"], "lodash@4.17.19")
        self.assertEqual(f["osv"]["cve"], "CVE-2020-8203")
        self.assertEqual(f["osv"]["severity"], "medium")
        self.assertIn("4.17.21", f["osv"]["fixed"])
        self.assertEqual(f["confidence"], "possible")        # explicit, survives recount
        self.assertEqual(report["advisories"], 1)
        self.assertEqual(report["queried"], 1)

    def test_cvss_vector_severity_end_to_end(self):
        root = _project({"requirements.txt": "jinja2==2.10\n"})
        with _Server() as s:
            findings, _ = osv.scan_lockfiles(root, base_api=s.base,
                                             reachability=False)
        self.assertEqual(findings[0]["osv"]["severity"], "critical")
        self.assertEqual(findings[0]["osv"]["cve"], "CVE-2019-10906")

    def test_clean_project_no_findings(self):
        root = _project({"requirements.txt": "cleanpkg==1.0\n"})
        with _Server() as s:
            findings, report = osv.scan_lockfiles(root, base_api=s.base,
                                                  reachability=False)
        self.assertEqual(findings, [])
        self.assertEqual(report["advisories"], 0)
        self.assertNotIn("error", report)

    def test_failure_reports_error_not_zero(self):
        root = _project({"package-lock.json": _LODASH_LOCK})
        with _Server() as s:
            _OSVHandler.fail = True
            findings, report = osv.scan_lockfiles(root, base_api=s.base,
                                                  reachability=False)
        self.assertEqual(findings, [])
        self.assertIn("error", report)                       # not silently "0 vulns"

    def test_reachability_flag(self):
        root = _project({"requirements.txt": "jinja2==2.10\n",
                         "app.py": "import jinja2\nprint('hi')\n"})
        with _Server() as s:
            findings, _ = osv.scan_lockfiles(root, base_api=s.base,
                                             reachability=True)
        self.assertTrue(findings[0]["osv"]["reachable"])
        root2 = _project({"requirements.txt": "jinja2==2.10\n",
                          "app.py": "print('no imports here')\n"})
        with _Server() as s:
            findings2, _ = osv.scan_lockfiles(root2, base_api=s.base,
                                              reachability=True)
        self.assertFalse(findings2[0]["osv"]["reachable"])

    def test_packagist_reachability_is_none(self):
        root = _project({"composer.lock":
                         '{"packages":[{"name":"monolog/monolog","version":"1.0.0"}]}'})
        _HITS["monolog/monolog"] = ["GHSA-p6mc-m468-83gw"]
        try:
            with _Server() as s:
                findings, _ = osv.scan_lockfiles(root, base_api=s.base,
                                                 reachability=True)
            self.assertIsNone(findings[0]["osv"]["reachable"])
        finally:
            _HITS.pop("monolog/monolog", None)

    def test_maven_reachability_is_none(self):
        # Maven isn't source-traceable (not in _SRC_EXT), so reachability is None.
        root = _project({"gradle.lockfile":
                         "org.apache.commons:commons-lang3:3.12.0=runtimeClasspath\n"})
        _HITS["org.apache.commons:commons-lang3"] = ["GHSA-p6mc-m468-83gw"]
        try:
            with _Server() as s:
                findings, _ = osv.scan_lockfiles(root, base_api=s.base,
                                                 reachability=True)
            self.assertIsNone(findings[0]["osv"]["reachable"])
            self.assertEqual(findings[0]["osv"]["ecosystem"], "Maven")
        finally:
            _HITS.pop("org.apache.commons:commons-lang3", None)


class TestEngineIsolation(unittest.TestCase):
    def test_engine_does_not_import_osv(self):
        # The offline engine must never pull in the network module.
        for m in [m for m in sys.modules if m.startswith("sbvf.sast")]:
            del sys.modules[m]
        import sbvf.sast.engine  # noqa: F401
        self.assertNotIn("sbvf.sast.osv", sys.modules)

    def test_default_scan_has_no_osv_section(self):
        from sbvf.sast import scan_path
        root = _project({"requirements.txt": "jinja2==2.10\n"})
        result = scan_path(root)
        self.assertNotIn("osv", result)
        self.assertNotIn("vulnerable_dependency",
                         {f["vuln"] for f in result["findings"]})


if __name__ == "__main__":
    unittest.main(verbosity=2)
