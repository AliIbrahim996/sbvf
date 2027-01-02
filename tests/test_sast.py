"""Tests for the static (SAST) analysis engine.

Each test scans a bundled intentionally-vulnerable sample and asserts that:
  (a) the correct language/framework is detected,
  (b) every planted vulnerability is reported at the expected line, and
  (c) the sanitized "safe" counterparts produce no findings (no false positives).

Runnable with pytest or `python -m tests.test_sast`.
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import urllib.parse                                          # noqa: E402
from http.server import BaseHTTPRequestHandler               # noqa: E402

from sbvf.sast import scan_path, derive_endpoints, extract_routes  # noqa: E402
from sbvf.sast.php import PhpAnalyzer                         # noqa: E402
from sbvf.sast.python_analyzer import PythonAnalyzer          # noqa: E402
from sbvf.algorithms import ALGORITHMS                        # noqa: E402
from sbvf.external import run_external, ExternalEndpoint      # noqa: E402
from sbvf.oracles import Target, Oracle                       # noqa: E402
from sbvf.fitness import CMDI_MARKER                          # noqa: E402
import testbed.app as app                                     # noqa: E402

SAMPLES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "testbed", "sast_samples")


def _vulns(result):
    return {(f["vuln"], f["line"]) for f in result["findings"]}


def _by_file(result, suffix):
    return [f for f in result["findings"] if f["file"].endswith(suffix)]


class TestPhpNative(unittest.TestCase):
    def setUp(self):
        self.r = scan_path(os.path.join(SAMPLES, "php_native"))

    def test_framework_detected(self):
        self.assertEqual(self.r["frameworks"]["php"], "php-native")

    def test_all_classes_found(self):
        got = {v for v, _ in _vulns(self.r)}
        self.assertSetEqual(
            got, {"sqli", "xss", "command_injection", "file_inclusion", "code_injection"})

    def test_no_false_positives(self):
        # exactly the five planted vulnerabilities, nothing from the safe block
        self.assertEqual(len(self.r["findings"]), 5)


class TestYii(unittest.TestCase):
    def setUp(self):
        self.r = scan_path(os.path.join(SAMPLES, "php_yii"))

    def test_framework_detected(self):
        self.assertEqual(self.r["frameworks"]["php"], "yii")

    def test_sqli_and_xss(self):
        got = {v for v, _ in _vulns(self.r)}
        self.assertIn("sqli", got)
        self.assertIn("xss", got)

    def test_safe_action_clean(self):
        self.assertEqual(len(self.r["findings"]), 2)


class TestLaravel(unittest.TestCase):
    def setUp(self):
        self.r = scan_path(os.path.join(SAMPLES, "php_laravel"))

    def test_framework_detected(self):
        self.assertEqual(self.r["frameworks"]["php"], "laravel")

    def test_controller_findings(self):
        ctrl = _by_file(self.r, "UserController.php")
        kinds = {f["vuln"] for f in ctrl}
        self.assertSetEqual(kinds, {"sqli", "xss", "command_injection"})

    def test_blade_raw_echo_flagged(self):
        blade = _by_file(self.r, "user.blade.php")
        self.assertTrue(any(f["vuln"] == "xss" for f in blade))

    def test_count(self):
        self.assertEqual(len(self.r["findings"]), 4)


class TestPythonNative(unittest.TestCase):
    def setUp(self):
        self.r = scan_path(os.path.join(SAMPLES, "python_native"))

    def test_framework_detected(self):
        self.assertEqual(self.r["frameworks"]["python"], "python-native")

    def test_classes(self):
        got = {v for v, _ in _vulns(self.r)}
        self.assertSetEqual(got, {"sqli", "command_injection", "code_injection"})

    def test_no_dupes_or_false_positives(self):
        self.assertEqual(len(self.r["findings"]), 3)


class TestFastAPI(unittest.TestCase):
    def setUp(self):
        self.r = scan_path(os.path.join(SAMPLES, "python_fastapi"))

    def test_framework_detected(self):
        self.assertEqual(self.r["frameworks"]["python"], "fastapi")

    def test_param_sources(self):
        got = {v for v, _ in _vulns(self.r)}
        self.assertSetEqual(got, {"sqli", "xss", "command_injection"})

    def test_typed_int_param_not_injectable(self):
        # the /safe route uses a parameterized query -> no finding
        self.assertEqual(len(self.r["findings"]), 3)


class TestDjango(unittest.TestCase):
    def setUp(self):
        self.r = scan_path(os.path.join(SAMPLES, "python_django"))

    def test_framework_detected(self):
        self.assertEqual(self.r["frameworks"]["python"], "django")

    def test_classes(self):
        got = {v for v, _ in _vulns(self.r)}
        self.assertSetEqual(got, {"sqli", "xss", "open_redirect"})

    def test_parameterized_and_escaped_safe(self):
        self.assertEqual(len(self.r["findings"]), 3)


class TestFlask(unittest.TestCase):
    """Improvement 4.5: Flask framework support (sources, <converter:name> path
    params) and route recovery so findings become dynamically confirmable."""

    def setUp(self):
        self.r = scan_path(os.path.join(SAMPLES, "python_flask"))

    def test_framework_detected(self):
        self.assertEqual(self.r["frameworks"]["python"], "flask")

    def test_classes(self):
        got = {v for v, _ in _vulns(self.r)}
        self.assertSetEqual(got, {"sqli", "xss", "command_injection"})

    def test_count_safe_route_clean(self):
        # /safe uses a parameterized query -> only the 4 planted vulns are reported.
        self.assertEqual(len(self.r["findings"]), 4)

    def test_path_param_source(self):
        # the <iid> URL segment is recovered as a PATH-method SQLi source.
        got = {(f["vuln"], f["method"], f["param"]) for f in self.r["findings"]}
        self.assertIn(("sqli", "PATH", "iid"), got)

    def test_routes_make_findings_confirmable(self):
        routes = extract_routes(os.path.join(SAMPLES, "python_flask"))
        eps, _ = derive_endpoints(self.r["findings"], routes=routes)
        paths = {(e.path, e.param, e.vuln) for e in eps}
        self.assertIn(("/item/1", "iid", "sqli"), paths)     # path-segment route
        self.assertIn(("/user", "name", "sqli"), paths)      # query route


class TestBenchmark(unittest.TestCase):
    """Improvement 4.7: the precision/recall benchmark over the labelled testbed
    runs and the analyzer keeps full detection on the curated injection corpus."""

    def setUp(self):
        from sbvf.sast import benchmark
        self.report = benchmark.run(SAMPLES)

    def test_covers_the_labelled_samples(self):
        names = {r["sample"] for r in self.report["per_sample"]}
        # every taint sample with per-line VULN markers is scored
        for s in ("php_native", "python_django", "python_flask", "php_laravel",
                  "node_express"):
            self.assertIn(s, names)

    def test_full_precision_and_recall_on_corpus(self):
        agg = self.report["aggregate"]
        self.assertGreaterEqual(agg["expected"], 30)          # a non-trivial corpus
        self.assertGreaterEqual(agg["recall"], 0.9)
        self.assertGreaterEqual(agg["precision"], 0.9)

    def test_no_false_negatives_listed(self):
        misses = [fn for r in self.report["per_sample"] for fn in r["false_negative"]]
        self.assertEqual(misses, [])


class TestAnalyzerUnits(unittest.TestCase):
    def test_php_prepared_statement_not_flagged(self):
        src = ("<?php $id=$_GET['id'];"
               "$s=$pdo->prepare('SELECT * FROM t WHERE id=?');$s->execute([$id]);")
        findings = PhpAnalyzer("php-native").analyze("x.php", src)
        self.assertEqual(findings, [])

    def test_php_concat_sqli_flagged(self):
        src = "<?php $id=$_GET['id']; mysqli_query($c, 'SELECT * FROM t WHERE id='.$id);"
        findings = PhpAnalyzer("php-native").analyze("x.php", src)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln, "sqli")

    def test_python_fstring_sqli(self):
        src = ("import request\n"
               "def v(request):\n"
               "    x = request.GET['q']\n"
               "    cur.execute(f\"SELECT * FROM t WHERE a='{x}'\")\n")
        findings = PythonAnalyzer("django").analyze("v.py", src)
        self.assertTrue(any(f.vuln == "sqli" for f in findings))

    def test_python_sanitized_int_clean(self):
        src = ("def v(request):\n"
               "    x = int(request.GET['q'])\n"
               "    cur.execute('SELECT * FROM t WHERE a=' + str(x))\n")
        findings = PythonAnalyzer("django").analyze("v.py", src)
        # int() casts away the string taint before it reaches the query
        self.assertEqual([f for f in findings if f.vuln == "sqli"], [])


class TestSanitizerClasses(unittest.TestCase):
    """Improvement 4.1: a sanitizer neutralises only the vulnerability class it
    addresses. An HTML escaper does not make a value SQL-safe, and vice versa."""

    # --- PHP ----------------------------------------------------------------

    def _php(self, src):
        return PhpAnalyzer("php-native").analyze("x.php", src)

    def test_php_htmlspecialchars_still_sqli(self):
        # htmlspecialchars stops XSS, NOT SQL injection -> the query is injectable.
        src = ("<?php $x = htmlspecialchars($_GET['a']);"
               "mysqli_query($c, \"SELECT * FROM t WHERE a='\" . $x . \"'\");")
        vulns = {f.vuln for f in self._php(src)}
        self.assertIn("sqli", vulns)

    def test_php_htmlspecialchars_no_xss(self):
        # ... but echoing the HTML-escaped value is safe (no XSS false positive).
        src = "<?php $x = htmlspecialchars($_GET['a']); echo $x;"
        self.assertEqual([f for f in self._php(src) if f.vuln == "xss"], [])

    def test_php_sql_escaper_does_not_stop_xss(self):
        # mysqli_real_escape_string is a SQL escaper; echoing its result is XSS.
        src = "<?php $x = mysqli_real_escape_string($c, $_GET['a']); echo $x;"
        self.assertTrue(any(f.vuln == "xss" for f in self._php(src)))

    def test_php_sql_escaper_stops_sqli(self):
        src = ("<?php $x = mysqli_real_escape_string($c, $_GET['a']);"
               "mysqli_query($c, \"SELECT * FROM t WHERE a='\" . $x . \"'\");")
        self.assertEqual([f for f in self._php(src) if f.vuln == "sqli"], [])

    def test_php_intval_clean_everywhere(self):
        src = ("<?php $x = intval($_GET['a']);"
               "mysqli_query($c, \"SELECT * FROM t WHERE a=\" . $x); echo $x;")
        self.assertEqual(self._php(src), [])

    def test_php_escapeshellarg_not_sqli_safe(self):
        # shell escaping does not protect a SQL query.
        src = ("<?php $x = escapeshellarg($_GET['a']);"
               "mysqli_query($c, \"SELECT * FROM t WHERE a=\" . $x);")
        self.assertTrue(any(f.vuln == "sqli" for f in self._php(src)))

    # --- Python -------------------------------------------------------------

    def test_py_html_escape_still_sqli(self):
        src = ("import html\n"
               "def v(request):\n"
               "    x = html.escape(request.GET['q'])\n"
               "    cur.execute('SELECT * FROM t WHERE a=' + x)\n")
        vulns = {f.vuln for f in PythonAnalyzer("django").analyze("v.py", src)}
        self.assertIn("sqli", vulns)

    def test_py_html_escape_no_xss(self):
        src = ("import html\n"
               "def v(request):\n"
               "    x = html.escape(request.GET['q'])\n"
               "    return HttpResponse(x)\n")
        findings = PythonAnalyzer("django").analyze("v.py", src)
        self.assertEqual([f for f in findings if f.vuln == "xss"], [])

    def test_py_shlex_quote_scoped_to_command(self):
        import shlex  # noqa: F401 (documents the sanitizer under test)
        # shlex.quote protects the shell call but not an HTML response.
        src = ("import shlex\n"
               "def v(request):\n"
               "    x = shlex.quote(request.GET['q'])\n"
               "    os.system('ls ' + x)\n"
               "    return HttpResponse(x)\n")
        vulns = {f.vuln for f in PythonAnalyzer("django").analyze("v.py", src)}
        self.assertNotIn("command_injection", vulns)
        self.assertIn("xss", vulns)


class TestTaintKillOnReassignment(unittest.TestCase):
    """Improvement 4.4: a variable reassigned a clean value loses its taint for
    the statements that follow, but an unconditional kill is required — a
    reassignment buried in a conditional/loop body must not suppress the finding."""

    def _php(self, src):
        return PhpAnalyzer("php-native").analyze("x.php", src)

    def _py(self, src):
        return PythonAnalyzer("django").analyze("v.py", src)

    # --- PHP ----------------------------------------------------------------

    def test_php_clean_reassign_kills(self):
        src = ("<?php $x = $_GET['id']; $x = 5;"
               "mysqli_query($c, \"SELECT * FROM t WHERE id=\" . $x);")
        self.assertEqual([f for f in self._php(src) if f.vuln == "sqli"], [])

    def test_php_sink_before_reassign_still_flagged(self):
        src = ("<?php $x = $_GET['id'];"
               "mysqli_query($c, \"SELECT * FROM t WHERE id=\" . $x); $x = 5;")
        self.assertTrue(any(f.vuln == "sqli" for f in self._php(src)))

    def test_php_conditional_reassign_does_not_kill(self):
        # The clean reassignment is inside an if, so $x may still be tainted.
        src = ("<?php $x = $_GET['id']; if ($c) { $x = 5; }"
               "mysqli_query($c, \"SELECT * FROM t WHERE id=\" . $x);")
        self.assertTrue(any(f.vuln == "sqli" for f in self._php(src)))

    def test_php_retaint_after_clean(self):
        src = ("<?php $x = 'safe'; $x = $_GET['id'];"
               "mysqli_query($c, \"SELECT * FROM t WHERE id=\" . $x);")
        self.assertTrue(any(f.vuln == "sqli" for f in self._php(src)))

    # --- Python -------------------------------------------------------------

    def test_py_clean_reassign_kills(self):
        src = ("def v(request):\n"
               "    x = request.GET['q']\n"
               "    x = '5'\n"
               "    cur.execute('SELECT * FROM t WHERE a=' + x)\n")
        self.assertEqual([f for f in self._py(src) if f.vuln == "sqli"], [])

    def test_py_conditional_reassign_does_not_kill(self):
        src = ("def v(request):\n"
               "    x = request.GET['q']\n"
               "    if cond:\n"
               "        x = '5'\n"
               "    cur.execute('SELECT * FROM t WHERE a=' + x)\n")
        self.assertTrue(any(f.vuln == "sqli" for f in self._py(src)))

    def test_py_sink_before_reassign_still_flagged(self):
        src = ("def v(request):\n"
               "    x = request.GET['q']\n"
               "    cur.execute('SELECT * FROM t WHERE a=' + x)\n"
               "    x = '5'\n")
        self.assertTrue(any(f.vuln == "sqli" for f in self._py(src)))

    def test_py_conditional_sink_sees_taint(self):
        # a sink inside the conditional, on the tainted value, is still reported
        src = ("def v(request):\n"
               "    x = request.GET['q']\n"
               "    if cond:\n"
               "        cur.execute('SELECT * FROM t WHERE a=' + x)\n")
        self.assertTrue(any(f.vuln == "sqli" for f in self._py(src)))


class TestInterproceduralPython(unittest.TestCase):
    """Improvement 4.2: taint follows into and out of locally-defined helpers."""

    def _py(self, src, fw="django"):
        return PythonAnalyzer(fw).analyze("v.py", src)

    def test_source_returning_helper(self):
        # get_id() returns user input; the query over its result is SQLi.
        src = ("def get_id(request):\n"
               "    return request.GET['id']\n"
               "def view(request):\n"
               "    uid = get_id(request)\n"
               "    cur.execute('SELECT * FROM t WHERE id=' + uid)\n")
        self.assertTrue(any(f.vuln == "sqli" for f in self._py(src)))

    def test_sink_param_helper(self):
        # run_cmd funnels its parameter into os.system -> the tainted call is CI.
        src = ("def run_cmd(cmd):\n"
               "    os.system(cmd)\n"
               "def view(request):\n"
               "    run_cmd(request.GET['c'])\n")
        self.assertTrue(any(f.vuln == "command_injection" for f in self._py(src)))

    def test_sink_param_helper_sanitized_arg_clean(self):
        # a shell-escaped argument into the same helper is safe (4.1 + 4.2).
        src = ("import shlex\n"
               "def run_cmd(cmd):\n"
               "    os.system(cmd)\n"
               "def view(request):\n"
               "    run_cmd(shlex.quote(request.GET['c']))\n")
        self.assertEqual([f for f in self._py(src) if f.vuln == "command_injection"], [])

    def test_constant_returning_helper_clean(self):
        # a helper that returns a constant is not a source -> no false positive.
        src = ("def label():\n"
               "    return 'const'\n"
               "def view(request):\n"
               "    cur.execute('SELECT * FROM t WHERE a=' + label())\n")
        self.assertEqual([f for f in self._py(src) if f.vuln == "sqli"], [])

    def test_transitive_source_helper(self):
        # outer() -> inner() -> request input; the fixpoint must carry it through.
        src = ("def inner(request):\n"
               "    return request.GET['q']\n"
               "def outer(request):\n"
               "    return inner(request)\n"
               "def view(request):\n"
               "    cur.execute('SELECT * FROM t WHERE a=' + outer(request))\n")
        self.assertTrue(any(f.vuln == "sqli" for f in self._py(src)))


class TestInterproceduralPhp(unittest.TestCase):
    """Improvement 4.2 (PHP): taint follows into and out of user-defined functions."""

    def _php(self, src):
        return PhpAnalyzer("php-native").analyze("x.php", src)

    def test_source_returning_helper(self):
        src = ("<?php\n"
               "function getId() { return $_GET['id']; }\n"
               "$x = getId();\n"
               "mysqli_query($c, \"SELECT * FROM t WHERE id=\" . $x);\n")
        self.assertTrue(any(f.vuln == "sqli" for f in self._php(src)))

    def test_sink_param_helper(self):
        src = ("<?php\n"
               "function runCmd($cmd) { system($cmd); }\n"
               "runCmd($_GET['c']);\n")
        self.assertTrue(any(f.vuln == "command_injection" for f in self._php(src)))

    def test_sink_param_helper_sanitized_arg_clean(self):
        # shell-escaped argument into the same helper is safe (4.1 + 4.2).
        src = ("<?php\n"
               "function runCmd($cmd) { system($cmd); }\n"
               "runCmd(escapeshellarg($_GET['c']));\n")
        self.assertEqual([f for f in self._php(src) if f.vuln == "command_injection"], [])

    def test_constant_returning_helper_clean(self):
        src = ("<?php\n"
               "function label() { return 'const'; }\n"
               "mysqli_query($c, \"SELECT * FROM t WHERE a=\" . label());\n")
        self.assertEqual([f for f in self._php(src) if f.vuln == "sqli"], [])

    def test_transitive_source_helper(self):
        src = ("<?php\n"
               "function inner() { return $_GET['q']; }\n"
               "function outer() { return inner(); }\n"
               "mysqli_query($c, \"SELECT * FROM t WHERE a=\" . outer());\n")
        self.assertTrue(any(f.vuln == "sqli" for f in self._php(src)))

    def test_sink_param_not_first_arg(self):
        # Reviewer gap: the tainted value is the SECOND argument; the first is the
        # (clean) connection — the common query($db, $sql) shape. Previously the
        # SQLi was attributed to the connection param and the helper was missed.
        src = ("<?php\n"
               "function q($c, $v) { mysqli_query($c, \"SELECT \" . $v); }\n"
               "q($conn, $_GET['a']);\n")
        got = [f for f in self._php(src) if f.vuln == "sqli"]
        self.assertTrue(got, "SQLi through a non-first helper parameter must be found")
        self.assertEqual(got[0].param, "a")

    def test_sink_param_not_first_arg_interpolated(self):
        src = ("<?php\n"
               "function q($c, $v) { mysqli_query($c, \"SELECT $v\"); }\n"
               "q($conn, $_GET['a']);\n")
        self.assertTrue(any(f.vuln == "sqli" for f in self._php(src)))

    def test_sink_param_second_arg_clean_value(self):
        # A constant in the value position must not be flagged (no over-report when
        # only the connection matches the summary's sink param).
        src = ("<?php\n"
               "function q($c, $v) { mysqli_query($c, \"SELECT \" . $v); }\n"
               "q($conn, 5);\n")
        self.assertEqual([f for f in self._php(src) if f.vuln == "sqli"], [])

    # --- per-function taint scoping (locals do not leak across methods) ---------

    def test_local_taint_does_not_leak_into_sibling_method(self):
        # A $id tainted in one method must NOT flag a clean $id in another method
        # (the cross-method false positive the reviewer's status check found).
        src = ("<?php\n"
               "class C {\n"
               "  public function a() { $id = $_GET['id']; echo $id; }\n"
               "  public function b() { mysqli_query($c, \"id=\" . $id); }\n"
               "}\n")
        self.assertEqual([f for f in self._php(src) if f.vuln == "sqli"], [])

    def test_intra_method_taint_still_reported(self):
        src = ("<?php\n"
               "class C {\n"
               "  public function a() { $id = $_GET['id']; mysqli_query($c, \"id=\" . $id); }\n"
               "}\n")
        self.assertTrue(any(f.vuln == "sqli" for f in self._php(src)))

    def test_this_method_wrapper_resolves_at_call_site(self):
        # $this->load($id) funnels a tainted argument into a sink in load(); it must
        # be found by summary resolution (not the old cross-function leak), so it
        # fires even when the callee's parameter has a different name.
        src = ("<?php\n"
               "class C {\n"
               "  public function run() { $id = $_GET['id']; $this->load($id); }\n"
               "  public function load($p) { mysqli_query($c, \"id=\" . $p); }\n"
               "}\n")
        got = [f for f in self._php(src) if f.vuln == "sqli"]
        self.assertTrue(got, "method-wrapper sink through $this-> must be found")
        self.assertEqual(got[0].line, 3)          # reported at the call site

    def test_two_classes_same_method_name_stay_separate(self):
        # A clean $id in A::run() must not inherit taint from B::run()'s $id.
        src = ("<?php\n"
               "class A { public function run() { $id = 5; mysqli_query($c, \"a=\" . $id); } }\n"
               "class B { public function run() { $id = $_GET['id']; mysqli_query($c, \"b=\" . $id); } }\n")
        got = sorted(f.line for f in self._php(src) if f.vuln == "sqli")
        self.assertEqual(got, [3])                # only B::run()

    def test_global_declaration_carries_taint_both_ways(self):
        into = ("<?php\n"
                "$db = $_GET['q'];\n"
                "function run() { global $db; mysqli_query($c, \"q=\" . $db); }\n")
        self.assertTrue(any(f.vuln == "sqli" for f in self._php(into)),
                        "global imports file-scope taint into a function")
        out = ("<?php\n"
               "function set() { global $db; $db = $_GET['q']; }\n"
               "echo $db;\n")
        self.assertTrue(any(f.vuln == "xss" for f in self._php(out)),
                        "global exports a function's taint to the file scope")

    def test_closure_use_capture_still_reported(self):
        src = ("<?php\n"
               "function run() {\n"
               "  $id = $_GET['id'];\n"
               "  $f = function () use ($id) { mysqli_query($c, \"id=\" . $id); };\n"
               "  $f();\n"
               "}\n")
        self.assertTrue(any(f.vuln == "sqli" for f in self._php(src)))


class TestYii1SqlSources(unittest.TestCase):
    """Status check 1.3 A: Yii 1 request sources + ActiveRecord/CDbCriteria SQL
    sinks + foreach taint that the reviewer found were missed."""

    def _sqli(self, src):
        return [(f.line, f.param, f.method)
                for f in PhpAnalyzer("yii").analyze("x.php", src) if f.vuln == "sqli"]

    def test_yii1_getParam_into_createCommand(self):
        src = ("<?php\n"
               "$id = Yii::app()->request->getParam('id');\n"
               "Yii::app()->db->createCommand(\"select * from t where id=\" . $id);\n")
        got = self._sqli(src)
        self.assertTrue(got)
        self.assertEqual(got[0][1], "id")              # param recovered for live proof

    def test_yii1_getQuery_inline(self):
        src = ("<?php\n"
               "Yii::app()->db->createCommand("
               "\"select * from t where id=\" . Yii::app()->request->getQuery('id'));\n")
        self.assertEqual([(l, p, m) for l, p, m in self._sqli(src)], [(2, "id", "GET")])

    def test_yii1_getRequest_variant(self):
        src = ("<?php\n"
               "$id = Yii::app()->getRequest()->getPost('id');\n"
               "Yii::app()->db->createCommand(\"... \" . $id);\n")
        self.assertEqual([m for _l, _p, m in self._sqli(src)], ["POST"])

    def test_bare_getParam_is_not_a_source(self):
        # a getParam on some unrelated object must not be a Yii request source
        src = ("<?php\n"
               "$x = $service->getParam('id');\n"
               "mysqli_query($c, \"... \" . $x);\n")
        self.assertEqual(self._sqli(src), [])

    def test_cdbcriteria_condition_property(self):
        src = ("<?php\n$c = new CDbCriteria;\n$c->condition = \"n=\" . $_GET['n'];\n")
        self.assertTrue(self._sqli(src))

    def test_cdbcriteria_add_condition(self):
        src = ("<?php\n$c = new CDbCriteria;\n$c->addCondition(\"n=\" . $_GET['n']);\n")
        self.assertTrue(self._sqli(src))

    def test_criteria_array_escaped_quote_in_condition_value(self):
        # An escaped quote inside an array criteria's condition value must not end the
        # string early (which dropped the tainted concatenation and hid the SQLi).
        src = ("<?php\nCar::model()->findAll(array('condition' => "
               "\"name=\\\"a, b\\\" AND id=\" . $_GET['id']));\n")
        self.assertTrue(self._sqli(src))

    def test_cdbcriteria_parameterized_is_clean(self):
        src = ("<?php\n$c = new CDbCriteria;\n"
               "$c->condition = \"n=:n\";\n$c->params = array(':n' => $_GET['n']);\n")
        self.assertEqual(self._sqli(src), [])

    def test_cdbcriteria_compare_is_clean(self):
        src = ("<?php\n$c = new CDbCriteria;\n$c->compare('n', $_GET['n']);\n")
        self.assertEqual(self._sqli(src), [])

    def test_property_assignment_on_non_criteria_is_clean(self):
        # $x->condition = tainted must not fire unless $x is a CDbCriteria
        src = ("<?php\n$x = new Thing;\n$x->condition = \"n=\" . $_GET['n'];\n")
        self.assertEqual(self._sqli(src), [])

    def test_activerecord_findAll_dynamic_string(self):
        src = ("<?php\nCar::model()->findAll(\"n=\" . $_GET['n']);\n")
        self.assertTrue(self._sqli(src))

    def test_activerecord_findAll_parameterized_is_clean(self):
        src = ("<?php\nCar::model()->findAll(\"n=:n\", array(':n' => $_GET['n']));\n")
        self.assertEqual(self._sqli(src), [])

    def test_activerecord_findByPk_bound_is_clean(self):
        src = ("<?php\nCar::model()->findByPk($_GET['id']);\n")
        self.assertEqual(self._sqli(src), [])

    def test_collection_find_not_flagged(self):
        src = ("<?php\n$id = $_GET['id'];\n$row = collect($rows)->find($id);\n")
        self.assertEqual(self._sqli(src), [])

    def test_non_model_find_and_exists_not_flagged(self):
        # ->find()/->exists() on a non-model receiver are not AR queries.
        self.assertEqual(self._sqli("<?php $x = $repo->find($_GET['id']);"), [])
        self.assertEqual(
            self._sqli("<?php $x = $disk->exists(\"avatars/\" . $_GET['f']);"), [])

    def test_findBySql_tainted_variable(self):
        src = ("<?php\n$q = \"select \" . $_GET['x'];\nCar::model()->findAllBySql($q);\n")
        self.assertTrue(self._sqli(src))

    def test_prebuilt_condition_variable(self):
        src = ("<?php\n$cond = \"n=\" . $_GET['n'];\nCar::model()->findAll($cond);\n")
        self.assertTrue(self._sqli(src))

    def test_model_variable_receiver(self):
        src = ("<?php\n$m = Car::model();\n$m->findAll(\"n=\" . $_GET['n']);\n")
        self.assertTrue(self._sqli(src))

    def test_updateAll_condition_is_second_arg(self):
        src = ("<?php\nCar::model()->updateAll(array('a' => 1), \"id=\" . $_GET['id']);\n")
        self.assertTrue(self._sqli(src))

    def test_array_condition_is_injectable(self):
        # In Yii 1 an array condition initialises a CDbCriteria; the 'condition' key
        # is raw SQL (unlike the bound 'params').
        src = ("<?php\nCar::model()->findAll(array('condition' => \"n=\" . $_GET['n']));\n")
        self.assertTrue(self._sqli(src))

    def test_criteria_constructor_array_is_injectable(self):
        src = ("<?php\n$c = new CDbCriteria(array('condition' => \"n=\" . $_GET['n']));\n")
        self.assertTrue(self._sqli(src))

    def test_criteria_constructor_params_only_is_clean(self):
        src = ("<?php\n$c = new CDbCriteria(array('condition' => \"n=:n\", "
               "'params' => array(':n' => $_GET['n'])));\n")
        self.assertEqual(self._sqli(src), [])

    def test_criteria_var_still_registered_after_comment_apostrophe(self):
        # An apostrophe in a comment must not blank the CDbCriteria registration.
        src = ("<?php\n// don't drop this\n$c = new CDbCriteria;\n"
               "$c->condition = \"n=\" . $_GET['n'];\n")
        self.assertTrue(self._sqli(src))

    def test_criteria_property_in_braceless_if(self):
        src = ("<?php\n$c = new CDbCriteria;\n"
               "if (isset($_GET['n'])) $c->condition = \"n=\" . $_GET['n'];\n")
        self.assertTrue(self._sqli(src))

    def test_foreach_array_map_intval_is_clean(self):
        src = ("<?php\nforeach (array_map('intval', $_POST['ids']) as $i) "
               "{ mysqli_query($c, \"id=\" . $i); }\n")
        self.assertEqual(self._sqli(src), [])

    def test_foreach_loop_var_reused_in_clean_loop(self):
        # A loop variable reused by a later foreach over a CLEAN array must not stay
        # tainted (flow-sensitive kill in pass 2).
        src = ("<?php\n"
               "foreach ($_POST['x'] as $v) { mysqli_query($c, \"a=\" . $v); }\n"
               "foreach ($rows as $v) { echo htmlspecialchars($v); }\n")
        got = [(f.line, f.vuln) for f in PhpAnalyzer("yii").analyze("x.php", src)]
        self.assertNotIn((3, "xss"), got)      # the second loop is clean

    def test_foreach_taints_loop_variable(self):
        src = ("<?php\n"
               "foreach ($_POST['ids'] as $i) {\n"
               "  mysqli_query($c, \"select * from t where id=\" . $i);\n}\n")
        got = self._sqli(src)
        self.assertTrue(got)
        self.assertEqual(got[0][2], "POST")            # method recovered from $_POST

    def test_foreach_key_value_form(self):
        src = ("<?php\n"
               "foreach ($_GET['f'] as $k => $v) {\n"
               "  mysqli_query($c, \"select \" . $v);\n}\n")
        self.assertTrue(self._sqli(src))

    def test_foreach_clean_array_is_not_tainted(self):
        src = ("<?php\n"
               "foreach (array(1, 2, 3) as $i) {\n"
               "  mysqli_query($c, \"select * from t where id=\" . $i);\n}\n")
        self.assertEqual(self._sqli(src), [])


class TestPhpFileSinks(unittest.TestCase):
    """Status check 1.3 B: filesystem-path sinks (path traversal) and open redirect
    that the reviewer found the PHP analyzer missed, with their safe twins."""

    def _v(self, src, vuln):
        return [f.line for f in PhpAnalyzer("native").analyze("x.php", src) if f.vuln == vuln]

    # --- path traversal: positives ---
    def test_readfile_tainted(self):
        self.assertTrue(self._v("<?php readfile($_GET['f']);", "path_traversal"))

    def test_file_put_contents_path_arg(self):
        self.assertTrue(self._v("<?php file_put_contents($_GET['f'], 'x');", "path_traversal"))

    def test_fopen_tainted(self):
        self.assertTrue(self._v("<?php $h = fopen($_GET['f'], 'r');", "path_traversal"))

    def test_unlink_tainted(self):
        self.assertTrue(self._v("<?php unlink($_POST['f']);", "path_traversal"))

    def test_dir_prefix_still_traversal(self):
        # a fixed base dir does not confine: ../ escapes it.
        self.assertTrue(self._v('<?php readfile("/var/www/" . $_GET["f"]);', "path_traversal"))

    def test_sink_nested_in_argument(self):
        self.assertTrue(self._v(
            "<?php file_put_contents('a', file_get_contents($_GET['f']));", "path_traversal"))

    def test_echo_read_is_traversal_not_xss(self):
        # placed before echo so the read path is reported.
        self.assertTrue(self._v("<?php echo file_get_contents($_GET['f']);", "path_traversal"))

    def test_move_uploaded_file_tainted_dest(self):
        self.assertTrue(self._v(
            "<?php move_uploaded_file($_FILES['x']['tmp_name'], 'up/' . $_GET['n']);",
            "path_traversal"))

    def test_copy_tainted_source(self):
        self.assertTrue(self._v("<?php copy($_GET['s'], '/tmp/x');", "path_traversal"))

    def test_rename_tainted_dest(self):
        self.assertTrue(self._v("<?php rename('/tmp/x', $_GET['d']);", "path_traversal"))

    # --- path traversal: negatives ---
    def test_file_put_contents_data_arg_clean(self):
        self.assertEqual(self._v("<?php file_put_contents('log.txt', $_POST['x']);",
                                 "path_traversal"), [])

    def test_tmp_name_import_clean(self):
        self.assertEqual(self._v("<?php $h = fopen($_FILES['csv']['tmp_name'], 'r');",
                                 "path_traversal"), [])

    def test_basename_clean(self):
        self.assertEqual(self._v("<?php readfile(basename($_GET['f']));", "path_traversal"), [])

    def test_int_cast_clean(self):
        self.assertEqual(self._v("<?php readfile((int)$_GET['f']);", "path_traversal"), [])

    def test_url_fetch_not_traversal(self):
        self.assertEqual(self._v('<?php echo file_get_contents("https://api/?q=" . $_GET["q"]);',
                                 "path_traversal"), [])

    def test_constant_path_clean(self):
        self.assertEqual(self._v("<?php readfile('config.ini');", "path_traversal"), [])

    def test_new_File_not_a_sink(self):
        self.assertEqual(self._v("<?php $x = new File($_GET['f']);", "path_traversal"), [])

    # --- open redirect: positives ---
    def test_redirect_concat(self):
        got = [(f.line, f.param, f.method)
               for f in PhpAnalyzer("native").analyze("x.php",
               "<?php header('Location: ' . $_GET['url']);") if f.vuln == "open_redirect"]
        self.assertTrue(got)
        self.assertEqual((got[0][1], got[0][2]), ("url", "GET"))   # param+method for live proof

    def test_redirect_interpolated(self):
        self.assertTrue(self._v('<?php header("Location: $_GET[url]");', "open_redirect"))

    def test_redirect_slash_prefix(self):
        self.assertTrue(self._v("<?php header('Location: /' . $_GET['p']);", "open_redirect"))

    def test_redirect_scheme_prefix(self):
        self.assertTrue(self._v("<?php header('Location: http://' . $_GET['h']);", "open_redirect"))

    def test_redirect_one_hop_variable(self):
        self.assertTrue(self._v("<?php $u = $_GET['url']; header('Location: ' . $u);",
                                "open_redirect"))

    # --- open redirect: negatives ---
    def test_redirect_onsite_path_clean(self):
        self.assertEqual(self._v("<?php header('Location: view.php?id=' . $_GET['id']);",
                                 "open_redirect"), [])

    def test_redirect_onsite_one_hop_clean(self):
        self.assertEqual(self._v(
            "<?php $u = 'view.php?id=' . $_GET['id']; header(\"Location: $u\");",
            "open_redirect"), [])

    def test_non_location_header_clean(self):
        self.assertEqual(self._v("<?php header('Content-Type: ' . $_GET['t']);",
                                 "open_redirect"), [])

    def test_redirect_urlencode_clean(self):
        self.assertEqual(self._v("<?php header('Location: ' . urlencode($_GET['u']));",
                                 "open_redirect"), [])

    def test_redirect_server_referer_clean(self):
        self.assertEqual(self._v("<?php header('Location: ' . $_SERVER['HTTP_REFERER']);",
                                 "open_redirect"), [])

    # --- precision rework: prefix walker, source exclusion, map lookup, helpers ---
    def test_redirect_constant_prefix_before_taint_clean(self):
        # A fixed host constant precedes the taint -> the target start is not
        # attacker-controlled (BASE_URL/item.php?id=... is on-site).
        self.assertEqual(
            self._v("<?php header('Location: ' . BASE_URL . '/item.php?id=' . $_GET['id']);",
                    "open_redirect"), [])

    def test_redirect_reassignment_to_tainted_fires(self):
        # First assignment is a safe literal, but a later plain '=' puts user input
        # at the start: the redirect is open.
        self.assertTrue(self._v(
            "<?php $u = 'index.php'; if (isset($_GET['n'])) { $u = $_GET['n']; } "
            "header(\"Location: $u\");", "open_redirect"))

    def test_redirect_via_variable_holding_whole_header_fires(self):
        self.assertTrue(self._v("<?php $t = 'Location: ' . $_GET['u']; header($t);",
                                 "open_redirect"))

    def test_redirect_helper_open_fires(self):
        self.assertTrue(self._v(
            "<?php function go($u){ header('Location: ' . $u); } go($_GET['n']);",
            "open_redirect"))

    def test_redirect_helper_onsite_clean(self):
        self.assertEqual(self._v(
            "<?php function go($u){ header('Location: ' . $u); } go('view.php?id=' . $_GET['n']);",
            "open_redirect"), [])

    def test_map_lookup_into_constant_table_clean(self):
        # Tainted value is only an array key into a fixed table; the resolved value
        # set is constant, so the file read is not a traversal.
        self.assertEqual(self._v(
            "<?php $d = array('a' => 'x.md'); $f = $d[$_GET['k']]; readfile($f);",
            "path_traversal"), [])

    def test_php_input_body_read_clean(self):
        # file_get_contents('php://input') reads the request body; the path is a
        # fixed wrapper, not a traversable path.
        self.assertEqual(self._v("<?php $j = file_get_contents('php://input');",
                                 "path_traversal"), [])

    def test_php_filter_wrapper_with_taint_fires(self):
        # A tainted segment after a wrapper prefix is still a local-file traversal.
        self.assertTrue(self._v('<?php readfile("php://filter/" . $_GET["f"]);',
                                "path_traversal"))

    def test_files_upload_name_only_clean(self):
        # $_FILES is excluded for traversal (upload handling is its own class).
        self.assertEqual(self._v(
            "<?php $e = $_FILES['u']['name']; rename('/t/x', '/w/' . $e);",
            "path_traversal"), [])

    def test_files_mixed_with_get_still_fires(self):
        # $_FILES is skipped, but a $_GET segment in the same path still taints it.
        self.assertTrue(self._v(
            "<?php move_uploaded_file($_FILES['x']['tmp_name'], "
            "'up/' . $_FILES['x']['name'] . $_GET['d']);", "path_traversal"))

    def test_realpath_base_check_clean(self):
        # Resolving the path and checking it stays under a base directory is the
        # documented traversal fix.
        self.assertEqual(self._v(
            "<?php function g($f){ $p = realpath($f); if (strpos($p, '/base/') === 0) "
            "{ readfile($p); } } g($_GET['f']);", "path_traversal"), [])

    def test_realpath_negated_base_check_clean(self):
        # The more common guard: bail out unless the resolved path is under the base.
        self.assertEqual(self._v(
            "<?php $p = realpath($_GET['f']); if (strpos($p, $base) !== 0) { die(); } "
            "readfile($p);", "path_traversal"), [])

    def test_php_input_json_into_path_fires(self):
        # The body is read, decoded, and a field drives a file read: a traversal.
        self.assertTrue(self._v(
            "<?php $d = json_decode(file_get_contents('php://input'), true); "
            "readfile($d['file']);", "path_traversal"))

    def test_files_mixed_with_get_fires(self):
        # $_FILES is skipped for traversal, but a $_GET segment in the same path taints it.
        self.assertTrue(self._v(
            "<?php $p = 'up/' . $_FILES['f']['name'] . $_GET['d']; "
            "move_uploaded_file($_FILES['f']['tmp_name'], $p);", "path_traversal"))

    def test_path_variant_local_or_url_fires(self):
        # One assignment is a URL fetch, another a local path: the local one fires.
        self.assertTrue(self._v(
            "<?php $f = 'https://x/' . $_GET['q']; if ($c) { $f = $_GET['f']; } readfile($f);",
            "path_traversal"))

    def test_server_pathinfo_include_still_fires(self):
        # file_inclusion (an existing class) must not regress: $_SERVER['PATH_INFO']
        # is a path source for inclusion even though it is excluded for open redirect.
        self.assertTrue(self._v("<?php $f = $_SERVER['PATH_INFO']; include $f;",
                                "file_inclusion"))

    def test_redirect_get_then_server_fallback_fires(self):
        # A conditional fallback to $_SERVER sanitizes the live value, but the $_GET
        # path still makes the redirect open.
        self.assertTrue(self._v(
            "<?php $u = $_GET['back']; if (!$u) { $u = $_SERVER['HTTP_REFERER']; } "
            "header(\"Location: $u\");", "open_redirect"))

    def test_redirect_helper_literal_default_fires(self):
        # The only recorded RHS in the helper is a literal default; the tainted value
        # arrives via the parameter, so the redirect is still open.
        self.assertTrue(self._v(
            "<?php function go($u){ if (!$u) { $u = 'index.php'; } header(\"Location: $u\"); } "
            "go($_GET['n']);", "open_redirect"))

    def test_curly_interp_header_no_crash(self):
        # ${name} / a trailing $ in a double-quoted string must not raise.
        self.assertEqual(self._v(
            '<?php header("Content-Disposition: attachment; filename=${name}");',
            "open_redirect"), [])
        self.assertEqual(self._v('<?php header("Location: $");', "open_redirect"), [])

    # --- flow-sensitive assignment tracking (the value AS OF the sink line) ---
    def test_redirect_reassigned_to_literal_clean(self):
        self.assertEqual(self._v(
            "<?php $u = $_GET['u']; $u = 'index.php'; header(\"Location: $u\");",
            "open_redirect"), [])

    def test_redirect_reassigned_to_sanitizer_clean(self):
        self.assertEqual(self._v(
            "<?php $u = $_GET['u']; $u = urlencode($u); header(\"Location: $u\");",
            "open_redirect"), [])

    def test_redirect_literal_then_append_onsite_clean(self):
        self.assertEqual(self._v(
            "<?php $u = 'view.php?id='; $u .= $_GET['id']; header(\"Location: $u\");",
            "open_redirect"), [])

    def test_redirect_taint_then_onsite_prepend_clean(self):
        self.assertEqual(self._v(
            "<?php $u = $_GET['id']; $u = 'view.php?id=' . $u; header(\"Location: $u\");",
            "open_redirect"), [])

    def test_redirect_only_the_open_assignment_fires(self):
        # First redirect sees the open value; the second sees an on-site reassignment.
        self.assertEqual(self._v(
            "<?php $u = $_GET['x']; header(\"Location: $u\"); "
            "$u = 'item.php?id=' . $_GET['id']; header(\"Location: $u\");",
            "open_redirect"), [1])

    def test_redirect_ternary_branches_clean(self):
        self.assertEqual(self._v(
            "<?php $u = isset($_GET['id']) ? 'view.php?id=' . $_GET['id'] : 'index.php'; "
            "header(\"Location: $u\");", "open_redirect"), [])

    def test_redirect_empty_then_append_taint_fires(self):
        self.assertTrue(self._v(
            "<?php $u = ''; $u .= $_GET['u']; header(\"Location: $u\");", "open_redirect"))

    def test_redirect_get_then_server_via_helper_fires(self):
        self.assertTrue(self._v(
            "<?php function go($u){ header(\"Location: $u\"); } "
            "$u = $_GET['back']; if (!$u) { $u = $_SERVER['HTTP_REFERER']; } go($u);",
            "open_redirect"))

    def test_path_two_variable_mixed_source_fires(self):
        # $_FILES name (excluded) plus $_POST dir (a real path source) in one value.
        self.assertTrue(self._v(
            "<?php $n = $_FILES['f']['name']; $d = $_POST['dir']; $t = 'up/' . $d . '/' . $n; "
            "move_uploaded_file($_FILES['f']['tmp_name'], $t);", "path_traversal"))

    def test_sanitized_var_does_not_mask_other_tainted_var_xss(self):
        # A fully sanitized variable (urlencode) in the concatenation must still be
        # skipped so a second, unsanitized tainted variable taints the value — the
        # whole-RHS path/redirect handling must not break the fully-sanitized skip.
        self.assertTrue(self._v(
            "<?php $u = isset($_GET['x']) ? trim($_GET['x']) : ''; $sb = $_GET['s']; "
            "$p = 'userlist.php?u=' . urlencode($u) . '&s=' . $sb; echo $p;", "xss"))

    # --- default-then-override: a var first assigned inside a block keeps the
    #     in-block sanitization (the other path was the clean default) ---
    def test_default_then_sanitized_override_clean(self):
        self.assertEqual(self._v(
            "<?php $p = 'home'; if (isset($_GET['p'])) { $p = basename($_GET['p']); } "
            "readfile('pages/' . $p);", "path_traversal"), [])

    def test_default_then_files_override_clean(self):
        self.assertEqual(self._v(
            "<?php $n = ''; if ($_FILES['f']['size'] > 0) { $n = $_FILES['f']['name']; } "
            "move_uploaded_file($_FILES['f']['tmp_name'], 'up/' . $n);", "path_traversal"), [])

    def test_default_then_mixed_branches_fires(self):
        # One branch sanitizes, the other passes raw request input -> still vulnerable.
        self.assertTrue(self._v(
            "<?php $f = 'x'; if ($a) { $f = basename($_GET['f']); } else { $f = $_GET['g']; } "
            "readfile($f);", "path_traversal"))

    # --- two distinct tainted variables, one wrapped, in one path value ---
    def test_path_distinct_vars_one_wrapped_fires(self):
        self.assertTrue(self._v(
            "<?php $n = $_GET['n']; $d = $_GET['d']; $p = $d . '/' . basename($n); "
            "readfile($p);", "path_traversal"))

    def test_path_inline_ternary_sanitized_clean(self):
        self.assertEqual(self._v(
            "<?php $p = isset($_GET['p']) ? basename($_GET['p']) : 'home'; "
            "readfile(\"pages/$p.txt\");", "path_traversal"), [])

    # --- parenthesised inline ternary inside a concatenation ---
    def test_redirect_parenthesised_ternary_onsite_clean(self):
        self.assertEqual(self._v(
            "<?php header('Location: ' . (isset($_GET['id']) ? 'view.php?id=' . $_GET['id'] "
            ": 'index.php'));", "open_redirect"), [])

    def test_redirect_parenthesised_ternary_open_fires(self):
        self.assertTrue(self._v(
            "<?php header('Location: ' . (isset($_GET['u']) ? $_GET['u'] : 'index.php'));",
            "open_redirect"))

    def test_redirect_ternary_with_static_method_clean(self):
        # The :: scope-resolution operator must not be read as the ternary colon.
        self.assertEqual(self._v(
            "<?php $c = 1; header('Location: ' . ($c ? 'view.php?id=' . Foo::enc($_GET['id']) "
            ": 'index.php'));", "open_redirect"), [])

    # --- performance: sequential .= inside blocks must not blow up, and the cap
    #     must not drop the only open/tainted redirect variant ---
    def test_many_appends_perf_and_open_variant_kept(self):
        import time
        src = ("<?php $u = 'a.php'; if ($c) { $u = 'b.php'; } "
               "if (isset($_GET['u'])) { $u = $_GET['u']; } $q = '?x=1';"
               + "".join(f"if ($a{i}) {{ $q .= '&k{i}=' . $_GET['k{i}']; }}" for i in range(6))
               + 'header("Location: $u$q");')
        t = time.time()
        res = self._v(src, "open_redirect")
        self.assertLess(time.time() - t, 5.0)
        self.assertTrue(res)   # the open $_GET['u'] variant survives the cap

    def test_many_sequential_appends_terminate_fast(self):
        import time
        src = ("<?php $s = '';"
               + "".join(f"if ($a{i}) {{ $s .= 'x' . $_GET['p{i}']; }}" for i in range(40))
               + 'header("Location: $s");')
        t = time.time()
        self._v(src, "open_redirect")
        self.assertLess(time.time() - t, 5.0)


from unittest import mock                                    # noqa: E402
from sbvf.sast import php_ast                                 # noqa: E402


def _php_with(mode, src, path="x.php", fw="php-native"):
    """Analyze *src* with SBVF_PHP_PARSER forced to *mode*; returns (findings, analyzer)."""
    with mock.patch.dict(os.environ, {"SBVF_PHP_PARSER": mode}):
        a = PhpAnalyzer(fw)
        return a.analyze(path, src), a


class TestPhpSinkArgPosition(unittest.TestCase):
    """4.3: only the dangerous argument of a multi-argument sink is checked, so a
    tainted connection handle or a bound-parameter array is not an injection.
    Runs on whichever parser is active (lexer in the stdlib CI matrix)."""

    def _php(self, src, fw="php-native"):
        return PhpAnalyzer(fw).analyze("x.php", src)

    def test_tainted_connection_constant_query_is_clean(self):
        src = "<?php mysqli_query($_GET['c'], \"SELECT 1\");"
        self.assertEqual([f for f in self._php(src) if f.vuln == "sqli"], [])

    def test_tainted_query_argument_reported_with_param(self):
        src = "<?php mysqli_query($conn, \"SELECT * FROM t WHERE id=\" . $_GET['id']);"
        sq = [f for f in self._php(src) if f.vuln == "sqli"]
        self.assertEqual(len(sq), 1)
        self.assertEqual((sq[0].param, sq[0].method), ("id", "GET"))

    def test_laravel_bound_parameters_are_clean(self):
        src = ("<?php $rows = DB::select(\"select * from users where id = ?\", "
               "[$_GET['id']]);")
        self.assertEqual([f for f in self._php(src, "laravel") if f.vuln == "sqli"], [])

    def test_laravel_raw_concatenation_still_reported(self):
        src = "<?php $rows = DB::select(\"select * from users where id = \" . $_GET['id']);"
        self.assertIn("sqli", {f.vuln for f in self._php(src, "laravel")})

    def test_pg_query_one_and_two_argument_forms(self):
        self.assertIn("sqli", {f.vuln for f in self._php(
            "<?php pg_query(\"SELECT \" . $_GET['x']);")})
        self.assertIn("sqli", {f.vuln for f in self._php(
            "<?php pg_query($db, \"SELECT \" . $_GET['x']);")})
        self.assertNotIn("sqli", {f.vuln for f in self._php(
            "<?php pg_query($_GET['db'], \"SELECT 1\");")})

    def test_exec_output_argument_is_not_the_command(self):
        src = "<?php $out = $_GET['o']; exec(\"ls -l\", $out);"
        self.assertNotIn("command_injection", {f.vuln for f in self._php(src)})
        src = "<?php exec(\"ls \" . $_GET['d'], $out);"
        self.assertIn("command_injection", {f.vuln for f in self._php(src)})

    def test_escaped_quote_in_earlier_arg_does_not_hide_the_sink(self):
        # An escaped quote inside a string argument must not end the string early:
        # the comma inside "a, b" would otherwise split the call and _sink_arg would
        # pick the wrong (untainted) piece, losing the SQLi (lexer-path regression).
        src = ("<?php mysqli_query($c, \"SELECT \\\"a, b\\\" FROM t WHERE id=\" "
               ". $_GET['id']);")
        sq = [f for f in self._php(src) if f.vuln == "sqli"]
        self.assertEqual(len(sq), 1)
        self.assertEqual((sq[0].param, sq[0].method), ("id", "GET"))
        # Control: an escaped quote in the query does not invent a finding when the
        # query is a constant (tainted connection handle only).
        safe = "<?php mysqli_query($_GET['c'], \"SELECT \\\"a, b\\\" FROM t\");"
        self.assertEqual([f for f in self._php(safe) if f.vuln == "sqli"], [])

    def test_paren_inside_string_arg_does_not_truncate_the_sink(self):
        # A ')' inside a string argument must not close the call's parenthesis
        # region early — that dropped the concatenated tainted tail and hid the SQLi.
        src = ("<?php mysqli_query($c, \"SELECT * FROM t WHERE a=')' AND id=\" "
               ". $_GET['id']);")
        sq = [f for f in self._php(src) if f.vuln == "sqli"]
        self.assertEqual(len(sq), 1)
        self.assertEqual((sq[0].param, sq[0].method), ("id", "GET"))

    def test_paren_inside_sanitizer_string_does_not_swallow_taint(self):
        # A '(' inside the sanitizer's own string argument must not extend its region
        # across the concatenated tainted value, which would wrongly mark it clean.
        src = "<?php echo htmlspecialchars(\"Name (\") . $_GET['n'];"
        self.assertIn("xss", {f.vuln for f in self._php(src)})

    def test_escaped_char_in_or_guard_does_not_suppress_the_sink(self):
        # The '||' makes the guard non-sanitizing (taint can reach the body via the
        # $admin branch), so the SQLi must fire. An escaped backslash before the '||'
        # must not hide it and let the guard read as a pure && validation chain.
        src = ("<?php if (is_numeric($_GET['id']) && $s == \"\\\\\" || $admin) "
               "{ mysqli_query($c, \"SELECT * FROM t WHERE id=\" . $_GET['id']); }")
        self.assertIn("sqli", {f.vuln for f in self._php(src)})


class TestPhpParserMode(unittest.TestCase):
    """SBVF_PHP_PARSER selection; runs without tree-sitter installed."""

    def test_lexer_mode_never_uses_treesitter(self):
        _f, a = _php_with("lexer", "<?php echo 1;")
        self.assertEqual(a.parser_used, "lexer")

    def test_invalid_mode_rejected(self):
        with self.assertRaises(ValueError):
            _php_with("bogus", "<?php echo 1;")

    def test_forced_treesitter_without_extra_raises(self):
        if php_ast.available():
            self.skipTest("tree-sitter is installed")
        with self.assertRaises(RuntimeError):
            _php_with("treesitter", "<?php echo 1;")


@unittest.skipUnless(php_ast.available(), "tree-sitter extra not installed (pip install sbvf[php])")
class TestPhpTreeSitter(unittest.TestCase):
    """4.3: structure the brace-counting lexer gets wrong, recovered by tree-sitter."""

    def _ts(self, src, path="x.php"):
        return _php_with("treesitter", src, path)

    def test_brace_inside_string_does_not_truncate_function(self):
        # The lexer ends run() at the "}" inside the string, so the sink below it
        # is lost from the summary and the call site is missed.
        src = ("<?php\nfunction run($c, $v) {\n    $banner = \"}\";\n"
               "    mysqli_query($c, \"SELECT * FROM t WHERE id=\" . $v);\n}\n"
               "run($conn, $_GET['id']);\n")
        findings, a = self._ts(src)
        self.assertEqual(a.parser_used, "treesitter")
        self.assertIn(("sqli", 6), {(f.vuln, f.line) for f in findings})

    def test_default_value_parameter_does_not_hide_later_params(self):
        # The lexer's \([^)]*\) stops at array(), so $v is never a parameter.
        src = ("<?php\nfunction q($opts = array(), $v = null) {\n"
               "    mysqli_query($c, \"SELECT * FROM t WHERE id=\" . $v);\n}\n"
               "q([], $_GET['id']);\n")
        findings, _a = self._ts(src)
        self.assertIn(("sqli", 5), {(f.vuln, f.line) for f in findings})

    def test_typed_and_variadic_params(self):
        src = "<?php function f(?int $a, array &$b = [], string ...$rest): void { }"
        with mock.patch.dict(os.environ, {"SBVF_PHP_PARSER": "treesitter"}):
            fns = php_ast.parse(src).functions()
        self.assertEqual([(f.name, f.params) for f in fns], [("f", ["$a", "$b", "$rest"])])

    def test_function_range_ignores_braces_in_comments(self):
        src = ("<?php\nclass C {\n  // } stray\n  public function show($id) {\n"
               "    /* { */ $x = 1;\n  }\n  public function other() { }\n}\n")
        _f, a = self._ts(src)
        self.assertEqual(a._func_ranges, [("show", 4, 6), ("other", 7, 7)])

    def test_split_args_handles_escaped_quotes(self):
        with mock.patch.dict(os.environ, {"SBVF_PHP_PARSER": "treesitter"}):
            args = php_ast.split_args('($c, "a, \\"b)" . $v /* note */)')
        self.assertEqual(args, ["$c", '"a, \\"b)" . $v'])

    def test_parse_error_falls_back_to_lexer(self):
        findings, a = self._ts("<?php mysqli_query($c, \"SELECT \" . $_GET['id']); function (")
        self.assertEqual(a.parser_used, "lexer")
        self.assertIn("sqli", {f.vuln for f in findings})

    def test_blade_templates_stay_on_lexer(self):
        _f, a = self._ts("<p>{!! $x !!}</p>", path="v.blade.php")
        self.assertEqual(a.parser_used, "lexer")


class TestParamRecovery(unittest.TestCase):
    """The PHP analyzer records the request parameter + method behind each finding,
    both directly and through an intermediate variable."""

    def test_direct_and_via_variable(self):
        src = ("<?php\n"
               "$id = $_GET['id'];\n"
               "mysqli_query($c, \"SELECT * FROM u WHERE id=\" . $id);\n"
               "echo $_GET['name'];\n"
               "system('ping ' . $_POST['host']);\n"
               "?>")
        got = {f.vuln: (f.param, f.method)
               for f in PhpAnalyzer("php-native").analyze("p.php", src)}
        self.assertEqual(got["sqli"], ("id", "GET"))       # recovered through $id
        self.assertEqual(got["xss"], ("name", "GET"))      # recovered directly
        self.assertEqual(got["command_injection"], ("host", "POST"))


class TestDeriveEndpoints(unittest.TestCase):
    """The static->dynamic bridge turns GET-reachable, file-routed PHP findings
    into endpoints and holds everything else back as static-only."""

    def test_native_php_sample(self):
        res = scan_path(os.path.join(SAMPLES, "php_native"))
        eps, skipped = derive_endpoints(res["findings"])
        got = {(e.path, e.param, e.vuln) for e in eps}
        self.assertIn(("/vuln.php", "id", "sqli"), got)
        self.assertIn(("/vuln.php", "name", "xss"), got)
        self.assertIn(("/vuln.php", "host", "command_injection"), got)   # now confirmable
        # code injection / file inclusion are not dynamically confirmable -> static-only
        skip_classes = {s["vuln"] for s in skipped}
        self.assertEqual(skip_classes, {"code_injection", "file_inclusion"})

    def test_framework_routes_static_only_without_route(self):
        # Laravel is now a routed framework (4.5): a controller finding is only
        # confirmable when its route can be recovered. With no routes table and no
        # recoverable handler, it stays static-only.
        findings = [{"vuln": "sqli", "file": "app/Http/Controllers/X.php",
                     "framework": "laravel", "method": "GET", "param": "id",
                     "function": "show", "location": "app/Http/Controllers/X.php:10"}]
        eps, skipped = derive_endpoints(findings)
        self.assertEqual(eps, [])
        self.assertIn("no URL route found", skipped[0]["reason"])

    def test_web_root_strip(self):
        findings = [{"vuln": "xss", "file": "public/search.php",
                     "framework": "php-native", "method": "GET", "param": "q",
                     "location": "public/search.php:3"}]
        eps, _ = derive_endpoints(findings, strip_prefix="public")
        self.assertEqual(eps[0].path, "/search.php")

    def test_time_based_twin_added_only_for_sqli(self):
        # Strict live confirmation pairs every SQLi endpoint with a time-based
        # (blind) twin; other classes are untouched. The twin is NOT a research
        # class (it is added here, after derive_endpoints), so the experiments and
        # the external runner never drive it.
        from sbvf.sast.confirm import _with_time_based
        eps = [ExternalEndpoint("/a", "id", "sqli", method="GET", where="query"),
               ExternalEndpoint("/b", "q", "xss", method="GET", where="query")]
        out = _with_time_based(eps)
        got = {(e.path, e.vuln) for e in out}
        self.assertIn(("/a", "sqli"), got)
        self.assertIn(("/a", "sqli_time"), got)       # twin for the SQLi point
        self.assertNotIn(("/b", "sqli_time"), got)    # no twin for XSS
        self.assertEqual(len(out), 3)
        # the twin inherits the endpoint's location/param/method
        twin = next(e for e in out if e.vuln == "sqli_time")
        self.assertEqual((twin.path, twin.param, twin.method, twin.where),
                         ("/a", "id", "GET", "query"))


class TestLaravelRoutes(unittest.TestCase):
    """Improvement 4.5: Laravel route recovery (routes/web.php) + request-param
    recovery from $request accessors turn controller findings into endpoints."""

    def setUp(self):
        self.root = os.path.join(SAMPLES, "php_laravel")
        self.r = scan_path(self.root)

    def test_controller_finding_has_function_and_param(self):
        # the SQLi in UserController::show() carries its method name and the
        # request parameter recovered from $request->input('name').
        sqli = [f for f in self.r["findings"]
                if f["vuln"] == "sqli" and f.get("function") == "show"]
        self.assertTrue(sqli)
        self.assertEqual(sqli[0]["param"], "name")

    def test_routes_extracted(self):
        routes = extract_routes(self.root)
        paths = {r.path for lst in routes.values() for r in lst}
        self.assertIn("/users", paths)

    def test_findings_become_endpoints(self):
        routes = extract_routes(self.root)
        eps, _ = derive_endpoints(self.r["findings"], routes=routes)
        got = {(e.path, e.param, e.vuln) for e in eps}
        self.assertIn(("/users", "name", "sqli"), got)
        self.assertIn(("/users", "host", "command_injection"), got)

    def test_dedup(self):
        f = {"vuln": "sqli", "file": "a.php", "framework": "php-native",
             "method": "GET", "param": "id", "location": "a.php:1"}
        eps, _ = derive_endpoints([f, dict(f, location="a.php:9")])
        self.assertEqual(len(eps), 1)


class TestGuidedDynamicConfirmation(unittest.TestCase):
    """End-to-end: endpoints derived from a static finding are confirmed by the
    search algorithms against a live app (the in-process testbed stands in for a
    scanned open-source PHP app, whose file paths map to these routes)."""

    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), app.H)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        time.sleep(0.2)
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def test_sast_finding_is_dynamically_confirmed(self):
        # A static finding at xss/reflect_raw.php?q=  (file path -> route).
        findings = [{"vuln": "xss", "file": "xss/reflect_raw",
                     "framework": "php-native", "method": "GET", "param": "q",
                     "location": "xss/reflect_raw:1"}]
        eps, _ = derive_endpoints(findings)
        self.assertEqual(len(eps), 1)
        report = run_external(self.base, eps, runs=1, budget=200,
                              methods={"GA": ALGORITHMS["GA"]})
        self.assertEqual(report[0]["methods"]["GA"]["detections"], 1)

    def test_safe_endpoint_not_confirmed(self):
        findings = [{"vuln": "xss", "file": "xss/safe", "framework": "php-native",
                     "method": "GET", "param": "q", "location": "xss/safe:1"}]
        eps, _ = derive_endpoints(findings)
        report = run_external(self.base, eps, runs=1, budget=200,
                              methods={"GA": ALGORITHMS["GA"]})
        self.assertEqual(report[0]["methods"]["GA"]["detections"], 0)


def _project(files):
    """Write {relative path: source} into a fresh temp dir; return the dir object."""
    tmp = tempfile.TemporaryDirectory()
    for rel, src in files.items():
        path = os.path.join(tmp.name, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(textwrap.dedent(src))
    return tmp


class TestPythonRoutes(unittest.TestCase):
    """Route recovery for Django urls.py and FastAPI decorators (read statically)."""

    def test_django_sample(self):
        routes = extract_routes(os.path.join(SAMPLES, "python_django"))
        r = routes[("views", "profile")][0]
        self.assertEqual(r.path, "/profile/1/")
        self.assertEqual(r.path_params, ("uid",))

    def test_fastapi_sample(self):
        routes = extract_routes(os.path.join(SAMPLES, "python_fastapi"))
        r = routes[("main", "get_user")][0]
        self.assertEqual((r.path, r.methods), ("/user", ("GET",)))

    def test_django_include_prefix(self):
        with _project({
            "site/urls.py": """
                from django.urls import path, include
                urlpatterns = [path("shop/", include("shop.urls"))]
            """,
            "shop/urls.py": """
                from django.urls import path
                from .views import item
                urlpatterns = [path("item/<slug:s>/", item)]
            """,
            "shop/views.py": "def item(request, s):\n    pass\n",
        }) as root:
            r = extract_routes(root)[("shop/views", "item")][0]
            self.assertEqual(r.path, "/shop/item/1/")

    def test_fastapi_router_prefixes(self):
        with _project({
            "main.py": """
                from fastapi import FastAPI
                from . import users
                app = FastAPI()
                app.include_router(users.router, prefix="/v1")
            """,
            "users.py": """
                from fastapi import APIRouter
                router = APIRouter(prefix="/users")
                @router.get("/{uid}/search")
                def search(uid: int, q: str):
                    pass
            """,
        }) as root:
            r = extract_routes(root)[("users", "search")][0]
            self.assertEqual(r.path, "/v1/users/1/search")
            self.assertEqual(r.path_params, ("uid",))


class TestDerivePythonEndpoints(unittest.TestCase):
    def _derive(self, sample):
        root = os.path.join(SAMPLES, sample)
        return derive_endpoints(scan_path(root)["findings"], routes=extract_routes(root))

    def test_django_sample(self):
        eps, _ = self._derive("python_django")
        self.assertEqual({(e.path, e.param, e.vuln) for e in eps},
                         {("/profile/1/", "name", "sqli"), ("/profile/1/", "name", "xss"),
                          ("/go/", "next", "open_redirect")})

    def test_fastapi_sample(self):
        eps, _ = self._derive("python_fastapi")
        self.assertEqual({(e.path, e.param, e.vuln) for e in eps},
                         {("/user", "name", "sqli"), ("/user", "name", "xss"),
                          ("/run", "cmd", "command_injection")})

    def test_path_param_becomes_path_endpoint(self):
        with _project({"main.py": """
            import sqlite3
            from fastapi import FastAPI
            app = FastAPI()
            @app.get("/u/{uid}")
            def h(uid: str):
                sqlite3.connect("x").cursor().execute("SELECT * FROM t WHERE id=" + uid)
        """}) as root:
            eps, _ = derive_endpoints(scan_path(root)["findings"],
                                      routes=extract_routes(root))
            self.assertEqual(len(eps), 1)
            e = eps[0]
            self.assertEqual((e.vuln, e.where, e.path_template), ("sqli", "path", "/u/__SBVF__"))

    def test_post_only_route_is_static_only(self):
        with _project({"main.py": """
            from fastapi import FastAPI
            from fastapi.responses import HTMLResponse
            app = FastAPI()
            @app.post("/echo")
            def echo(q: str):
                return HTMLResponse(q)
        """}) as root:
            eps, skipped = derive_endpoints(scan_path(root)["findings"],
                                            routes=extract_routes(root))
            self.assertEqual(eps, [])
            self.assertIn("does not accept GET", skipped[0]["reason"])


class TestGuidedPythonConfirmation(unittest.TestCase):
    """End-to-end on Python stacks: a Django/FastAPI project is scanned
    statically, its route table recovered, and the derived endpoint confirmed by
    the search against a live server serving those routes."""

    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), app.H)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        time.sleep(0.2)
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def _confirm(self, files, algo):
        with _project(files) as root:
            eps, _ = derive_endpoints(scan_path(root)["findings"],
                                      routes=extract_routes(root))
        self.assertEqual(len(eps), 1)
        report = run_external(self.base, eps, runs=1, budget=200,
                              methods={algo: ALGORITHMS[algo]})
        return eps[0], report[0]["methods"][algo]["detections"]

    def test_django_xss_route_confirmed(self):
        ep, hits = self._confirm({
            "manage.py": "",
            "urls.py": """
                from django.urls import path
                from . import views
                urlpatterns = [path("xss/reflect_raw", views.search)]
            """,
            "views.py": """
                from django.http import HttpResponse
                def search(request):
                    q = request.GET.get("q")
                    return HttpResponse("<p>" + q + "</p>")
            """,
        }, "GA")
        self.assertEqual((ep.path, ep.param, ep.vuln), ("/xss/reflect_raw", "q", "xss"))
        self.assertEqual(hits, 1)

    def test_fastapi_sqli_route_confirmed(self):
        ep, hits = self._confirm({"main.py": """
            import sqlite3
            from fastapi import FastAPI
            app = FastAPI()
            @app.get("/sqli/error")
            def lookup(name: str):
                cur = sqlite3.connect("x.db").cursor()
                cur.execute("SELECT * FROM users WHERE name = '" + name + "'")
        """}, "CS")
        self.assertEqual((ep.path, ep.param, ep.vuln), ("/sqli/error", "name", "sqli"))
        self.assertEqual(hits, 1)


class TestRepoURLs(unittest.TestCase):
    """Remote scans accept only GitHub, GitLab and Bitbucket https URLs."""

    def test_accepted_and_normalised(self):
        from sbvf.sast.repo import normalize_repo_url as n
        self.assertEqual(n("https://github.com/o/r/tree/main/src"), "https://github.com/o/r.git")
        self.assertEqual(n("github.com/o/r.git"), "https://github.com/o/r.git")
        self.assertEqual(n("https://gitlab.com/g/sub/p/-/blob/main/x.py"),
                         "https://gitlab.com/g/sub/p.git")
        self.assertEqual(n("https://bitbucket.org/ws/r/src/main/"), "https://bitbucket.org/ws/r.git")

    def test_rejected(self):
        from sbvf.sast.repo import RepoURLError, normalize_repo_url
        for bad in ("https://evil.com/o/r", "https://github.com.evil.com/o/r",
                    "http://github.com/o/r", "https://u:p@github.com/o/r",
                    "git@github.com:o/r.git", "https://github.com:444/o/r",
                    "file:///etc/passwd", "https://github.com/o", "https://github.com/-o/r"):
            with self.assertRaises(RepoURLError, msg=bad):
                normalize_repo_url(bad)

    def test_local_vs_remote(self):
        from sbvf.sast.repo import is_repo_url
        self.assertTrue(is_repo_url("https://github.com/o/r"))
        self.assertTrue(is_repo_url("gitlab.com/g/p"))
        self.assertFalse(is_repo_url(r"C:\projects\app"))
        self.assertFalse(is_repo_url("testbed/sast_samples/php_native"))

    def test_self_hosted_gitlab_via_env(self):
        import os
        from unittest import mock
        from sbvf.sast.repo import RepoURLError, normalize_repo_url, is_repo_url
        host = "gitlab.corp.example.com"
        # Rejected by default (no env var set).
        with self.assertRaises(RepoURLError):
            normalize_repo_url(f"https://{host}/group/repo")
        # Accepted, GitLab-style (nested groups + "/-/" separator) once added.
        with mock.patch.dict(os.environ, {"SBVF_EXTRA_GIT_HOSTS": f"other.test, {host}"}):
            self.assertEqual(
                normalize_repo_url(f"https://{host}/group/sub/repo/-/tree/main"),
                f"https://{host}/group/sub/repo.git")
            self.assertEqual(normalize_repo_url(f"{host}/g/p.git"),
                             f"https://{host}/g/p.git")
            self.assertTrue(is_repo_url(f"https://{host}/g/p"))
            # http:// and credentials are still refused on the extra host.
            with self.assertRaises(RepoURLError):
                normalize_repo_url(f"http://{host}/g/p")
            with self.assertRaises(RepoURLError):
                normalize_repo_url(f"https://u:p@{host}/g/p")

    def test_excludes_agent_worktrees(self):
        import os, tempfile
        from sbvf.sast.detect import iter_source_files
        root = tempfile.mkdtemp(prefix="sbvf_prune_")
        try:
            def w(rel, text="x = 1\n"):
                full = os.path.join(root, *rel.split("/"))
                os.makedirs(os.path.dirname(full), exist_ok=True)
                with open(full, "w", encoding="utf-8") as fh:
                    fh.write(text)
            w("app.py")                       # real source -> kept
            w(".claude/agents/helper.py")     # agent config dir -> skipped by name
            # An agent git worktree under an arbitrarily-named folder: a linked
            # worktree carries a .git *file* at its root -> skipped as nested repo.
            w("agent-run-7/.git", "gitdir: /somewhere/.git/worktrees/agent-run-7\n")
            w("agent-run-7/leaked.py")
            found = {os.path.relpath(f, root).replace("\\", "/")
                     for f in iter_source_files(root)}
            self.assertEqual(found, {"app.py"})
        finally:
            from sbvf.sast.repo import remove_tree
            remove_tree(root)

    def test_list_and_checkout_branches(self):
        import os, shutil, subprocess, tempfile
        from sbvf.sast.repo import (list_branches, checkout_branch, remove_tree,
                                    RepoURLError)
        if not shutil.which("git"):
            self.skipTest("git not installed")
        base = tempfile.mkdtemp(prefix="sbvf_branch_")
        src, clone = os.path.join(base, "src"), os.path.join(base, "clone")

        def git(cwd, *args):
            subprocess.run(["git", "-C", cwd, *args], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        try:
            os.makedirs(src)
            subprocess.run(["git", "init", "-q", src], check=True)
            git(src, "config", "user.email", "t@t.t")
            git(src, "config", "user.name", "t")
            git(src, "symbolic-ref", "HEAD", "refs/heads/main")
            with open(os.path.join(src, "a.py"), "w") as fh:
                fh.write("x = 1\n")
            git(src, "add", "-A"); git(src, "commit", "-q", "-m", "init")
            git(src, "checkout", "-q", "-b", "feature")
            with open(os.path.join(src, "feature_only.py"), "w") as fh:
                fh.write("y = 2\n")
            git(src, "add", "-A"); git(src, "commit", "-q", "-m", "feat")
            git(src, "checkout", "-q", "main")
            subprocess.run(["git", "clone", "-q", "--no-single-branch", src, clone],
                           check=True)

            branches, current = list_branches(clone)
            self.assertEqual(current, "main")
            self.assertEqual(set(branches), {"main", "feature"})   # no bogus "origin"

            checkout_branch(clone, "feature")
            self.assertTrue(os.path.isfile(os.path.join(clone, "feature_only.py")))

            for bad in ("--evil", "", "a..b", "-x"):
                with self.assertRaises(RepoURLError):
                    checkout_branch(clone, bad)
        finally:
            remove_tree(base)

    def test_parse_ls_remote(self):
        from sbvf.sast.repo import _parse_ls_remote
        # Symref present -> default branch first, then the rest in order, deduped.
        out = ("ref: refs/heads/main\tHEAD\n"
               "deadbeef\tHEAD\n"
               "1111111\trefs/heads/feature/x\n"
               "2222222\trefs/heads/main\n"
               "3333333\trefs/heads/dev\n"
               "4444444\trefs/tags/v1.0\n"          # tag: ignored
               "5555555\trefs/tags/v1.0^{}\n"       # peeled tag: ignored
               "6666666\trefs/pull/7/head\n")       # PR ref: ignored
        branches, default = _parse_ls_remote(out)
        self.assertEqual(default, "main")
        self.assertEqual(branches, ["main", "feature/x", "dev"])

    def test_parse_ls_remote_no_symref(self):
        from sbvf.sast.repo import _parse_ls_remote
        # No HEAD symref: default is "" and branches keep their advertised order.
        out = ("a\trefs/heads/alpha\n"
               "b\trefs/heads/beta\n")
        branches, default = _parse_ls_remote(out)
        self.assertEqual(default, "")
        self.assertEqual(branches, ["alpha", "beta"])

    def test_parse_ls_remote_empty_and_junk(self):
        from sbvf.sast.repo import _parse_ls_remote
        self.assertEqual(_parse_ls_remote(""), ([], ""))
        self.assertEqual(_parse_ls_remote(None), ([], ""))
        # A stray non-heads HEAD symref and a malformed line contribute nothing.
        out = ("ref: refs/remotes/origin/main\tHEAD\n"
               "no-tab-here\n"
               "c\trefs/heads/ok\n")
        branches, default = _parse_ls_remote(out)
        self.assertEqual(default, "")
        self.assertEqual(branches, ["ok"])

    def test_parse_ls_remote_default_not_in_heads(self):
        from sbvf.sast.repo import _parse_ls_remote
        # Symref names a branch whose head line wasn't advertised: it is NOT injected
        # into the list (only reordered when actually present), but still reported.
        out = "ref: refs/heads/trunk\tHEAD\nx\trefs/heads/side\n"
        branches, default = _parse_ls_remote(out)
        self.assertEqual(default, "trunk")
        self.assertEqual(branches, ["side"])

    def test_parse_ls_remote_keeps_odd_and_nonascii_names(self):
        from sbvf.sast.repo import _parse_ls_remote
        # Names are NOT filtered here (clone_repo validates the one it clones); a
        # non-ASCII branch name and an odd one are both offered. A non-ASCII *tag*
        # is still dropped for not being a head.
        out = ("1\trefs/heads/fix#12\n"
               "2\trefs/heads/fonctionnalit\u00e9\n"
               "3\trefs/tags/v\u00e9\n")
        branches, default = _parse_ls_remote(out)
        self.assertEqual(default, "")
        self.assertEqual(branches, ["fix#12", "fonctionnalit\u00e9"])

    def test_clone_repo_branch_argv(self):
        from unittest import mock
        from sbvf.sast import repo
        captured = {}

        class _OKProc:
            pid = -1
            returncode = 0
            def communicate(self, timeout=None):
                return ("", "")

        def fake_popen(cmd, *a, **k):
            captured["cmd"] = cmd
            return _OKProc()

        # No watcher interference: disable the size cap for this call.
        with mock.patch.object(repo, "CLONE_MAX_MB", 0), \
             mock.patch.object(repo.subprocess, "Popen", side_effect=fake_popen):
            dest = repo.clone_repo("https://github.com/o/r", branch="feature/x")
        try:
            cmd = captured["cmd"]
            self.assertIn("--single-branch", cmd)
            i = cmd.index("--branch")
            self.assertEqual(cmd[i + 1], "feature/x")
            self.assertNotIn("--no-single-branch", cmd)
            self.assertEqual(cmd[-1], dest, "destination must be the last argv element")
            # A default-branch clone omits --branch but stays single-branch.
            captured.clear()
            with mock.patch.object(repo, "CLONE_MAX_MB", 0), \
                 mock.patch.object(repo.subprocess, "Popen", side_effect=fake_popen):
                dest2 = repo.clone_repo("https://github.com/o/r")
            self.assertIn("--single-branch", captured["cmd"])
            self.assertNotIn("--branch", captured["cmd"])
            repo.remove_tree(dest2)
        finally:
            repo.remove_tree(dest)

    def test_clone_repo_rejects_bad_branch_without_running_git(self):
        from unittest import mock
        from sbvf.sast import repo
        from sbvf.sast.repo import RepoURLError
        called = []
        with mock.patch.object(repo.subprocess, "Popen",
                               side_effect=lambda *a, **k: called.append(1)):
            for bad in ("--evil", "", "a..b", "-x", "foo bar"):
                with self.assertRaises(RepoURLError):
                    repo.clone_repo("https://github.com/o/r", branch=bad)
        self.assertEqual(called, [], "git ran before the branch name was validated")

    def test_local_git_branches_and_nondestructive_export(self):
        import os, shutil, subprocess, tempfile
        from sbvf.sast.repo import (is_git_repo, list_branches, export_branch,
                                    remove_tree, RepoURLError)
        if not shutil.which("git"):
            self.skipTest("git not installed")
        base = tempfile.mkdtemp(prefix="sbvf_localbr_")
        src = os.path.join(base, "src")

        def git(*args):
            subprocess.run(["git", "-C", src, *args], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            os.makedirs(src)
            subprocess.run(["git", "init", "-q", src], check=True)
            git("config", "user.email", "t@t.t"); git("config", "user.name", "t")
            git("symbolic-ref", "HEAD", "refs/heads/main")
            with open(os.path.join(src, "a.py"), "w") as fh:
                fh.write("x = 1\n")
            git("add", "-A"); git("commit", "-q", "-m", "init")
            git("checkout", "-q", "-b", "feature")
            with open(os.path.join(src, "feature_only.py"), "w") as fh:
                fh.write("y = 2\n")
            git("add", "-A"); git("commit", "-q", "-m", "feat")
            git("checkout", "-q", "main")

            self.assertTrue(is_git_repo(src))
            self.assertFalse(is_git_repo(base))                 # plain dir, not a repo
            branches, current = list_branches(src)              # local heads, no clone
            self.assertEqual(current, "main")
            self.assertEqual(set(branches), {"main", "feature"})

            exp = export_branch(src, "feature")
            try:
                self.assertTrue(os.path.isfile(os.path.join(exp, "feature_only.py")))
                # the user's own working tree is untouched: still on main, no leak
                self.assertFalse(os.path.isfile(os.path.join(src, "feature_only.py")))
                head = open(os.path.join(src, ".git", "HEAD")).read().strip()
                self.assertTrue(head.endswith("main"))
            finally:
                remove_tree(exp)
            with self.assertRaises(RepoURLError):
                export_branch(src, "--evil")
        finally:
            remove_tree(base)

    def test_credentials_gating(self):
        import os
        from unittest import mock
        from sbvf.sast.repo import _wants_credentials
        selfhosted = "internal.test"          # a reserved, non-routable placeholder host
        with mock.patch.dict(os.environ, {"SBVF_EXTRA_GIT_HOSTS": selfhosted},
                             clear=False):
            os.environ.pop("SBVF_GIT_USE_CREDENTIALS", None)
            self.assertTrue(_wants_credentials(selfhosted))                # self-hosted
            self.assertFalse(_wants_credentials("github.com"))             # public, no flag
            os.environ["SBVF_GIT_USE_CREDENTIALS"] = "1"
            self.assertTrue(_wants_credentials("github.com"))              # flag enables all

    @unittest.skipUnless(os.environ.get("SBVF_NET_TESTS"), "set SBVF_NET_TESTS=1 for network tests")
    def test_real_github_clone(self):
        from sbvf.sast.repo import clone_repo, remove_tree
        d = clone_repo("https://github.com/stamparm/DSVW")
        try:
            self.assertGreaterEqual(len(scan_path(d)["findings"]), 5)
        finally:
            remove_tree(d)
        self.assertFalse(os.path.exists(d))


class TestHttpServerApps(unittest.TestCase):
    """Stdlib http.server apps (e.g. DSVW): self.path is a source, taint flows
    through helper calls, wfile.write / Location headers are sinks."""

    SRC = textwrap.dedent('''
        import http.server, urllib.parse
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                path, query = self.path.split("?", 1)
                params = dict(urllib.parse.parse_qsl(query))
                status, cursor = 200, db.cursor()
                cursor.execute("SELECT * FROM t WHERE id=" + params["id"])
                self.send_header("Location", params["next"])
                self.wfile.write(("<p>%s</p>" % params["q"]).encode())
                self.wfile.write(str(len(params)).encode())
        class NotAHandler:
            def run(self):
                open(self.path)
    ''')

    def test_sources_sinks_and_helpers(self):
        got = {(f.vuln, f.line) for f in PythonAnalyzer("python-native").analyze("a.py", self.SRC)}
        self.assertEqual(got, {("sqli", 8), ("open_redirect", 9), ("xss", 10)})

    def test_tuple_assignment_is_element_wise(self):
        src = ("def v(request):\n"
               "    safe, name = 'x', request.GET['n']\n"
               "    HttpResponse(safe)\n"
               "    HttpResponse(name)\n")
        got = [f.line for f in PythonAnalyzer("django").analyze("v.py", src)]
        self.assertEqual(got, [4])


# --- Node.js: Express and NestJS ----------------------------------------------------

from sbvf.sast.js import JsAnalyzer, lex                       # noqa: E402


class TestExpress(unittest.TestCase):
    def setUp(self):
        self.r = scan_path(os.path.join(SAMPLES, "node_express"))

    def test_framework_detected(self):
        self.assertEqual(self.r["frameworks"]["node"], "express")

    def test_all_planted_found_no_false_positives(self):
        self.assertEqual(_vulns(self.r), {
            ("xss", 13), ("command_injection", 17), ("path_traversal", 21),
            ("open_redirect", 27), ("code_injection", 31),   # app.js
            ("xss", 36), ("xss", 40),                        # Handlebars + Pug render
            ("sqli", 9), ("sqli", 14),                       # routes/users.js
        })

    def test_template_engines(self):
        by_line = {f["line"]: f["sink"] for f in self.r["findings"] if f["vuln"] == "xss"}
        self.assertIn("profile.hbs", by_line[36])        # {{{ }}} Handlebars
        self.assertIn("Handlebars", by_line[36])
        self.assertIn("card.pug", by_line[40])           # != Pug
        self.assertIn("Pug", by_line[40])

    def test_param_and_method(self):
        got = {(f["vuln"], f["line"]): (f["param"], f["method"]) for f in self.r["findings"]}
        self.assertEqual(got[("sqli", 9)], ("name", "GET"))      # const { name } = req.query
        self.assertEqual(got[("sqli", 14)], ("id", "PATH"))      # req.params.id
        self.assertEqual(got[("code_injection", 31)], ("expr", "POST"))


class TestNestJS(unittest.TestCase):
    def setUp(self):
        self.r = scan_path(os.path.join(SAMPLES, "node_nestjs"))

    def test_framework_detected(self):
        self.assertEqual(self.r["frameworks"]["node"], "nestjs")

    def test_all_planted_found_no_false_positives(self):
        got = {(f["vuln"], f["line"], f["function"]) for f in self.r["findings"]}
        self.assertEqual(got, {("sqli", 14, "search"), ("xss", 19, "greet"),
                               ("sqli", 24, "findOne"), ("command_injection", 29, "run")})


class TestJsLexer(unittest.TestCase):
    def test_regex_template_and_asi(self):
        src = textwrap.dedent("""
            const re = /[}{'"]/g
            const msg = `a ${ {x: '}'}.x } b`
            const total = a
              .filter(Boolean)
              .length
            app.get('/x', (req, res) => {
              res.send(req.query.q)
            })
        """)
        stmts, blocks = lex(src)
        texts = [s.text for s in stmts if not s.is_header]
        self.assertTrue(any(t.startswith("const total") and ".length" in t for t in texts))
        route = [b for b in blocks if b.route]
        self.assertEqual(route[0].route, ("app", "GET", "/x"))
        inner = [s for s in stmts if s.text.startswith("res.send")][0]
        self.assertIs(inner.block, route[0])

    def test_decorators_attach_to_method(self):
        src = "@Controller('a')\nexport class A {\n  @Get(':id')\n  one(@Param('id') id: string) {\n    return id\n  }\n}\n"
        _, blocks = lex(src)
        cls = [b for b in blocks if b.kind == "class"][0]
        meth = [b for b in blocks if b.name == "one"][0]
        self.assertEqual(cls.decorators, ["@Controller('a')"])
        self.assertEqual(meth.decorators, ["@Get(':id')"])
        self.assertIs(meth.parent, cls)

    def test_scopes_do_not_leak_between_handlers(self):
        src = ("app.get('/a', (req, res) => { const q = req.query.q; res.send('ok') })\n"
               "app.get('/b', (req, res) => { const q = 'static'; res.send('<p>' + q) })\n")
        self.assertEqual(JsAnalyzer("express").analyze("a.js", src), [])

    def test_identifier_inside_string_is_not_a_use(self):
        src = ("module.exports.bulk = function (req, res) {\n"
               "  var products = serialize.unserialize(req.files.p.data)\n"
               "  res.redirect('/app/products')\n"
               "}\n")
        got = [(f.vuln, f.line) for f in JsAnalyzer("express").analyze("a.js", src)]
        self.assertEqual(got, [("code_injection", 2)])      # not the constant redirect

    def test_commonjs_handlers_get_their_own_scope(self):
        src = ("module.exports.a = function (req, res) { var query = req.body.q }\n"
               "module.exports.b = function (req, res) { res.send('<p>' + query) }\n")
        self.assertEqual(JsAnalyzer("express").analyze("a.js", src), [])

    def test_mathjs_and_node_serialize_rce(self):
        src = ("app.post('/c', (req, res) => { res.json(mathjs.eval(req.body.eqn)) })\n"
               "app.post('/u', (req, res) => { serialize.unserialize(req.body.blob) })\n")
        got = {f.vuln for f in JsAnalyzer("express").analyze("a.js", src)}
        self.assertEqual(got, {"code_injection"})

    def test_ejs_raw_output_vs_escaped(self):
        with _project({
            "package.json": '{"dependencies": {"express": "4"}}',
            "app.js": ("const app = require('express')()\n"
                       "app.get('/p', (req, res) => {\n"
                       "  res.render('raw', { output: { term: req.query.q } })\n"
                       "})\n"
                       "app.get('/s', (req, res) => {\n"
                       "  res.render('safe', { output: { term: req.query.q } })\n"
                       "})\n"),
            "views/raw.ejs": "<h1>\n  Results: <%- output.term %>\n</h1>\n",
            "views/safe.ejs": "<h1>Results: <%= output.term %></h1>\n",
        }) as root:
            r = scan_path(root)
            got = [(f["vuln"], f["line"], f["param"]) for f in r["findings"]]
            self.assertEqual(got, [("xss", 3, "q")])
            self.assertIn("views/raw.ejs:2", r["findings"][0]["sink"])

    def test_regex_exec_is_not_command_injection(self):
        src = ("const cp = require('child_process')\n"
               "app.get('/a', (req, res) => { const m = /(\\d+)/.exec(req.query.q); res.json(m) })\n")
        self.assertEqual(JsAnalyzer("express").analyze("a.js", src), [])


class TestNodeRoutesAndBridge(unittest.TestCase):
    def _derive(self, sample):
        root = os.path.join(SAMPLES, sample)
        return derive_endpoints(scan_path(root)["findings"], routes=extract_routes(root))

    def test_express_mount_prefix(self):
        routes = extract_routes(os.path.join(SAMPLES, "node_express"))
        self.assertEqual(routes[("routes/users", "@L7")][0].path, "/users")
        self.assertEqual(routes[("routes/users", "@L13")][0].path_params, ("id",))

    def test_nest_global_and_controller_prefix(self):
        routes = extract_routes(os.path.join(SAMPLES, "node_nestjs"))
        r = routes[("src/users/users.controller", "findOne")][0]
        self.assertEqual((r.path, r.template), ("/api/users/1", "/api/users/:id"))

    def test_derived_endpoints(self):
        eps, _ = self._derive("node_express")
        self.assertEqual({(e.path, e.param, e.vuln, e.method, e.where) for e in eps}, {
            ("/search", "q", "xss", "GET", "query"),
            ("/profile", "bio", "xss", "GET", "query"),      # Handlebars render
            ("/card", "name", "xss", "GET", "query"),        # Pug render
            ("/ping", "host", "command_injection", "GET", "query"),
            ("/go", "next", "open_redirect", "GET", "query"),
            ("/users", "name", "sqli", "GET", "query"),
            ("/users/1", "id", "sqli", "GET", "path"),       # URL path segment
        })
        byp = {e.path: e for e in eps}
        self.assertEqual(byp["/users/1"].path_template, "/users/__SBVF__")

        eps, _ = self._derive("node_nestjs")
        self.assertEqual({(e.path, e.param, e.vuln, e.method, e.where) for e in eps}, {
            ("/api/users/search", "name", "sqli", "GET", "query"),
            ("/api/users/greet", "who", "xss", "GET", "query"),
            ("/api/users/1", "id", "sqli", "GET", "path"),
            ("/api/users/run", "cmd", "command_injection", "POST", "body"),
        })

    def test_named_handler_in_other_module(self):
        with _project({
            "package.json": '{"dependencies": {"express": "4"}}',
            "app.js": ("const express = require('express')\n"
                       "const h = require('./handlers')\n"
                       "const app = express()\n"
                       "app.get('/find', h.find)\n"),
            "handlers.js": ("exports.find = (req, res) => {\n"
                            "  res.send('<b>' + req.query.term + '</b>')\n"
                            "}\n"),
        }) as root:
            eps, _ = derive_endpoints(scan_path(root)["findings"], routes=extract_routes(root))
            self.assertEqual([(e.path, e.param, e.vuln) for e in eps], [("/find", "term", "xss")])


class TestGuidedNodeConfirmation(unittest.TestCase):
    """End-to-end on Node stacks: Express and NestJS projects are scanned
    statically, their routes recovered, and the derived endpoints confirmed by
    the search against a live server serving those routes."""

    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), app.H)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        time.sleep(0.2)
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def _confirm(self, files, algo):
        with _project(files) as root:
            eps, _ = derive_endpoints(scan_path(root)["findings"],
                                      routes=extract_routes(root))
        self.assertEqual(len(eps), 1)
        report = run_external(self.base, eps, runs=1, budget=200,
                              methods={algo: ALGORITHMS[algo]})
        return eps[0], report[0]["methods"][algo]["detections"]

    def test_express_xss_route_confirmed(self):
        ep, hits = self._confirm({
            "package.json": '{"dependencies": {"express": "4"}}',
            "server.js": ("const express = require('express')\n"
                          "const app = express()\n"
                          "const xss = express.Router()\n"
                          "app.use('/xss', xss)\n"
                          "xss.get('/reflect_raw', (req, res) => {\n"
                          "  const { q } = req.query\n"
                          "  res.send(`<p>${q}</p>`)\n"
                          "})\n"),
        }, "GA")
        self.assertEqual((ep.path, ep.param, ep.vuln), ("/xss/reflect_raw", "q", "xss"))
        self.assertEqual(hits, 1)

    def test_nest_sqli_route_confirmed(self):
        ep, hits = self._confirm({
            "package.json": '{"dependencies": {"@nestjs/core": "10"}}',
            "src/sqli.controller.ts": (
                "import { Controller, Get, Query } from '@nestjs/common'\n"
                "@Controller('sqli')\n"
                "export class SqliController {\n"
                "  constructor(private readonly db: DataSource) {}\n"
                "  @Get('error')\n"
                "  find(@Query('name') name: string) {\n"
                "    return this.db.query(\"SELECT * FROM users WHERE name = '\" + name + \"'\")\n"
                "  }\n"
                "}\n"),
        }, "CS")
        self.assertEqual((ep.path, ep.param, ep.vuln), ("/sqli/error", "name", "sqli"))
        self.assertEqual(hits, 1)


# --- dynamic confirmation of command injection / redirect / POST / path -------------

def _shell_echoes_marker(value: str) -> bool:
    """Faithfully model `exec('ping ' + value)`: a shell runs the injected
    `echo <marker>` after a metacharacter, so the marker reaches the output. No
    real shell is spawned -- this mirrors the behaviour deterministically."""
    for sep in (";", "|", "&&", "&", "`", "$("):
        if sep in value:
            tail = value.split(sep, 1)[1]
            if CMDI_MARKER in tail:
                return True
    return "`echo %s`" % CMDI_MARKER in value or "$(echo %s)" % CMDI_MARKER in value


class _VulnMock(BaseHTTPRequestHandler):
    """A deterministic 'vulnerable' app exercising each injection site/class."""

    def log_message(self, *a):
        pass

    def _reply(self, status, body, headers=None):
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        seg = urllib.parse.unquote(parsed.path.strip("/").split("/")[-1])
        q = urllib.parse.parse_qs(parsed.query)
        path = parsed.path
        if path.startswith("/exec"):                       # command injection (query)
            val = q.get("host", [""])[0]
            return self._reply(200, "PING ok\n" + (CMDI_MARKER if _shell_echoes_marker(val) else ""))
        if path.startswith("/redirect"):                   # open redirect (query), no-follow
            return self._reply(302, "", {"Location": q.get("next", [""])[0]})
        if path.startswith("/item/"):                      # SQLi via URL path segment
            body = "sqlite3.OperationalError: near syntax error" if "'" in seg else "row"
            return self._reply(200, body)
        return self._reply(404, "nope")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(length).decode())
        if self.path.startswith("/run"):                   # command injection (POST body)
            val = form.get("cmd", [""])[0]
            return self._reply(200, "run\n" + (CMDI_MARKER if _shell_echoes_marker(val) else ""))
        return self._reply(404, "nope")


class TestDynamicConfirmation(unittest.TestCase):
    """The search confirms command injection, open redirect, POST-body and
    URL-path-segment injections against a deterministic vulnerable mock."""

    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), _VulnMock)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        time.sleep(0.2)
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def _run(self, ep, algo="GA", budget=300):
        rep = run_external(self.base, [ep], runs=1, budget=budget,
                           methods={algo: ALGORITHMS[algo]})
        return rep[0]["methods"][algo]["detections"]

    def test_command_injection_query(self):
        ep = ExternalEndpoint("/exec", "host", "command_injection", method="GET", where="query")
        self.assertEqual(self._run(ep), 1)

    def test_command_injection_post_body(self):
        ep = ExternalEndpoint("/run", "cmd", "command_injection", method="POST", where="body")
        self.assertEqual(self._run(ep), 1)

    def test_open_redirect_query(self):
        ep = ExternalEndpoint("/redirect", "next", "open_redirect", method="GET", where="query")
        self.assertEqual(self._run(ep, algo="CS"), 1)

    def test_sqli_url_path_segment(self):
        ep = ExternalEndpoint("/item/1", "id", "sqli", method="GET", where="path",
                              path_template="/item/__SBVF__")
        self.assertEqual(self._run(ep, algo="RS"), 1)

    def test_no_false_positive_on_safe_redirect(self):
        # an app that ignores `next` and never sets Location is not confirmed
        class _Safe(_VulnMock):
            def do_GET(self):
                self._reply(200, "home")
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _Safe)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        time.sleep(0.1)
        try:
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            ep = ExternalEndpoint("/redirect", "next", "open_redirect", where="query")
            rep = run_external(base, [ep], runs=1, budget=120,
                               methods={"GA": ALGORITHMS["GA"]})
            self.assertEqual(rep[0]["methods"]["GA"]["detections"], 0)
        finally:
            srv.shutdown()
            srv.server_close()


# --- live Node.js runner (opt-in: set SBVF_NODE_TESTS=1; needs node on PATH) --------

def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _wait_port(port: int, timeout: float = 20.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def _node_available() -> bool:
    try:
        subprocess.run(["node", "--version"], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=True)
        return True
    except (OSError, subprocess.CalledProcessError):
        return False


@unittest.skipUnless(os.environ.get("SBVF_NODE_TESTS") and _node_available(),
                     "set SBVF_NODE_TESTS=1 and install Node.js for live-runner tests")
class TestLiveNodeRunner(unittest.TestCase):
    """Launch a real Node.js process locally and confirm a derived endpoint
    against it with the search -- the full static-guided flow end to end."""

    def _launch(self, files, start):
        tmp = tempfile.TemporaryDirectory()
        for rel, src in files.items():
            path = os.path.join(tmp.name, rel)
            os.makedirs(os.path.dirname(path) or tmp.name, exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(textwrap.dedent(src))
        proc, base = self._spawn(tmp.name, start)
        return proc, base, tmp

    def _spawn(self, app_dir, start):
        port = _free_port()
        env = dict(os.environ, PORT=str(port), HOST="127.0.0.1")
        proc = subprocess.Popen(start, cwd=app_dir, env=env, shell=True,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if not _wait_port(port):
            proc.kill()
            self.skipTest("the Node app did not come up")
        return proc, f"http://127.0.0.1:{port}"

    def _stop(self, proc, tmp):
        try:
            if os.name == "nt":
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            else:
                proc.terminate()
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
        tmp.cleanup()

    def test_builtin_http_command_injection(self):
        # No npm needed: a real Node http server, intentionally vulnerable, that
        # emulates the shell result deterministically (no child process spawned).
        proc, base, tmp = self._launch({"app.js": """
            const http = require('http');
            const MARK = 'SBVFcmdi7r3';
            http.createServer((req, res) => {
              const u = new URL(req.url, 'http://x');
              if (u.pathname === '/exec') {
                const host = u.searchParams.get('host') || '';
                const ran = /[;|&`$(]/.test(host) && host.includes('echo ' + MARK);
                res.end('PING ' + (ran ? MARK : 'ok'));
              } else { res.statusCode = 404; res.end('no'); }
            }).listen(process.env.PORT, '127.0.0.1');
        """}, "node app.js")
        try:
            ep = ExternalEndpoint("/exec", "host", "command_injection")
            rep = run_external(base, [ep], runs=1, budget=300,
                               methods={"GA": ALGORITHMS["GA"]})
            self.assertEqual(rep[0]["methods"]["GA"]["detections"], 1)
        finally:
            self._stop(proc, tmp)

    def test_express_from_sast_end_to_end(self):
        # Full flow: npm install express -> launch -> static scan -> derive -> search.
        files = {
            "package.json": '{"name":"t","private":true,'
                            '"dependencies":{"express":"^4.19.2"}}',
            "server.js": """
                const express = require('express');
                const app = express();
                app.get('/search', (req, res) => {
                  res.send('<h1>' + req.query.q + '</h1>');   // reflected XSS
                });
                app.listen(process.env.PORT || 3000, '127.0.0.1');
            """,
        }
        tmp = tempfile.TemporaryDirectory()
        for rel, src in files.items():
            with open(os.path.join(tmp.name, rel), "w", encoding="utf-8") as fh:
                fh.write(textwrap.dedent(src))
        from sbvf.sast import noderun
        ok, msg = noderun.install_deps(tmp.name, timeout=240)
        if not ok:
            tmp.cleanup()
            self.skipTest(f"npm install unavailable: {msg}")
        eps, _ = derive_endpoints(scan_path(tmp.name)["findings"],
                                  routes=extract_routes(tmp.name))
        self.assertTrue(any(e.path == "/search" and e.vuln == "xss" for e in eps))
        # launch in the SAME dir that now has node_modules from the install above
        proc, base = self._spawn(tmp.name, noderun.detect_start(tmp.name))
        try:
            rep = run_external(base, [e for e in eps if e.path == "/search"],
                               runs=1, budget=200, methods={"GA": ALGORITHMS["GA"]})
            self.assertEqual(rep[0]["methods"]["GA"]["detections"], 1)
        finally:
            self._stop(proc, tmp)


class TestIDOR(unittest.TestCase):
    """IDOR (OWASP A01): a request-controlled id reaching a by-id data fetch with
    no ownership/authorization check. Guarded handlers must not be flagged."""

    def _v(self, fw, src, name="a"):
        ext = ".py" if fw in ("django", "fastapi", "python-native") else \
              (".php" if "php" in fw else ".ts" if fw == "nestjs" else ".js")
        mod = {"django": PythonAnalyzer, "fastapi": PythonAnalyzer,
               "nestjs": JsAnalyzer, "express": JsAnalyzer, "laravel": PhpAnalyzer}[fw]
        return [f.vuln for f in mod(fw).analyze(name + ext, textwrap.dedent(src))]

    def test_django_objects_get(self):
        self.assertIn("idor", self._v("django",
            "def view(request, oid):\n    o = Order.objects.get(pk=oid)\n    return o\n"))

    def test_django_scoped_is_safe(self):
        self.assertNotIn("idor", self._v("django",
            "def view(request, oid):\n    o = Order.objects.get(pk=oid, user=request.user)\n    return o\n"))

    def test_django_decorator_guard_is_safe(self):
        self.assertNotIn("idor", self._v("django",
            "@permission_required('x')\ndef view(request, oid):\n    return Order.objects.get(pk=oid)\n"))

    def test_fastapi_sqlalchemy_get(self):
        self.assertIn("idor", self._v("fastapi",
            "@app.get('/o/{oid}')\ndef view(oid: int):\n    return session.query(Order).get(oid)\n"))

    def test_express_findbyid(self):
        self.assertIn("idor", self._v("express",
            "app.get('/o/:id',(req,res)=>{ res.json(Order.findById(req.params.id)); })\n"))

    def test_express_user_scoped_is_safe(self):
        self.assertNotIn("idor", self._v("express",
            "app.get('/o/:id',(req,res)=>{ res.json(Order.findOne({_id:req.params.id,userId:req.user.id})); })\n"))

    def test_nest_useguards_is_safe(self):
        self.assertNotIn("idor", self._v("nestjs",
            "@Controller('o')\nexport class C {\n  @UseGuards(AuthGuard)\n  @Get(':id')\n"
            "  one(@Param('id') id: string){ return this.repo.findOne(id); }\n}\n"))

    def test_nest_unguarded_is_flagged(self):
        self.assertIn("idor", self._v("nestjs",
            "@Controller('o')\nexport class C {\n  @Get(':id')\n"
            "  one(@Param('id') id: string){ return this.repo.findOne(id); }\n}\n"))

    def test_laravel_find(self):
        self.assertIn("idor", self._v("laravel",
            "<?php class C { function show(){ $id=request()->input('id'); return Order::findOrFail($id); } }"))

    def test_laravel_auth_is_safe(self):
        self.assertNotIn("idor", self._v("laravel",
            "<?php class C { function show(){ $id=request()->input('id'); "
            "return Order::where('user_id', auth()->id())->findOrFail($id); } }"))

    def test_bundled_django_sample(self):
        r = scan_path(os.path.join(SAMPLES, "idor_django"))
        self.assertEqual(r["frameworks"]["python"], "django")
        self.assertEqual([(f["vuln"], f["line"]) for f in r["findings"]], [("idor", 13)])

    def test_idor_metadata_in_report(self):
        fs = PythonAnalyzer("django").analyze(
            "v.py", "def view(request, oid):\n    return Order.objects.get(pk=oid)\n")
        d = fs[0].to_dict()
        self.assertEqual(d["cwe"], "CWE-639")
        self.assertTrue(d["impact"] and d["fix"] and d["how_in"])

    def test_idor_bridges_to_dynamic_endpoints(self):
        # A routed IDOR finding is handed to the search two ways: as IDOR (enumerate
        # object ids as a low-privilege user) and as a missing-authentication probe
        # (is the same record served with no identity -> a public endpoint).
        with _project({
            "manage.py": "", "urls.py": "from django.urls import path\nfrom . import views\n"
            "urlpatterns=[path('orders/<int:oid>/', views.get_order)]\n",
            "views.py": "def get_order(request, oid):\n    return Order.objects.get(pk=oid)\n",
        }) as root:
            eps, skipped = derive_endpoints(scan_path(root)["findings"], routes=extract_routes(root))
            self.assertEqual(sorted({e.vuln for e in eps}), ["idor", "missing_auth"])
            for e in eps:
                self.assertEqual((e.where, e.param), ("path", "oid"))
                self.assertEqual(e.path_template, "/orders/__SBVF__/")


class TestIDORPrecision(unittest.TestCase):
    """Regression tests for the IDOR guard precision fixes (code-review findings):
    the guard must reflect a real authorization action or a query scoped to the
    user, not the mere presence of a common variable name."""

    def _py(self, s):
        return [f.vuln for f in PythonAnalyzer("django").analyze("v.py", textwrap.dedent(s))]

    def _js(self, s):
        return [f.vuln for f in JsAnalyzer("express").analyze("a.js", textwrap.dedent(s))]

    def _php(self, s):
        return [(f.vuln, f.line) for f in PhpAnalyzer("laravel").analyze("C.php", textwrap.dedent(s))]

    def test_py_common_var_name_no_longer_suppresses(self):
        self.assertIn("idor", self._py(
            "def view(request, oid):\n    account = oid\n    return Thing.objects.get(pk=oid)\n"))

    def test_py_comparison_no_longer_suppresses(self):
        self.assertIn("idor", self._py(
            "def view(request, oid):\n    if user == oid:\n        pass\n    return T.objects.get(pk=oid)\n"))

    def test_py_scoped_fetch_still_safe(self):
        self.assertNotIn("idor", self._py(
            "def view(request, oid):\n    return Order.objects.get(pk=oid, user=request.user)\n"))

    def test_js_id_variable_named_userid_is_flagged(self):
        self.assertIn("idor", self._js(
            "app.get('/u/:id',(req,res)=>{ const userId=req.params.id; res.json(User.findById(userId)); })\n"))

    def test_js_outer_guard_covers_nested_callback(self):
        self.assertNotIn("idor", self._js(
            "app.get('/o/:id',(req,res)=>{ if(!req.user) return res.sendStatus(401);\n"
            "  db.q((e)=>{ Order.findById(req.params.id); }); })\n"))

    def test_js_scoped_query_is_safe(self):
        self.assertNotIn("idor", self._js(
            "app.get('/o/:id',(req,res)=>{ res.json(Order.findOne({_id:req.params.id, userId:req.user.id})); })\n"))

    def test_php_guard_is_per_method(self):
        got = self._php(
            "<?php\nclass Ctrl {\n"
            "  public function show() { $id=request()->input('id'); return Order::findOrFail($id); }\n"
            "  public function mine() { $id=request()->input('id'); return Order::where('user_id', auth()->id())->findOrFail($id); }\n}\n")
        self.assertEqual([v for v, _ in got], ["idor"])   # only show(), not mine()

    def test_php_collection_find_not_flagged(self):
        self.assertEqual(self._php(
            "<?php class C { function g(){ $id=$_GET['id']; return collect($rows)->find($id); } }"), [])


class TestCryptoFailures(unittest.TestCase):
    """OWASP A04: pattern rules fire on the vulnerable sample, not on safe code."""

    def setUp(self):
        self.r = scan_path(os.path.join(SAMPLES, "crypto_py"))
        self.src = open(os.path.join(SAMPLES, "crypto_py", "app.py")).read().splitlines()

    def _line(self, needle):
        return next(i for i, l in enumerate(self.src, 1) if needle in l)

    def test_each_rule_fires_on_vulnerable_code(self):
        got = _vulns(self.r)
        self.assertIn(("weak_crypto", self._line("hashlib.md5")), got)
        self.assertIn(("broken_tls", self._line("verify=False")), got)
        self.assertIn(("hardcoded_secret", self._line("SECRET_KEY =")), got)
        self.assertIn(("weak_random", self._line("random.randint")), got)

    def test_safe_counterparts_not_flagged(self):
        self.assertSetEqual(
            {v for v, _ in _vulns(self.r)},
            {"weak_crypto", "broken_tls", "hardcoded_secret", "weak_random"})
        self.assertEqual(len(self.r["findings"]), 4)        # nothing from the safe block

    def test_metadata(self):
        f = {x["vuln"]: x for x in self.r["findings"]}
        self.assertEqual((f["weak_crypto"]["cwe"], f["weak_crypto"]["severity"]), ("CWE-327", "medium"))
        self.assertEqual((f["broken_tls"]["cwe"], f["broken_tls"]["severity"]), ("CWE-295", "high"))
        self.assertEqual((f["hardcoded_secret"]["cwe"], f["hardcoded_secret"]["severity"]), ("CWE-798", "high"))
        self.assertEqual((f["weak_random"]["cwe"], f["weak_random"]["severity"]), ("CWE-338", "medium"))
        for x in f.values():
            self.assertTrue(x["fix"] and x["impact"] and x["owner"] and x["exposure"] and x["how_in"])

    def test_streams_finding_steps(self):
        steps = []
        scan_path(os.path.join(SAMPLES, "crypto_py"), on_step=steps.append)
        self.assertEqual(sum(1 for s in steps if s.kind == "finding"), 4)

    def _scan(self, name, code):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, name), "w") as fh:
                fh.write(code)
            return {f["vuln"] for f in scan_path(d)["findings"]}

    def test_python_variants(self):
        self.assertIn("weak_crypto", self._scan("a.py", "import hashlib\nh = hashlib.sha1(b'x')\n"))
        self.assertIn("weak_crypto", self._scan("a.py", "c = AES.new(k, AES.MODE_ECB)\n"))
        self.assertIn("broken_tls", self._scan("a.py", "import ssl\nc = ssl._create_unverified_context()\n"))
        self.assertIn("weak_random", self._scan("a.py", "import random\ntoken = random.choice('abc')\n"))
        for safe in ("import hashlib\nh = hashlib.sha256(b'x')\n",
                     "import os\nPASSWORD = os.environ.get('PW')\n",
                     "import secrets\ntoken = secrets.token_hex(8)\n",
                     "import requests\nrequests.get(u, verify=True)\n",
                     "h = hashlib.md5(b'x', usedforsecurity=False)\n"):
            self.assertEqual(self._scan("a.py", safe), set(), safe)

    def test_js_variants(self):
        self.assertIn("weak_crypto", self._scan("a.js", "const h = crypto.createHash('md5').update(p).digest('hex');\n"))
        self.assertIn("weak_crypto", self._scan("a.js", "const c = crypto.createCipheriv('aes-128-ecb', k, null);\n"))
        self.assertIn("broken_tls", self._scan("a.js", "const a = new https.Agent({ rejectUnauthorized: false });\n"))
        self.assertIn("broken_tls", self._scan("a.js", "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\n"))
        self.assertIn("hardcoded_secret", self._scan("a.js", "const jwtSecret = 'my-super-secret';\n"))
        self.assertIn("weak_random", self._scan("a.js", "const token = Math.random().toString(36);\n"))
        for safe in ("const h = crypto.createHash('sha256');\n",
                     "const jwtSecret = process.env.JWT_SECRET;\n",
                     "const token = crypto.randomBytes(16).toString('hex');\n",
                     "const x = Math.random() * 10;\n",
                     "const a = new https.Agent({ rejectUnauthorized: true });\n"):
            self.assertEqual(self._scan("a.js", safe), set(), safe)

    def test_php_variants(self):
        self.assertIn("weak_crypto", self._scan("a.php", "<?php $h = md5($pw);\n"))
        self.assertIn("weak_crypto", self._scan("a.php", "<?php $h = sha1($pw);\n"))
        self.assertIn("broken_tls", self._scan("a.php", "<?php curl_setopt($c, CURLOPT_SSL_VERIFYPEER, false);\n"))
        self.assertIn("broken_tls", self._scan("a.php", "<?php curl_setopt($c, CURLOPT_SSL_VERIFYHOST, 0);\n"))
        self.assertIn("hardcoded_secret", self._scan("a.php", "<?php $apiKey = 'abcdef123456';\n"))
        self.assertIn("weak_random", self._scan("a.php", "<?php $token = mt_rand();\n"))
        self.assertIn("weak_random", self._scan("a.php", "<?php $token = uniqid();\n"))
        for safe in ("<?php $h = password_hash($pw, PASSWORD_BCRYPT);\n",
                     "<?php curl_setopt($c, CURLOPT_SSL_VERIFYPEER, true);\n",
                     "<?php $apiKey = getenv('API_KEY');\n",
                     "<?php $token = bin2hex(random_bytes(16));\n"):
            self.assertEqual(self._scan("a.php", safe), set(), safe)

    def test_existing_samples_have_no_crypto_findings(self):
        crypto_vulns = {"weak_crypto", "broken_tls", "hardcoded_secret", "weak_random"}
        for name in os.listdir(SAMPLES):
            if name == "crypto_py":
                continue
            r = scan_path(os.path.join(SAMPLES, name))
            self.assertFalse(
                [f for f in r["findings"] if f["vuln"] in crypto_vulns], name)


class TestCryptoRulePrecision(unittest.TestCase):
    """Regression tests for the A04 code-review findings: hardcoded-secret must
    key off real identifier components, not substrings of ordinary names."""

    def _v(self, line):
        from sbvf.sast.rules import scan_text
        return [f.vuln for f in scan_text("a.py", line)]

    def test_common_identifiers_not_flagged(self):
        for line in ("driver = 'postgresql'", "cache_key = 'user:12345'",
                     "author = 'janedoe2024'", "sort_key = 'created_at'",
                     "archive = 'backups/2024'", "foreign_key = 'orders.id'",
                     "message = 'hello there friend'"):
            self.assertNotIn("hardcoded_secret", self._v(line), line)

    def test_real_secret_names_flagged(self):
        for line in ("api_key = 'AKIA1234567890'", "SECRET_KEY = 'django-insecure-xyz'",
                     "password = 'hunter2secret'", "jwt_secret = 'abc123def456'",
                     "sessionKey = 'abc123def456'"):
            self.assertIn("hardcoded_secret", self._v(line), line)

    def test_weak_random_bare_key_not_context(self):
        # a standalone 'key' is no longer enough context for weak-random
        self.assertNotIn("weak_random", self._v("chosen = random.choice(the_key_list)"))

    def test_laravel_cast_directives_not_secret(self):
        # a secret-named attribute mapped to a framework cast directive (Laravel
        # $casts / casts()) is a cast instruction, not a hardcoded secret.
        for line in ("        'password' => 'hashed',",
                     "        'secret_token' => 'encrypted',",
                     "        'ssn' => 'encrypted:array',",
                     "        'api_key' => 'encrypted:json',"):
            self.assertNotIn("hardcoded_secret", self._v(line), line)

    def test_real_secret_in_array_still_flagged(self):
        # the fix must not suppress a genuine hardcoded secret in array syntax
        for line in ("        'password' => 'hunter2secret',",
                     "        'api_key' => 'AKIA1234567890',"):
            self.assertIn("hardcoded_secret", self._v(line), line)

    def _vf(self, rel, line):
        from sbvf.sast.rules import scan_text
        return [f.vuln for f in scan_text(rel, line)]

    def test_placeholder_values_not_flagged(self):
        # reported FP: a key assigned an obvious placeholder is not a secret.
        for line in ("        'apiKey' => 'your_api_key',",
                     "        'token' => 'changeme',",
                     "        'secret' => '<your-secret-here>',",
                     "        'password' => 'placeholder',"):
            self.assertNotIn("hardcoded_secret", self._v(line), line)

    def test_i18n_message_values_not_flagged(self):
        # reported FP: Arabic/English UI strings in a message catalogue are prose,
        # not secrets -- both by value (whitespace) and by path (messages/ dir).
        rel = "protected/messages/ar/app_messages.php"
        for line in ("    'password' => 'إسم المستخدم أو كلمة السر غير صحيحة',",
                     "    'incorrect_password' => 'كلمة السر غير صحيحة',",
                     "    'password_should_be_strong' => 'يجب أن تحتوي كلمة السر على الأقل',"):
            self.assertNotIn("hardcoded_secret", self._vf(rel, line), line)
        # the whitespace veto also catches a prose value outside a messages dir
        self.assertNotIn("hardcoded_secret",
                         self._v("    'incorrect_password' => 'كلمة السر غير صحيحة',"))

    def test_enum_label_echoing_key_not_flagged(self):
        # reported FP: a const whose value just echoes the key is an enum label.
        for line in ("    const SCENARIO_PASSWORD_CHANGE = 'passwordChange';",
                     "        'password' => 'password',"):
            self.assertNotIn("hardcoded_secret", self._v(line), line)

    def test_test_fixture_tokens_not_flagged(self):
        # reported FP: fake tokens in a test fixture file are not real secrets.
        line = "    'c_device_token' => 'DEADBEEF-0000-4000-8000-FEEDFACE0000',"
        for rel in ("protected/tests/fixtures/api_token.php",
                    "app/__tests__/auth.spec.js", "src/user.test.js"):
            self.assertNotIn("hardcoded_secret", self._vf(rel, line), rel)
        # but the same token in real application code is still flagged
        self.assertIn("hardcoded_secret",
                      self._vf("protected/components/Api.php", line))


class TestSecurityMisconfig(unittest.TestCase):
    """OWASP A02: config pattern rules fire on the misconfigured sample, not on
    the hardened counterpart."""

    def setUp(self):
        self.r = scan_path(os.path.join(SAMPLES, "misconfig_py"))
        self.src = open(os.path.join(SAMPLES, "misconfig_py", "app.py")).read().splitlines()

    def _line(self, needle):
        return next(i for i, l in enumerate(self.src, 1) if needle in l)

    def test_each_rule_fires_on_vulnerable_code(self):
        got = _vulns(self.r)
        self.assertIn(("debug_enabled", self._line("DEBUG = True")), got)
        self.assertIn(("security_misconfig", self._line('ALLOWED_HOSTS = ["*"]')), got)
        self.assertIn(("insecure_cookie", self._line("SESSION_COOKIE_SECURE = False")), got)
        self.assertIn(("permissive_cors", self._line("CORS(app)")), got)

    def test_each_rule_present_exactly(self):
        self.assertSetEqual(
            {v for v, _ in _vulns(self.r)},
            {"debug_enabled", "security_misconfig", "insecure_cookie", "permissive_cors"})

    def test_safe_counterpart_not_flagged(self):
        # Scan the hardened file in isolation: a false positive here would be
        # invisible if we only checked the vuln *set* of the whole directory.
        from sbvf.sast.rules import scan_text
        safe = open(os.path.join(SAMPLES, "misconfig_py", "safe.py")).read()
        self.assertEqual([f.vuln for f in scan_text("safe.py", safe)], [])

    def test_metadata(self):
        f = {x["vuln"]: x for x in self.r["findings"]}
        self.assertEqual((f["debug_enabled"]["cwe"], f["debug_enabled"]["severity"]), ("CWE-489", "high"))
        self.assertEqual((f["permissive_cors"]["cwe"], f["permissive_cors"]["severity"]), ("CWE-942", "medium"))
        self.assertEqual((f["insecure_cookie"]["cwe"], f["insecure_cookie"]["severity"]), ("CWE-614", "medium"))
        self.assertEqual((f["security_misconfig"]["cwe"], f["security_misconfig"]["severity"]), ("CWE-16", "medium"))
        for x in f.values():
            self.assertTrue(x["fix"] and x["impact"] and x["owner"] and x["exposure"] and x["how_in"])

    def test_streams_finding_steps(self):
        steps = []
        scan_path(os.path.join(SAMPLES, "misconfig_py"), on_step=steps.append)
        self.assertTrue(sum(1 for s in steps if s.kind == "finding") >= 4)

    def _scan(self, name, code):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, name), "w") as fh:
                fh.write(code)
            return {f["vuln"] for f in scan_path(d)["findings"]}

    def test_python_variants(self):
        self.assertIn("debug_enabled", self._scan("a.py", "DEBUG = True\n"))
        self.assertIn("debug_enabled", self._scan("a.py", "app.run(debug=True)\n"))
        self.assertIn("security_misconfig", self._scan("a.py", 'ALLOWED_HOSTS = ["*"]\n'))
        self.assertIn("insecure_cookie", self._scan("a.py", "SESSION_COOKIE_SECURE = False\n"))
        self.assertIn("permissive_cors", self._scan("a.py", "CORS(app)\n"))
        for safe in ("DEBUG = False\n",
                     'ALLOWED_HOSTS = ["app.example.com"]\n',
                     "SESSION_COOKIE_SECURE = True\n",
                     'CORS(app, origins=["https://app.example.com"])\n'):
            self.assertEqual(self._scan("a.py", safe), set(), safe)

    def test_rule_precision(self):
        from sbvf.sast.rules import scan_text
        # a bare JS `debug: true` object key is benign config, not a finding
        self.assertNotIn("debug_enabled",
            [f.vuln for f in scan_text("webpack.config.js",
                "module.exports = { devtool: 'source-map', debug: true };")])
        # a non-cookie `secure=False` kwarg must not be misreported as a cookie
        for line in ("conn = driver.connect(host=h, secure=False)",
                     "client = Thing(secure=False)"):
            self.assertNotIn("insecure_cookie",
                [f.vuln for f in scan_text("a.py", line)], line)

    def test_existing_samples_have_no_misconfig_findings(self):
        misconfig_vulns = {"debug_enabled", "security_misconfig",
                           "insecure_cookie", "permissive_cors"}
        for name in os.listdir(SAMPLES):
            if name in ("misconfig_py", "rules_46"):   # deliberately vulnerable to CORS
                continue
            r = scan_path(os.path.join(SAMPLES, name))
            self.assertFalse(
                [f for f in r["findings"] if f["vuln"] in misconfig_vulns], name)


class TestInsecureDeserialization(unittest.TestCase):
    """OWASP A08: deserialization pattern rules fire on the vulnerable sample,
    not on the hardened counterpart."""

    def setUp(self):
        self.r = scan_path(os.path.join(SAMPLES, "deser_py"))
        self.src = open(os.path.join(SAMPLES, "deser_py", "app.py")).read().splitlines()

    def _line(self, needle):
        return next(i for i, l in enumerate(self.src, 1) if needle in l)

    def test_each_sink_fires_on_vulnerable_code(self):
        got = _vulns(self.r)
        self.assertIn(("insecure_deserialization", self._line("pickle.loads")), got)
        self.assertIn(("insecure_deserialization", self._line("marshal.loads")), got)
        self.assertIn(("insecure_deserialization", self._line("yaml.load(")), got)

    def test_only_deserialization_findings(self):
        self.assertSetEqual({v for v, _ in _vulns(self.r)}, {"insecure_deserialization"})
        self.assertEqual(len(self.r["findings"]), 3)        # nothing from safe.py

    def test_safe_counterpart_not_flagged(self):
        from sbvf.sast.rules import scan_text
        safe = open(os.path.join(SAMPLES, "deser_py", "safe.py")).read()
        self.assertEqual([f.vuln for f in scan_text("safe.py", safe)], [])

    def test_metadata(self):
        f = next(x for x in self.r["findings"] if x["vuln"] == "insecure_deserialization")
        self.assertEqual((f["cwe"], f["severity"]), ("CWE-502", "high"))
        self.assertTrue(f["fix"] and f["impact"] and f["owner"] and f["exposure"] and f["how_in"])

    def test_streams_finding_steps(self):
        steps = []
        scan_path(os.path.join(SAMPLES, "deser_py"), on_step=steps.append)
        self.assertEqual(sum(1 for s in steps if s.kind == "finding"), 3)

    def _scan(self, name, code):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, name), "w") as fh:
                fh.write(code)
            return {f["vuln"] for f in scan_path(d)["findings"]}

    def test_python_variants(self):
        self.assertIn("insecure_deserialization", self._scan("a.py", "import pickle\nx = pickle.load(fh)\n"))
        self.assertIn("insecure_deserialization", self._scan("a.py", "import cPickle\nx = cPickle.loads(b)\n"))
        self.assertIn("insecure_deserialization", self._scan("a.py", "import marshal\nx = marshal.loads(b)\n"))
        self.assertIn("insecure_deserialization", self._scan("a.py", "import jsonpickle\nx = jsonpickle.decode(s)\n"))
        self.assertIn("insecure_deserialization", self._scan("a.py", "import yaml\nx = yaml.load(s)\n"))
        self.assertIn("insecure_deserialization", self._scan("a.py", "import yaml\nx = yaml.unsafe_load(s)\n"))
        self.assertIn("insecure_deserialization", self._scan("a.py", "import yaml\nx = yaml.load_all(s)\n"))
        for safe in ("import json\nx = json.loads(s)\n",
                     "import yaml\nx = yaml.safe_load(s)\n",
                     "import yaml\nx = yaml.safe_load_all(s)\n",
                     "import yaml\nx = yaml.load(s, Loader=yaml.SafeLoader)\n",
                     "import yaml\nx = yaml.load(s, Loader=yaml.BaseLoader)\n"):
            self.assertEqual(self._scan("a.py", safe), set(), safe)

    def test_php_variants(self):
        self.assertIn("insecure_deserialization", self._scan("a.php", "<?php $o = unserialize($_POST['d']);\n"))
        self.assertIn("insecure_deserialization", self._scan("a.php", "<?php $o = yaml_parse($data);\n"))
        for safe in ("<?php $o = json_decode($_POST['d'], true);\n",
                     "<?php $o = unserialize($d, ['allowed_classes' => false]);\n"):
            self.assertEqual(self._scan("a.php", safe), set(), safe)

    def test_js_variants(self):
        self.assertIn("insecure_deserialization",
                      self._scan("a.js", "const serialize = require('node-serialize');\nconst o = serialize.unserialize(p);\n"))
        for safe in ("const o = JSON.parse(p);\n",
                     "const o = serialize.serialize(p);\n",
                     # an unrelated in-house unserialize() must not be flagged
                     "const o = myCache.unserialize(row);\n"):
            self.assertEqual(self._scan("a.js", safe), set(), safe)

    def test_precision(self):
        from sbvf.sast.rules import scan_text
        # a method literally named *.unserialize on an unrelated object should not
        # drag in Python/PHP patterns, and JSON parsing is always safe
        self.assertNotIn("insecure_deserialization",
                         [f.vuln for f in scan_text("a.py", "data = json.loads(request.body)")])
        # yaml.loader attribute access (not a .load( call) is not a finding
        self.assertNotIn("insecure_deserialization",
                         [f.vuln for f in scan_text("a.py", "L = yaml.loader.SafeLoader")])

    def test_existing_samples_have_no_deser_findings(self):
        for name in os.listdir(SAMPLES):
            if name == "deser_py":
                continue
            r = scan_path(os.path.join(SAMPLES, name))
            self.assertFalse(
                [f for f in r["findings"] if f["vuln"] == "insecure_deserialization"], name)


class TestMishandledExceptions(unittest.TestCase):
    """OWASP A10: exception-handling pattern rules flag leaked error detail
    (CWE-209) and swallowed/overly broad handlers (CWE-390), not safe code."""

    def setUp(self):
        self.r = scan_path(os.path.join(SAMPLES, "errors_py"))
        self.src = open(os.path.join(SAMPLES, "errors_py", "app.py")).read().splitlines()

    def _line(self, needle):
        return next(i for i, l in enumerate(self.src, 1) if needle in l)

    def test_each_class_fires_on_vulnerable_code(self):
        got = _vulns(self.r)
        self.assertIn(("error_info_leak", self._line("jsonify(error=str(e))")), got)
        self.assertIn(("error_info_leak", self._line("traceback.format_exc()")), got)
        self.assertIn(("swallowed_exception", self._line("except:")), got)
        self.assertIn(("swallowed_exception", self._line("except Exception: pass")), got)

    def test_counts(self):
        vs = [v for v, _ in _vulns(self.r)]
        self.assertEqual((vs.count("error_info_leak"), vs.count("swallowed_exception")), (2, 2))
        self.assertSetEqual({v for v, _ in _vulns(self.r)},
                            {"error_info_leak", "swallowed_exception"})
        self.assertEqual(len(self.r["findings"]), 4)        # nothing from safe.py

    def test_safe_counterpart_not_flagged(self):
        from sbvf.sast.rules import scan_text
        safe = open(os.path.join(SAMPLES, "errors_py", "safe.py")).read()
        self.assertEqual([f.vuln for f in scan_text("safe.py", safe)], [])

    def test_metadata(self):
        f = {x["vuln"]: x for x in self.r["findings"]}
        self.assertEqual((f["error_info_leak"]["cwe"], f["error_info_leak"]["severity"]),
                         ("CWE-209", "medium"))
        self.assertEqual((f["swallowed_exception"]["cwe"], f["swallowed_exception"]["severity"]),
                         ("CWE-390", "low"))
        for x in f.values():
            self.assertTrue(x["fix"] and x["impact"] and x["owner"] and x["exposure"] and x["how_in"])

    def test_streams_finding_steps(self):
        steps = []
        scan_path(os.path.join(SAMPLES, "errors_py"), on_step=steps.append)
        self.assertEqual(sum(1 for s in steps if s.kind == "finding"), 4)

    def _scan(self, name, code):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, name), "w") as fh:
                fh.write(code)
            return {f["vuln"] for f in scan_path(d)["findings"]}

    def test_python_variants(self):
        self.assertIn("error_info_leak", self._scan("a.py", "def v():\n    return str(e)\n"))
        self.assertIn("error_info_leak", self._scan("a.py", "def v():\n    return jsonify(msg=str(exc))\n"))
        self.assertIn("swallowed_exception", self._scan("a.py", "try:\n    x()\nexcept:\n    pass\n"))
        self.assertIn("swallowed_exception", self._scan("a.py", "try:\n    x()\nexcept BaseException:\n    log()\n"))
        for safe in ("def v():\n    return jsonify(data=rows)\n",
                     "try:\n    x()\nexcept ValueError as e:\n    logger.error(str(e))\n    raise\n",
                     "try:\n    x()\nexcept ValueError:\n    return 'bad input', 400\n",
                     '"""return str(e) is only mentioned in this docstring."""\n'):
            self.assertEqual(self._scan("a.py", safe), set(), safe)

    def test_php_variants(self):
        self.assertIn("error_info_leak", self._scan("a.php", "<?php echo $e->getMessage();\n"))
        self.assertIn("error_info_leak", self._scan("a.php", "<?php die($ex->getMessage());\n"))
        self.assertIn("swallowed_exception", self._scan("a.php", "<?php try { x(); } catch (\\Exception $e) {}\n"))
        for safe in ("<?php echo 'something went wrong';\n",
                     "<?php try { x(); } catch (\\RuntimeException $e) { $log->error($e); }\n"):
            self.assertEqual(self._scan("a.php", safe), set(), safe)

    def test_js_variants(self):
        self.assertIn("error_info_leak", self._scan("a.js", "app.use((err, req, res, n) => { res.send(err.stack); });\n"))
        self.assertIn("error_info_leak", self._scan("a.js", "function h(err, res) { res.json({ error: err.message }); }\n"))
        self.assertIn("swallowed_exception", self._scan("a.js", "try { x(); } catch (e) {}\n"))
        self.assertIn("swallowed_exception", self._scan("a.js", "doThing().catch(() => {});\n"))
        for safe in ("function h(req, res) { res.send('internal error'); }\n",
                     "try { x(); } catch (e) { logger.error(e.stack); }\n",
                     "try { x(); } catch (e) { console.error(e); }\n"):
            self.assertEqual(self._scan("a.js", safe), set(), safe)

    def test_precision(self):
        from sbvf.sast.rules import scan_text
        # a plain, properly-handled broad catch is not flagged (only bare/BaseException/one-line-pass)
        self.assertNotIn("swallowed_exception",
                         {f.vuln for f in scan_text("a.py", "    except Exception:\n")})
        # logging the exception server-side is the safe form, not a leak
        self.assertNotIn("error_info_leak",
                         {f.vuln for f in scan_text("a.py", "    logger.error(str(e))\n")})
        # Flask's request.args is not an exception's .args (review regression)
        for line in ("    return jsonify(request.args)\n",
                     '    return make_response(request.args.get("q"), 200)\n'):
            self.assertNotIn("error_info_leak",
                             {f.vuln for f in scan_text("a.py", line)}, line)
        self.assertIn("error_info_leak",
                      {f.vuln for f in scan_text("a.py", "    return jsonify(detail=e.args)\n")})
        # a benign getMessage() on a non-exception receiver is not a leak (review regression)
        for line in ("    echo $user->getMessage();\n", "    echo $event->getMessage();\n"):
            self.assertNotIn("error_info_leak",
                             {f.vuln for f in scan_text("a.php", line)}, line)

    def test_existing_samples_have_no_a10_findings(self):
        a10 = {"error_info_leak", "swallowed_exception"}
        for name in os.listdir(SAMPLES):
            if name == "errors_py":
                continue
            r = scan_path(os.path.join(SAMPLES, name))
            self.assertFalse(
                [f for f in r["findings"] if f["vuln"] in a10], name)


class TestSupplyChain(unittest.TestCase):
    """OWASP A03: dependency-manifest checks flag unpinned versions (CWE-1104)
    and insecure sources (CWE-829), not pinned/caret specs over HTTPS."""

    def setUp(self):
        self.r = scan_path(os.path.join(SAMPLES, "supplychain"))

    def _pkg_line(self, needle):
        src = open(os.path.join(SAMPLES, "supplychain", "package.json")).read().splitlines()
        return next(i for i, l in enumerate(src, 1) if needle in l)

    def test_classes_fire_on_vulnerable_manifests(self):
        got = _vulns(self.r)
        self.assertIn(("unpinned_dependency", self._pkg_line('"lodash"')), got)
        self.assertIn(("unpinned_dependency", self._pkg_line('"legacy-widget"')), got)
        self.assertIn(("insecure_dependency_source", self._pkg_line('"internal-tool"')), got)

    def test_counts(self):
        vs = [v for v, _ in _vulns(self.r)]
        self.assertEqual(vs.count("unpinned_dependency"), 5)       # 3 npm + 2 pip
        self.assertEqual(vs.count("insecure_dependency_source"), 2)  # 1 npm + 1 pip
        self.assertEqual(len(self.r["findings"]), 7)

    def test_metadata(self):
        f = {x["vuln"]: x for x in self.r["findings"]}
        self.assertEqual((f["unpinned_dependency"]["cwe"], f["unpinned_dependency"]["severity"]),
                         ("CWE-1104", "low"))
        self.assertEqual((f["insecure_dependency_source"]["cwe"],
                          f["insecure_dependency_source"]["severity"]), ("CWE-829", "high"))
        for x in f.values():
            self.assertTrue(x["fix"] and x["impact"] and x["owner"] and x["exposure"] and x["how_in"])

    def test_streams_finding_steps(self):
        steps = []
        scan_path(os.path.join(SAMPLES, "supplychain"), on_step=steps.append)
        self.assertEqual(sum(1 for s in steps if s.kind == "finding"), 7)

    def _scan(self, name, content):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, name), "w") as fh:
                fh.write(content)
            return {f["vuln"] for f in scan_path(d)["findings"]}

    def test_npm_variants(self):
        self.assertIn("unpinned_dependency", self._scan("package.json", '{"dependencies":{"a":"*"}}'))
        self.assertIn("unpinned_dependency", self._scan("package.json", '{"dependencies":{"a":"latest"}}'))
        self.assertIn("unpinned_dependency", self._scan("package.json", '{"dependencies":{"a":"1.x"}}'))
        self.assertIn("unpinned_dependency", self._scan("package.json", '{"dependencies":{"a":">=1.0.0"}}'))
        self.assertIn("insecure_dependency_source", self._scan("package.json", '{"dependencies":{"a":"http://h/a.tgz"}}'))
        self.assertIn("insecure_dependency_source", self._scan("package.json", '{"dependencies":{"a":"git://h/a.git"}}'))
        # caret / tilde / exact / https are pinned-or-trusted — not flagged
        for safe in ('{"dependencies":{"a":"^4.17.21"}}',
                     '{"dependencies":{"a":"~1.2.3"}}',
                     '{"dependencies":{"a":"4.19.2"}}',
                     '{"dependencies":{"a":"git+https://github.com/me/r.git#v1"}}'):
            self.assertEqual(self._scan("package.json", safe), set(), safe)

    def test_composer_skips_platform_reqs(self):
        # php / ext-* are platform requirements, not packages
        got = self._scan("composer.json",
                         '{"require":{"php":"*","ext-json":"*","vendor/pkg":"1.2.3","bad/pkg":"*"}}')
        self.assertEqual(got, {"unpinned_dependency"})     # only bad/pkg, not php/ext-json

    def test_pip_variants(self):
        self.assertIn("unpinned_dependency", self._scan("requirements.txt", "requests>=2.0\n"))
        self.assertIn("unpinned_dependency", self._scan("requirements.txt", "pyyaml\n"))
        self.assertIn("insecure_dependency_source", self._scan("requirements.txt", "-e git+http://h/p.git#egg=p\n"))
        self.assertIn("insecure_dependency_source", self._scan("requirements.txt", "--index-url http://pypi.local/simple\n"))
        # == / ~= pins, https url, and comments are not flagged
        for safe in ("flask==2.3.3\n", "django~=4.2\n",
                     "requests @ https://example.com/r-2.0.tar.gz\n",
                     "--index-url https://pypi.local/simple\n", "# just a comment\n",
                     # a URL in a TRAILING comment is not the dependency source (review regression)
                     "requests==2.0  # see http://docs.example.com\n"):
            self.assertEqual(self._scan("requirements.txt", safe), set(), safe)
        # the comment must not hide a genuinely unpinned requirement either
        self.assertIn("unpinned_dependency", self._scan("requirements.txt", "pyyaml  # TODO pin\n"))

    # A documentation file can carry a name ending in "requirements.txt" (Yii ships
    # docs/blog/.../start.requirements.txt). Its prose must not be read as a manifest
    # -- otherwise every sentence is flagged as an unpinned "package".
    PROSE_DOC = (
        "Requirements Analysis\n"
        "=====================\n\n"
        "The blog system that we develop is a single user system. The owner of the\n"
        "system will be able to perform the following actions:\n\n"
        "* Login and logout\n"
        "* Create, update and delete a post\n"
        "* Manage comments, including deleting spam comments\n"
    )

    def test_prose_doc_is_not_a_manifest(self):
        self.assertEqual(self._scan("start.requirements.txt", self.PROSE_DOC), set())
        # ...even when it is named exactly requirements.txt.
        self.assertEqual(self._scan("requirements.txt", self.PROSE_DOC), set())

    def test_requirements_variant_names_still_scanned(self):
        # Real variant filenames (dev-/test- prefixes, requirements/ dir) keep working.
        self.assertIn("unpinned_dependency", self._scan("dev-requirements.txt", "flask\n"))
        self.assertIn("unpinned_dependency", self._scan("requirements-test.txt", "pyyaml\n"))

    # A pip-compile --generate-hashes lockfile: every requirement line ends in a
    # "\" continuation and each hash sits on its own --hash line. This must stay a
    # recognised manifest (regression: it was rejected as prose, dropping OSV cover).
    PIPCOMPILE = (
        "#\n# This file is autogenerated by pip-compile\n#\n"
        "flask==2.3.3 \\\n"
        "    --hash=sha256:aaaa \\\n"
        "    --hash=sha256:bbbb\n"
        "requests==2.31.0 \\\n"
        "    --hash=sha256:cccc\n"
        "urllib3==2.1.0 \\\n"
        "    --hash=sha256:dddd\n"
    )

    def test_pipcompile_lockfile_recognised(self):
        from sbvf.sast.supply_chain import looks_like_requirements
        from sbvf.sast.osv import parse_requirements
        self.assertTrue(looks_like_requirements(self.PIPCOMPILE))
        deps = parse_requirements("requirements.txt", self.PIPCOMPILE)
        self.assertEqual(sorted(d.name for d in deps), ["flask", "requests", "urllib3"])

    def test_hash_pinned_manifest_insecure_source(self):
        # An insecure --index-url inside a hash-locked manifest is still flagged
        # (the file is recognised as a manifest, not rejected as prose).
        got = self._scan(
            "requirements.txt",
            "-r base.txt\n"
            "requests==2.31.0 --hash=sha256:aaaa\n"
            "flask==2.3.3 \\\n"
            "    --hash=sha256:bbbb\n"
            "--index-url http://pypi.local/simple\n",
        )
        self.assertEqual(got, {"insecure_dependency_source"})

    def test_looks_like_requirements_predicate(self):
        from sbvf.sast.supply_chain import looks_like_requirements as L, _requirement_kind as K
        self.assertFalse(L(self.PROSE_DOC))
        self.assertTrue(L("flask\nrequests==2.0\n"))
        self.assertTrue(L("--index-url http://pypi.local/simple\n"))   # options-only
        self.assertTrue(L(self.PIPCOMPILE))
        # VCS / URL forms are requirement lines (so insecure-source findings survive).
        for url in ("git://h/p.git#egg=p", "git+http://h/p.git", "hg+http://h/p",
                    "svn+http://h/p", "https://h/p-1.0.tar.gz"):
            self.assertEqual(K(url), "requirement", url)
        # PEP 508 parenthesised spec and extras+marker are valid requirements.
        self.assertEqual(K("requests (>=2.0)"), "requirement")
        self.assertEqual(K('pkg[extra]>=1,<2 ; python_version<"3.9"'), "requirement")
        # genuine prose stays invalid
        self.assertEqual(K("The owner of the system will be able to do this"), "invalid")

    def test_slopsquat_ignores_prose_doc(self):
        # The opt-in slopsquat extractor must not harvest prose words as package names
        # (they would then be looked up and could be reported as nonexistent).
        from sbvf.sast.slopsquat import extract_requirements
        self.assertEqual(extract_requirements("start.requirements.txt", self.PROSE_DOC), [])
        self.assertTrue(extract_requirements("requirements.txt", "flask\nrequests\n"))

    def test_duplicate_dep_name_distinct_lines(self):
        # a dep named in two maps maps to two distinct lines (review regression)
        from sbvf.sast.supply_chain import _scan_json_manifest
        raw = ('{\n  "dependencies": { "lodash": "*" },\n'
               '  "devDependencies": { "lodash": "*" }\n}')
        lines = sorted(f.line for f in _scan_json_manifest("package.json", raw))
        self.assertEqual(len(lines), 2)
        self.assertNotEqual(lines[0], lines[1])

    def test_existing_samples_have_no_a03_findings(self):
        a03 = {"unpinned_dependency", "insecure_dependency_source"}
        for name in os.listdir(SAMPLES):
            if name == "supplychain":
                continue
            r = scan_path(os.path.join(SAMPLES, name))
            self.assertFalse(
                [f for f in r["findings"] if f["vuln"] in a03], name)


class TestSecretMasking(unittest.TestCase):
    """A hardcoded-secret finding must never carry the real credential value."""

    def _secret_finding(self, source, rel="config.py", framework="python-native"):
        from sbvf.sast.rules import scan_text
        fs = [f for f in scan_text(rel, source, framework)
              if f.vuln == "hardcoded_secret"]
        self.assertTrue(fs, "expected a hardcoded_secret finding")
        return fs[0]

    def test_secret_value_is_redacted_everywhere(self):
        secret = "s3cr3t-live-value-123456"
        f = self._secret_finding(f'API_KEY = "{secret}"\n')
        # The real value must not appear in code, sink, how, or the serialized dict.
        self.assertNotIn(secret, f.code)
        self.assertNotIn(secret, f.sink)
        self.assertNotIn(secret, f.how)
        self.assertNotIn(secret, str(f.to_dict()))
        self.assertIn("***", f.code)          # redaction marker is present
        self.assertIn("API_KEY", f.code)      # the identifier is kept for context

    def test_php_define_secret_is_redacted(self):
        secret = "php-hardcoded-token-98765"
        f = self._secret_finding(
            f"define('API_SECRET', '{secret}');\n", rel="cfg.php", framework="php-native")
        self.assertNotIn(secret, f.code)
        self.assertNotIn(secret, f.sink)
        self.assertIn("***", f.code)


class TestSarif(unittest.TestCase):
    """SARIF 2.1.0 export maps findings to code-scanning results (improvement 7.1)."""

    @classmethod
    def setUpClass(cls):
        from sbvf.sast.sarif import to_sarif
        cls.to_sarif = staticmethod(to_sarif)
        # A sample with known injection findings (php_native has several).
        cls.result = scan_path(os.path.join(SAMPLES, "php_native"))
        cls.sarif = to_sarif(cls.result)

    def test_envelope_and_tool_driver(self):
        s = self.sarif
        self.assertEqual(s["version"], "2.1.0")
        self.assertIn("$schema", s)
        self.assertEqual(len(s["runs"]), 1)
        driver = s["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "SBVF")
        self.assertTrue(driver["version"])            # version string present
        self.assertTrue(driver["rules"])              # at least one rule

    def test_one_result_per_finding(self):
        results = self.sarif["runs"][0]["results"]
        self.assertEqual(len(results), len(self.result["findings"]))
        self.assertTrue(results, "sample should produce findings")

    def test_result_shape_and_rule_linkage(self):
        run = self.sarif["runs"][0]
        rules = run["tool"]["driver"]["rules"]
        rule_ids = [r["id"] for r in rules]
        for res in run["results"]:
            self.assertIn(res["ruleId"], rule_ids)
            # ruleIndex, when present, points at the matching rule
            self.assertEqual(rules[res["ruleIndex"]]["id"], res["ruleId"])
            self.assertIn(res["level"], ("error", "warning", "note"))
            loc = res["locations"][0]["physicalLocation"]
            self.assertTrue(loc["artifactLocation"]["uri"])
            self.assertGreaterEqual(loc["region"]["startLine"], 1)
            self.assertIn("sbvfFlow/v1", res["partialFingerprints"])

    def test_rules_carry_cwe_and_security_severity(self):
        rules = self.sarif["runs"][0]["tool"]["driver"]["rules"]
        for r in rules:
            props = r["properties"]
            self.assertIn("security", props["tags"])
            self.assertIn("security-severity", props)
            # a CWE-backed class exposes the MITRE helpUri and a cwe tag
            if r["id"] in ("sqli", "xss", "command_injection"):
                self.assertTrue(r["helpUri"].startswith("https://cwe.mitre.org/"))
                self.assertTrue(any(t.startswith("external/cwe/cwe-") for t in props["tags"]))
                # OWASP Top 10 tags for both editions (7.9 compliance mapping)
                self.assertTrue(any(t.startswith("external/owasp/2025/a") for t in props["tags"]))
                self.assertTrue(any(t.startswith("external/owasp/2021/a") for t in props["tags"]))
                self.assertIn("owasp-2025", props)

    def test_fingerprint_stable_across_line_shift(self):
        from sbvf.sast.sarif import _fingerprint
        f = {"vuln": "sqli", "file": "a.php", "source": "$_GET['id']",
             "sink": "mysqli_query", "code": "  q(x)  ", "line": 10}
        g = dict(f, line=99, code="q(x)")          # moved + whitespace-only change
        self.assertEqual(_fingerprint(f), _fingerprint(g))
        h = dict(f, sink="exec")                    # different sink -> different id
        self.assertNotEqual(_fingerprint(f), _fingerprint(h))

    def test_empty_result_is_valid_sarif(self):
        s = self.to_sarif({"findings": []})
        self.assertEqual(s["runs"][0]["results"], [])
        self.assertEqual(s["runs"][0]["tool"]["driver"]["rules"], [])

    def test_column_only_emitted_when_known(self):
        from sbvf.sast.sarif import _result_for
        no_col = _result_for({"vuln": "sqli", "file": "a.php", "line": 3, "column": 0}, {})
        self.assertNotIn("startColumn", no_col["locations"][0]["physicalLocation"]["region"])
        with_col = _result_for({"vuln": "sqli", "file": "a.php", "line": 3, "column": 5}, {})
        self.assertEqual(
            with_col["locations"][0]["physicalLocation"]["region"]["startColumn"], 5)


class TestDiffScan(unittest.TestCase):
    """Diff-aware reporting keeps only findings on changed lines (improvement 7.2)."""

    def test_changed_lines_parses_added_lines(self):
        from sbvf.sast.diffscan import changed_lines
        diff = (
            "diff --git a/app.py b/app.py\n"
            "--- a/app.py\n"
            "+++ b/app.py\n"
            "@@ -10,0 +11,2 @@\n"
            "+added one\n"
            "+added two\n"
            "@@ -20 +22 @@\n"
            "-old\n"
            "+changed\n"
        )
        self.assertEqual(changed_lines(diff), {"app.py": {11, 12, 22}})

    def test_changed_lines_context_advances_counter(self):
        from sbvf.sast.diffscan import changed_lines
        diff = (
            "+++ b/x.php\n"
            "@@ -1,3 +1,4 @@\n"
            " ctx1\n"            # new line 1
            "+inserted\n"        # new line 2
            " ctx2\n"            # new line 3
            " ctx3\n"            # new line 4
        )
        self.assertEqual(changed_lines(diff), {"x.php": {2}})

    def test_changed_lines_body_line_lookalike_header(self):
        # An added line whose CONTENT starts with "++ " / "-- " must be counted as a
        # body line, not misread as a file header (regression).
        from sbvf.sast.diffscan import changed_lines
        diff = (
            "diff --git a/n.md b/n.md\n"
            "--- a/n.md\n"
            "+++ b/n.md\n"
            "@@ -1,0 +1,2 @@\n"
            "++ a markdown line that starts with plus-plus\n"
            "+normal added line\n"
        )
        self.assertEqual(changed_lines(diff), {"n.md": {1, 2}})

    def test_changed_lines_two_files(self):
        from sbvf.sast.diffscan import changed_lines
        diff = (
            "diff --git a/one.py b/one.py\n--- a/one.py\n+++ b/one.py\n"
            "@@ -0,0 +1 @@\n+x\n"
            "diff --git a/two.py b/two.py\n--- a/two.py\n+++ b/two.py\n"
            "@@ -0,0 +5 @@\n+y\n"
        )
        self.assertEqual(changed_lines(diff), {"one.py": {1}, "two.py": {5}})

    def test_changed_lines_ignores_deleted_file(self):
        from sbvf.sast.diffscan import changed_lines
        diff = ("--- a/gone.py\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-a\n-b\n")
        self.assertEqual(changed_lines(diff), {})

    def test_filter_result_by_line(self):
        from sbvf.sast.diffscan import filter_result
        result = {
            "files_scanned": 1, "frameworks": {},
            "findings": [
                {"vuln": "sqli", "file": "a.php", "line": 11, "severity": "high"},
                {"vuln": "xss", "file": "a.php", "line": 99, "severity": "high"},
                {"vuln": "sqli", "file": "b.php", "line": 11, "severity": "high"},
            ],
            "counts": {},
        }
        out = filter_result(result, {"a.php": {11, 12}}, by="line")
        self.assertEqual([(f["file"], f["line"]) for f in out["findings"]], [("a.php", 11)])
        self.assertEqual(out["diff"]["reported_findings"], 1)
        self.assertEqual(out["diff"]["suppressed"], 2)
        self.assertEqual(out["counts"]["by_severity"]["high"], 1)

    def test_filter_result_by_file(self):
        from sbvf.sast.diffscan import filter_result
        result = {"findings": [
            {"vuln": "sqli", "file": "a.php", "line": 11, "severity": "high"},
            {"vuln": "xss", "file": "a.php", "line": 99, "severity": "high"},
            {"vuln": "sqli", "file": "b.php", "line": 11, "severity": "high"},
        ]}
        out = filter_result(result, {"a.php": {11}}, by="file")
        self.assertEqual({f["file"] for f in out["findings"]}, {"a.php"})
        self.assertEqual(out["diff"]["reported_findings"], 2)

    def test_filter_normalises_backslash_paths(self):
        from sbvf.sast.diffscan import filter_result
        result = {"findings": [{"vuln": "sqli", "file": "src\\a.php", "line": 5,
                                "severity": "high"}]}
        out = filter_result(result, {"src/a.php": {5}}, by="line")
        self.assertEqual(len(out["findings"]), 1)

    def test_git_diff_against_real_repo(self):
        from sbvf.sast.diffscan import git_diff, changed_lines
        import shutil
        if not shutil.which("git"):
            self.skipTest("git not available")
        with tempfile.TemporaryDirectory() as d:
            def g(*a):
                subprocess.run(["git", "-C", d, *a], check=True,
                               capture_output=True, text=True)
            g("init", "-q")
            g("config", "user.email", "t@t.t")
            g("config", "user.name", "t")
            with open(os.path.join(d, "f.py"), "w") as fh:
                fh.write("a = 1\nb = 2\n")
            g("add", "-A")
            g("commit", "-q", "-m", "base")
            base = subprocess.run(["git", "-C", d, "rev-parse", "HEAD"],
                                  capture_output=True, text=True).stdout.strip()
            with open(os.path.join(d, "f.py"), "w") as fh:
                fh.write("a = 1\nb = 2\nc = 3\n")      # add line 3
            g("add", "-A")
            g("commit", "-q", "-m", "change")
            changed = changed_lines(git_diff(d, base))
            self.assertIn("f.py", changed)
            self.assertIn(3, changed["f.py"])

    def test_git_diff_subdir_paths_are_relative(self):
        # --relative must key changed files relative to the SCANNED subdir so they
        # line up with finding paths (which are relative to the scan root).
        from sbvf.sast.diffscan import git_diff, changed_lines
        import shutil
        if not shutil.which("git"):
            self.skipTest("git not available")
        with tempfile.TemporaryDirectory() as d:
            sub = os.path.join(d, "svc")
            os.makedirs(sub)

            def g(*a):
                subprocess.run(["git", "-C", d, *a], check=True,
                               capture_output=True, text=True)
            g("init", "-q")
            g("config", "user.email", "t@t.t")
            g("config", "user.name", "t")
            with open(os.path.join(sub, "h.py"), "w") as fh:
                fh.write("x = 1\n")
            g("add", "-A")
            g("commit", "-q", "-m", "base")
            base = subprocess.run(["git", "-C", d, "rev-parse", "HEAD"],
                                  capture_output=True, text=True).stdout.strip()
            with open(os.path.join(sub, "h.py"), "w") as fh:
                fh.write("x = 1\ny = 2\n")
            g("add", "-A")
            g("commit", "-q", "-m", "change")
            changed = changed_lines(git_diff(sub, base))     # scan the subdir
            # key is "h.py" (relative to svc/), NOT "svc/h.py"
            self.assertIn("h.py", changed)
            self.assertNotIn("svc/h.py", changed)

    def test_git_diff_bad_ref_raises(self):
        from sbvf.sast.diffscan import git_diff
        import shutil
        if not shutil.which("git"):
            self.skipTest("git not available")
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(["git", "-C", d, "init", "-q"], check=True,
                           capture_output=True, text=True)
            with self.assertRaises(RuntimeError):
                git_diff(d, "nonexistent-ref-xyz")


class TestBaseline(unittest.TestCase):
    """Baseline suppression reports only findings new since a snapshot (7.3)."""

    def _result(self, findings):
        return {"files_scanned": 1, "frameworks": {}, "findings": findings, "counts": {}}

    def test_write_load_roundtrip(self):
        from sbvf.sast.baseline import write_baseline, load_baseline, build_baseline
        res = self._result([
            {"vuln": "sqli", "file": "a.php", "line": 9, "source": "$_GET",
             "sink": "mysqli_query", "code": "q($_GET[id])", "severity": "high"},
        ])
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "b.json")
            n = write_baseline(res, p)
            self.assertEqual(n, 1)
            keys = load_baseline(p)
            self.assertEqual(keys, set(build_baseline(res)["fingerprints"].keys()))

    def test_apply_suppresses_known_reports_new(self):
        from sbvf.sast.baseline import build_baseline, apply_baseline
        known = {"vuln": "sqli", "file": "a.php", "line": 9, "source": "$_GET",
                 "sink": "mysqli_query", "code": "q($_GET[id])", "severity": "high"}
        new = {"vuln": "xss", "file": "a.php", "line": 20, "source": "$_GET",
               "sink": "echo", "code": "echo $_GET[x]", "severity": "high"}
        base_keys = set(build_baseline(self._result([known]))["fingerprints"].keys())
        out = apply_baseline(self._result([known, new]), base_keys)
        self.assertEqual([f["vuln"] for f in out["findings"]], ["xss"])
        self.assertEqual(out["baseline"]["new_findings"], 1)
        self.assertEqual(out["baseline"]["suppressed"], 1)
        self.assertEqual(out["counts"]["by_severity"]["high"], 1)

    def test_fingerprint_is_line_independent(self):
        # A known finding that only moved lines stays suppressed.
        from sbvf.sast.baseline import build_baseline, apply_baseline
        f = {"vuln": "sqli", "file": "a.php", "line": 9, "source": "$_GET",
             "sink": "mysqli_query", "code": "q($_GET[id])", "severity": "high"}
        base_keys = set(build_baseline(self._result([f]))["fingerprints"].keys())
        moved = dict(f, line=42)
        out = apply_baseline(self._result([moved]), base_keys)
        self.assertEqual(out["findings"], [])
        self.assertEqual(out["baseline"]["suppressed"], 1)

    def test_empty_baseline_reports_everything(self):
        from sbvf.sast.baseline import apply_baseline
        res = self._result([{"vuln": "sqli", "file": "a.php", "line": 9,
                             "source": "s", "sink": "k", "code": "c", "severity": "high"}])
        out = apply_baseline(res, set())
        self.assertEqual(len(out["findings"]), 1)
        self.assertEqual(out["baseline"]["new_findings"], 1)

    def test_load_rejects_non_baseline_file(self):
        from sbvf.sast.baseline import load_baseline
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.json")
            with open(p, "w") as fh:
                json.dump({"something": "else"}, fh)
            with self.assertRaises(ValueError):
                load_baseline(p)

    def test_identity_matches_sarif_fingerprint(self):
        # baseline and SARIF must agree on finding identity
        from sbvf.sast.baseline import build_baseline
        from sbvf.sast.sarif import finding_fingerprint
        f = {"vuln": "sqli", "file": "a.php", "line": 9, "source": "$_GET",
             "sink": "mysqli_query", "code": "q($_GET[id])", "severity": "high"}
        key = next(iter(build_baseline(self._result([f]))["fingerprints"]))
        self.assertEqual(key, finding_fingerprint(f))

    def test_real_scan_baseline_suppresses_all_on_rescan(self):
        # Writing a baseline from a sample then re-applying it to the same scan
        # must suppress every finding (nothing new).
        from sbvf.sast.baseline import build_baseline, apply_baseline
        res = scan_path(os.path.join(SAMPLES, "php_native"))
        self.assertTrue(res["findings"])
        keys = set(build_baseline(res)["fingerprints"].keys())
        out = apply_baseline(res, keys)
        self.assertEqual(out["findings"], [])
        self.assertEqual(out["baseline"]["suppressed"], len(res["findings"]))


class TestBenchmarkCli(unittest.TestCase):
    """The benchmark CLI uses argparse, so --help exits cleanly (reviewer bug)."""

    def test_help_does_not_crash(self):
        from sbvf.sast import benchmark
        with self.assertRaises(SystemExit) as cm:   # argparse exits 0 on --help
            benchmark.main(["--help"])
        self.assertEqual(cm.exception.code, 0)


class TestThirdPartyBenchmark(unittest.TestCase):
    """Documented-class recall scoring over real apps (improvement: external benchmark)."""

    def test_match_all_found(self):
        from sbvf.sast.thirdparty_benchmark import match
        findings = [{"vuln": "sqli", "file": "a.py"}, {"vuln": "xss", "file": "b.py"}]
        r = match(findings, [{"vuln": "sqli"}, {"vuln": "xss"}])
        self.assertEqual(r["missed"], [])
        self.assertEqual(r["recall"], 1.0)

    def test_match_missing_class(self):
        from sbvf.sast.thirdparty_benchmark import match
        findings = [{"vuln": "sqli", "file": "a.py"}]
        r = match(findings, [{"vuln": "sqli"}, {"vuln": "command_injection"}])
        self.assertEqual(r["found"], ["sqli"])
        self.assertEqual(r["missed"], ["command_injection"])
        self.assertEqual(r["recall"], 0.5)

    def test_match_file_hint(self):
        from sbvf.sast.thirdparty_benchmark import match
        findings = [{"vuln": "sqli", "file": "routes/other.js"}]
        # a hint that does not match the finding's file -> not recalled
        self.assertEqual(match(findings, [{"vuln": "sqli", "file_hint": "models/"}])["missed"],
                         ["sqli"])
        self.assertEqual(match(findings, [{"vuln": "sqli", "file_hint": "routes/"}])["found"],
                         ["sqli"])

    def test_match_empty_expected(self):
        from sbvf.sast.thirdparty_benchmark import match
        self.assertIsNone(match([], [])["recall"])

    def test_match_legacy_has_no_tp_fp_keys(self):
        # class-recall entries (DVNA/DSVW style) must not grow the new aggregates,
        # so the existing snapshot format stays valid.
        from sbvf.sast.thirdparty_benchmark import match
        r = match([{"vuln": "sqli", "file": "a.py"}], [{"vuln": "sqli"}])
        self.assertNotIn("tp_total", r)
        self.assertNotIn("fp_total", r)

    def test_match_labeled_true_positive(self):
        from sbvf.sast.thirdparty_benchmark import match
        findings = [{"vuln": "command_injection",
                     "file": "vulnerabilities/exec/source/low.php"}]
        exp = [{"vuln": "command_injection",
                "vuln_paths": ["vulnerabilities/exec/source/low.php",
                               "vulnerabilities/exec/source/medium.php"],
                "fixed_paths": ["vulnerabilities/exec/source/impossible.php"]}]
        r = match(findings, exp)
        self.assertEqual(r["found"], ["command_injection"])
        self.assertEqual((r["tp_sites"], r["tp_total"]), (1, 2))
        self.assertEqual((r["fp_sites"], r["fp_total"]), (0, 1))

    def test_match_labeled_false_positive_on_fixed_file(self):
        # a finding in the app's fixed ("impossible") version is a false positive,
        # and does not by itself make the class count as found.
        from sbvf.sast.thirdparty_benchmark import match
        findings = [{"vuln": "command_injection",
                     "file": "vulnerabilities/exec/source/impossible.php"}]
        exp = [{"vuln": "command_injection",
                "vuln_paths": ["vulnerabilities/exec/source/low.php"],
                "fixed_paths": ["vulnerabilities/exec/source/impossible.php"]}]
        r = match(findings, exp)
        self.assertEqual(r["missed"], ["command_injection"])
        self.assertEqual((r["tp_sites"], r["fp_sites"]), (0, 1))

    def test_match_labeled_scopes_to_marked_paths(self):
        # a finding of the right class but in an unmarked file counts neither way.
        from sbvf.sast.thirdparty_benchmark import match
        findings = [{"vuln": "sqli", "file": "routes/unrelated.ts"}]
        exp = [{"vuln": "sqli", "vuln_paths": ["routes/login.ts", "routes/search.ts"]}]
        r = match(findings, exp)
        self.assertEqual(r["missed"], ["sqli"])
        self.assertEqual((r["tp_sites"], r["tp_total"]), (0, 2))
        self.assertEqual(r["fp_total"], 0)

    def test_dvwa_and_juiceshop_targets_present(self):
        from sbvf.sast.thirdparty_benchmark import TARGETS
        names = {t["name"] for t in TARGETS}
        self.assertIn("dvwa", names)
        self.assertIn("juiceshop", names)
        # every target pins a full-SHA ref for a reproducible snapshot
        for t in TARGETS:
            self.assertTrue(t["ref"], f"{t['name']} should pin a ref")
            self.assertEqual(len(t["ref"]), 40, f"{t['name']} ref should be a full SHA")

    def test_targets_use_known_classes(self):
        # every expected class must be a real model vulnerability class
        from sbvf.sast.thirdparty_benchmark import TARGETS
        from sbvf.sast.model import VULN_INFO
        for t in TARGETS:
            for exp in t["expected"]:
                self.assertIn(exp["vuln"], VULN_INFO, f"{t['name']}: {exp['vuln']}")

    @unittest.skipUnless(os.environ.get("SBVF_NET_TESTS") == "1",
                         "network test: set SBVF_NET_TESTS=1 to clone-scan a real app")
    def test_clone_scan_dsvw(self):
        from sbvf.sast.thirdparty_benchmark import benchmark_target, TARGETS
        dsvw = next(t for t in TARGETS if t["name"] == "dsvw")
        row = benchmark_target(dsvw)
        self.assertTrue(row.get("ok"), row.get("error"))
        self.assertIn("sqli", row["found"])
        self.assertIn("command_injection", row["found"])
        self.assertGreaterEqual(row["recall"], 0.8)


class TestSemgrepCompare(unittest.TestCase):
    """Offline checks of the Semgrep-comparison harness (benchmarks/semgrep_compare.py).

    These exercise the pure normalizer and CWE map only — the Docker/network parts
    (resolve_image_digest, run_semgrep) are not touched, so this runs in normal CI.
    """

    def test_cwe_map_inverts_vuln_info_plus_synonyms(self):
        from benchmarks.semgrep_compare import build_cwe_map
        from sbvf.sast.model import VULN_INFO
        m = build_cwe_map()
        self.assertEqual(m[89], "sqli")               # CWE-89 from VULN_INFO
        self.assertEqual(m[78], "command_injection")
        self.assertEqual(m[98], "file_inclusion")     # distinct from path_traversal
        self.assertEqual(m[22], "path_traversal")
        # hierarchy synonyms decided up front, not after seeing results
        self.assertEqual(m[77], "command_injection")  # parent of CWE-78
        self.assertEqual(m[95], "code_injection")     # eval injection under CWE-94
        # every VULN_INFO class with a CWE is representable
        self.assertEqual(m[601], "open_redirect")
        self.assertIn("sqli", VULN_INFO)

    def test_normalize_string_and_list_cwe_and_prefix_strip(self):
        from benchmarks.semgrep_compare import normalize_semgrep
        data = {
            "version": "9.9.9",
            "results": [
                {"path": "/src/routes/login.ts", "start": {"line": 34},
                 "extra": {"metadata": {"cwe": "CWE-89: SQL Injection"}}},      # string
                {"path": "src/a/low.php", "start": {"line": 10},
                 "extra": {"metadata": {"cwe": ["CWE-78: OS Command Injection"]}}},  # list
                {"path": "./b.php", "start": {"line": 1},
                 "extra": {"metadata": {"cwe": ["CWE-77", "CWE-400"]}}},   # one maps, one not
            ],
            "errors": [],
        }
        findings, info = normalize_semgrep(data)
        # paths are repo-relative (prefixes stripped) so match()'s substring test works
        self.assertEqual(findings[0], {"vuln": "sqli", "file": "routes/login.ts", "line": 34})
        self.assertEqual(findings[1], {"vuln": "command_injection", "file": "a/low.php", "line": 10})
        self.assertEqual(findings[2], {"vuln": "command_injection", "file": "b.php", "line": 1})
        self.assertEqual(info["raw_results"], 3)
        self.assertEqual(info["dropped_unmapped"], 0)   # result 3 had a mapped CWE
        self.assertEqual(info["version"], "9.9.9")

    def test_normalize_drops_unmapped_and_counts_errors(self):
        from benchmarks.semgrep_compare import normalize_semgrep
        data = {
            "results": [
                {"path": "y.php", "start": {"line": 2},
                 "extra": {"metadata": {"cwe": ["CWE-1004"]}}},   # unmapped -> dropped
                {"path": "z.php", "start": {"line": 3}, "extra": {"metadata": {}}},  # no cwe
            ],
            "errors": [
                # real Semgrep shape: type is a nested list, keep only the kind string
                {"type": ["PartialParsing", [{"path": "/src/Dockerfile"}]],
                 "level": "warn", "path": "/src/Dockerfile"},
                {"level": "error", "location": {"path": "src/x.php"}},
            ],
        }
        findings, info = normalize_semgrep(data)
        self.assertEqual(findings, [])
        self.assertEqual(info["dropped_unmapped"], 2)
        self.assertEqual(info["unmapped_cwes"], [1004])
        self.assertEqual(info["errors"], 2)
        # error type + path are kept (repo-relative) so parse failures are auditable
        self.assertEqual(info["error_details"][0], {"type": "PartialParsing", "path": "Dockerfile"})
        self.assertEqual(info["error_details"][1], {"type": "error", "path": "x.php"})

    def test_normalized_output_scores_with_shared_match(self):
        # the whole point: Semgrep findings, once normalized, are scored by the SAME
        # match() used for SBVF, including labeled TP/FP.
        from benchmarks.semgrep_compare import normalize_semgrep
        from sbvf.sast.thirdparty_benchmark import match
        data = {"results": [
            {"path": "/src/vulnerabilities/exec/source/low.php", "start": {"line": 9},
             "extra": {"metadata": {"cwe": ["CWE-78"]}}},
            {"path": "/src/vulnerabilities/exec/source/impossible.php", "start": {"line": 20},
             "extra": {"metadata": {"cwe": ["CWE-78"]}}},
        ], "errors": []}
        findings, _ = normalize_semgrep(data)
        exp = [{"vuln": "command_injection",
                "vuln_paths": ["vulnerabilities/exec/source/low.php",
                               "vulnerabilities/exec/source/medium.php"],
                "fixed_paths": ["vulnerabilities/exec/source/impossible.php"]}]
        r = match(findings, exp)
        self.assertEqual(r["found"], ["command_injection"])
        self.assertEqual((r["tp_sites"], r["tp_total"]), (1, 2))
        self.assertEqual((r["fp_sites"], r["fp_total"]), (1, 1))   # flagged the fixed file

    def test_excludes_cover_engine_skip_dirs(self):
        # Semgrep must be told not to scan what SBVF's engine never scans, or it gets
        # free recall from asset/test dirs (e.g. Juice Shop's data/static/codefixes).
        from benchmarks.semgrep_compare import EXCLUDES
        from sbvf.sast import detect
        for d in detect.SKIP_DIRS | detect.JS_ASSET_DIRS:
            self.assertIn(d, EXCLUDES)


class TestConfidence(unittest.TestCase):
    """Proven / likely / possible labels on findings (reviewer's confidence levels)."""

    def _finding(self, **kw):
        from sbvf.sast.model import Finding
        base = dict(vuln="sqli", file="a.php", line=3, sink="mysqli_query", source="$_GET",
                    framework="php-native")
        base.update(kw)
        return Finding(**base)

    def test_taint_flow_is_likely_and_pattern_rule_is_possible(self):
        self.assertEqual(self._finding().confidence, "likely")
        self.assertEqual(self._finding(rule="A02-debug").confidence, "possible")
        self.assertEqual(self._finding().to_dict()["confidence"], "likely")

    def test_confidence_of_derivation_and_explicit_override(self):
        from sbvf.sast.model import confidence_of
        self.assertEqual(confidence_of({"rule": ""}), "likely")
        self.assertEqual(confidence_of({"rule": "X"}), "possible")
        self.assertEqual(confidence_of({"rule": "X", "dynamic": {"confirmed": True}}), "proven")
        self.assertEqual(confidence_of({"dynamic": {"confirmed": False}}), "likely")
        self.assertEqual(confidence_of({"rule": "X", "confidence": "proven"}), "proven")
        self.assertEqual(confidence_of({"confidence": "bogus"}), "likely")   # unknown -> derived
        # evidence beats a stale static label
        self.assertEqual(confidence_of({"confidence": "likely", "dynamic": {"confirmed": True}}),
                         "proven")

    def test_confidence_counts(self):
        from sbvf.sast.model import confidence_counts
        fs = [{"rule": ""}, {"rule": ""}, {"rule": "R"}, {"dynamic": {"confirmed": True}}]
        self.assertEqual(confidence_counts(fs), {"proven": 1, "likely": 2, "possible": 1})

    def test_scan_counts_include_by_confidence(self):
        taint = scan_path(os.path.join(SAMPLES, "php_native"))["counts"]["by_confidence"]
        self.assertTrue(taint["likely"] > 0 and taint["possible"] == 0 and taint["proven"] == 0)
        rules = scan_path(os.path.join(SAMPLES, "misconfig_py"))["counts"]["by_confidence"]
        self.assertTrue(rules["possible"] > 0 and rules["likely"] == 0)

    def test_filter_by_confidence_keeps_at_or_above_and_recounts(self):
        from sbvf.sast.engine import filter_by_confidence
        res = {"findings": [
            {"vuln": "sqli", "severity": "high", "rule": ""},
            {"vuln": "debug_enabled", "severity": "high", "rule": "A02-debug"},
            {"vuln": "xss", "severity": "high", "rule": "", "dynamic": {"confirmed": True}},
        ], "counts": {}}
        likely = filter_by_confidence(res, "likely")
        self.assertEqual(len(likely["findings"]), 2)
        self.assertEqual(likely["confidence_filter"], {"minimum": "likely", "hidden": 1})
        self.assertEqual(likely["counts"]["by_confidence"], {"proven": 1, "likely": 1, "possible": 0})
        self.assertEqual(len(filter_by_confidence(res, "proven")["findings"]), 1)
        self.assertEqual(len(filter_by_confidence(res, "possible")["findings"]), 3)
        with self.assertRaises(ValueError):
            filter_by_confidence(res, "certain")

    def test_post_filter_counts_keep_confidence_from_the_dicts(self):
        # diff/baseline/bot rebuild counts from dicts; the rule must still count as possible
        from sbvf.sast.engine import counts_of_dicts
        c = counts_of_dicts([{"vuln": "sqli", "rule": ""}, {"vuln": "debug_enabled", "rule": "R"}])
        self.assertEqual(c["by_confidence"], {"proven": 0, "likely": 1, "possible": 1})

    def test_sarif_result_carries_confidence(self):
        from sbvf.sast.sarif import to_sarif
        sarif = to_sarif(scan_path(os.path.join(SAMPLES, "php_native")))
        props = [r["properties"]["confidence"] for r in sarif["runs"][0]["results"]]
        self.assertTrue(props and set(props) == {"likely"})

    def test_sarif_carries_proof_summary_without_evidence(self):
        from sbvf.sast.sarif import to_sarif
        f = self._finding().to_dict()
        f["dynamic"] = {"confirmed": True, "checks": [{"vuln": "sqli", "proof": {
            "curl": "curl -i -X GET 'http://127.0.0.1:1/?q=1'", "status": 500,
            "why": "changed", "timestamp": "2026-12-10T08:00:00Z",
            "evidence": "other-user-record-placeholder"}}]}
        props = to_sarif({"findings": [f]})["runs"][0]["results"][0]["properties"]
        self.assertEqual(props["confidence"], "proven")
        self.assertEqual(props["proof"][0]["status"], 500)
        self.assertNotIn("evidence", props["proof"][0])
        self.assertNotIn("other-user-record-placeholder", repr(props))

    def test_fingerprint_ignores_confidence(self):
        # an upgrade to proven must keep the finding's identity (baseline / dedupe)
        from sbvf.sast.sarif import finding_fingerprint
        f = self._finding().to_dict()
        g = dict(f, confidence="proven", dynamic={"confirmed": True})
        self.assertEqual(finding_fingerprint(f), finding_fingerprint(g))

    def test_cli_min_confidence_hides_lower_levels(self):
        import contextlib
        import io
        import re
        from sbvf import scan_code
        sample = os.path.join(SAMPLES, "misconfig_py")      # pattern rules only -> possible
        for args, expect in (([], True), (["--min-confidence", "likely"], False)):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                scan_code.main([sample, *args])
            m = re.search(r"findings\s+: (\d+)", out.getvalue())
            self.assertIsNotNone(m, out.getvalue())
            self.assertEqual(int(m.group(1)) > 0, expect, args)
        self.assertIn("hiding", out.getvalue())

    def test_stored_finding_row_is_labelled_on_read(self):
        # repository.get_scan labels rows from the stored rule id (pure check of the rule)
        from sbvf.sast.model import confidence_of
        self.assertEqual(confidence_of({"rule": "", "vuln": "sqli"}), "likely")
        self.assertEqual(confidence_of({"rule": "A04-weak-hash"}), "possible")


class TestRecallGate(unittest.TestCase):
    """The CI recall gate: the benchmark CLI fails when recall/precision drop."""

    GATE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "benchmarks", "gate.json")

    def _report(self, **agg):
        base = {"samples": 3, "expected": 10, "recall": 1.0, "precision": 1.0}
        base.update(agg)
        return {"aggregate": base, "per_sample": []}

    def _gate(self, **kw):
        return dict({"min_recall": 1.0, "min_precision": 0.95}, **kw)

    def _run(self, argv):
        import contextlib
        import io
        from sbvf.sast import benchmark
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = benchmark.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_passes_at_the_floors(self):
        from sbvf.sast.benchmark import gate_failures
        self.assertEqual(gate_failures(self._report(precision=0.95), self._gate()), [])

    def test_fails_when_recall_drops(self):
        from sbvf.sast.benchmark import gate_failures
        msgs = gate_failures(self._report(recall=0.97), self._gate())
        self.assertEqual(len(msgs), 1)
        self.assertIn("recall", msgs[0])

    def test_fails_when_precision_drops(self):
        from sbvf.sast.benchmark import gate_failures
        msgs = gate_failures(self._report(precision=0.9), self._gate())
        self.assertEqual(len(msgs), 1)
        self.assertIn("precision", msgs[0])

    def test_fails_when_nothing_was_scored(self):
        # a wrong samples dir gives precision 1.0 vacuously; the gate must not pass it
        from sbvf.sast.benchmark import gate_failures
        self.assertTrue(gate_failures(self._report(samples=0, expected=0, recall=0.0),
                                      self._gate()))

    def test_load_gate_rejects_bad_files(self):
        from sbvf.sast.benchmark import load_gate
        with tempfile.TemporaryDirectory() as d:
            for name, body in (("missing", {"min_recall": 1.0}),
                               ("range", {"min_recall": 1.5, "min_precision": 0.9}),
                               ("bool", {"min_recall": True, "min_precision": 0.9}),
                               ("text", {"min_recall": "1", "min_precision": 0.9})):
                path = os.path.join(d, name + ".json")
                with open(path, "w") as fh:
                    json.dump(body, fh)
                with self.assertRaises(ValueError, msg=name):
                    load_gate(path)
            ok = os.path.join(d, "ok.json")
            with open(ok, "w") as fh:
                json.dump({"min_recall": 1, "min_precision": 0.5}, fh)
            self.assertEqual(load_gate(ok), {"min_recall": 1.0, "min_precision": 0.5})

    def test_committed_floors_pass_on_the_bundled_testbed(self):
        code, out, _ = self._run(["--gate", self.GATE])
        self.assertEqual(code, 0, out)
        self.assertIn("gate: PASSED", out)

    def test_cli_exits_1_and_names_the_miss_when_a_labelled_vuln_is_not_found(self):
        with tempfile.TemporaryDirectory() as d:
            sample = os.path.join(d, "sampleA")
            os.makedirs(sample)
            with open(os.path.join(sample, "app.py"), "w") as fh:
                fh.write("x = 1  # VULN: SQL injection\n")      # labelled, but not a real flaw
            code, out, _ = self._run([d, "--gate", self.GATE])
        self.assertEqual(code, 1)
        self.assertIn("gate: FAILED", out)
        self.assertIn("missed", out)
        self.assertIn("app.py:1", out)

    def test_cli_exits_2_on_a_bad_gate_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "gate.json")
            with open(path, "w") as fh:
                fh.write("{not json")
            code, _, err = self._run(["--gate", path])
        self.assertEqual(code, 2)
        self.assertTrue(err)


class TestRules46(unittest.TestCase):
    """Improvement 4.6: XXE, JWT verification, mass assignment, reflected CORS."""

    # (file, line, expected class or None). Each positive must produce exactly
    # that one class; each None must produce nothing.
    CASES = [
        # XXE: only an explicit opt-in to entity expansion / external DTDs
        ("a.php", "$doc->loadXML($xml, LIBXML_NOENT | LIBXML_DTDLOAD);", "xxe"),
        ("a.php", "libxml_disable_entity_loader(false);", "xxe"),
        ("a.php", "$doc->loadXML($xml);", None),
        ("a.py", "parser = etree.XMLParser(resolve_entities=True)", "xxe"),
        ("a.py", "parser = etree.XMLParser(resolve_entities=False)", None),
        ("a.py", "p.setFeature(feature_external_ges, True)", "xxe"),
        ("a.js", "const doc = libxmljs.parseXml(xml, { noent: true });", "xxe"),
        ("a.js", "const o = libxml2.ParseOption.XML_PARSE_NOENT | libxml2.ParseOption.XML_PARSE_DTDLOAD", "xxe"),
        ("a.js", "const doc = libxmljs.parseXml(xml);", None),
        # JWT
        ("a.py", "data = jwt.decode(tok, options={\"verify_signature\": False})", "jwt_weak"),
        ("a.py", "data = jwt.decode(tok, verify=False)", "jwt_weak"),
        ("a.py", "data = jwt.decode(tok, key, algorithms=[\"none\"])", "jwt_weak"),
        ("a.py", "data = jwt.decode(tok, key, algorithms=[\"HS256\"])", None),
        ("a.js", "jwt.verify(t, k, { algorithms: ['HS256', 'none'] })", "jwt_weak"),
        ("a.js", "jwt.verify(t, k, { ignoreExpiration: true })", "jwt_weak"),
        ("a.js", "const p = jwt.decode(t);", None),
        ("a.php", "$h = ['alg' => 'none', 'typ' => 'JWT'];", "jwt_weak"),
        ("a.php", "$h = ['alg' => 'HS256', 'typ' => 'JWT'];", None),
        # mass assignment
        ("a.php", "protected $guarded = [];", "mass_assignment"),
        ("a.php", "$u = User::create($request->all());", "mass_assignment"),
        ("a.php", "$u->update($request->all());", "mass_assignment"),
        ("a.php", "$u->fill($_POST);", "mass_assignment"),
        ("a.php", "$u->forceFill($request->all())->save();", "mass_assignment"),
        ("a.php", "$u = User::create($request->validated());", None),
        ("a.php", "$u = User::create($request->only(['name']));", None),
        ("a.php", "$u->fill(['name' => $_POST['name']]);", None),
        ("a.py", "        fields = '__all__'", "mass_assignment"),
        ("a.py", "u = User.objects.create(**request.POST.dict())", "mass_assignment"),
        ("a.py", "u = User(**request.get_json())", "mass_assignment"),
        ("a.py", "u = User(name=request.json['name'])", None),
        ("a.js", "const u = await User.create(req.body);", "mass_assignment"),
        ("a.js", "await User.findByIdAndUpdate(req.params.id, req.body);", "mass_assignment"),
        ("a.js", "const u = new User(req.body);", "mass_assignment"),
        ("a.js", "Object.assign(user, req.body);", "mass_assignment"),
        ("a.js", "await User.create({ ...req.body });", "mass_assignment"),
        ("a.js", "await User.create({ name: req.body.name });", None),
        # CORS: reflected origin and an allow-everything callback
        ("a.php", "header(\"Access-Control-Allow-Origin: \" . $_SERVER['HTTP_ORIGIN']);", "permissive_cors"),
        ("a.php", "header('Access-Control-Allow-Origin: https://app.example.com');", None),
        ("a.js", "res.setHeader('Access-Control-Allow-Origin', req.headers.origin);", "permissive_cors"),
        ("a.js", "res.header('Access-Control-Allow-Origin', req.get('Origin'));", "permissive_cors"),
        ("a.js", "app.use(cors({ origin: (origin, cb) => cb(null, true) }));", "permissive_cors"),
        ("a.js", "app.use(cors({ origin: (origin, cb) => cb(null, allow.includes(origin)) }));", None),
        ("a.py", "resp.headers['Access-Control-Allow-Origin'] = request.headers.get('Origin')", "permissive_cors"),
    ]

    def test_cases(self):
        from sbvf.sast.rules import scan_text
        for rel, line, want in self.CASES:
            with self.subTest(line=line):
                got = [f.vuln for f in scan_text(rel, line)]
                self.assertEqual(got, [want] if want else [])

    def test_jwt_verify_false_is_not_also_tls(self):
        # PyJWT 1.x verify=False used to match the TLS rule; it is a JWT problem.
        from sbvf.sast.rules import scan_text
        self.assertEqual([f.vuln for f in scan_text("a.py", "jwt.decode(t, verify=False)")],
                         ["jwt_weak"])
        self.assertEqual([f.vuln for f in scan_text("a.py", "requests.get(u, verify=False)")],
                         ["broken_tls"])

    def test_existing_cors_findings_keep_their_fingerprint_inputs(self):
        # New CORS patterns are appended, so a wildcard line still matches the
        # original pattern first and keeps the same sink (a fingerprint input).
        from sbvf.sast.rules import scan_text
        f, = scan_text("a.php", "header('Access-Control-Allow-Origin: *');")
        self.assertEqual(f.sink, "header('Access-Control-Allow-Origin: *")
        f, = scan_text("a.js", "app.use(cors());")
        self.assertEqual(f.sink, "cors()")

    def test_metadata_for_new_classes(self):
        from sbvf.sast.model import VULN_INFO
        for key, cwe in (("xxe", "CWE-611"), ("jwt_weak", "CWE-347"),
                         ("mass_assignment", "CWE-915")):
            info = VULN_INFO[key]
            self.assertEqual(info["cwe"], cwe)
            for field_name in ("severity", "title", "desc", "impact", "fix", "owner", "exposure"):
                self.assertTrue(info.get(field_name), f"{key}.{field_name}")

    def test_labelled_sample_scores_perfectly(self):
        from sbvf.sast.benchmark import benchmark_sample
        r = benchmark_sample(os.path.join(SAMPLES, "rules_46"))
        self.assertEqual(r["expected"], 20)
        self.assertEqual((r["false_negative"], r["false_positive"]), ([], []))

    def test_rule_findings_are_possible_confidence(self):
        from sbvf.sast.rules import scan_text
        f, = scan_text("a.php", "protected $guarded = [];")
        self.assertEqual(f.confidence, "possible")

    def test_marker_keywords_prefer_rule_classes_over_sql(self):
        from sbvf.sast.benchmark import _class_of
        self.assertEqual(_class_of("mass assignment through the SQL model"), "mass_assignment")
        self.assertEqual(_class_of("XXE in the SOAP endpoint"), "xxe")
        self.assertEqual(_class_of("SQL injection"), "sqli")


class TestSSTI(unittest.TestCase):
    """Improvement 4.6: server-side template injection as a taint class. Only the
    template-SOURCE argument is a sink; user data passed as context is not."""

    def _py(self, src):
        return [(f.vuln, f.sink) for f in
                PythonAnalyzer("flask").analyze("a.py", textwrap.dedent(src))]

    def _js(self, src):
        return [(f.vuln, f.sink) for f in
                JsAnalyzer("express").analyze("a.js", textwrap.dedent(src))]

    def _php(self, src):
        return [(f.vuln, f.sink) for f in
                PhpAnalyzer("php-native").analyze("a.php", textwrap.dedent(src))]

    # --- Python --------------------------------------------------------------

    def test_python_template_source_from_request(self):
        got = self._py("""
            from flask import request, render_template_string
            from jinja2 import Environment, Template as T
            def a():
                return render_template_string(request.args["t"])
            def b():
                return T(request.form["t"]).render()
            def c():
                return Environment().from_string(request.args["t"]).render()
        """)
        self.assertEqual([v for v, _ in got], ["ssti", "ssti", "ssti"])
        self.assertEqual(got[1][1], "T")

    def test_python_context_values_and_string_template_are_clean(self):
        got = self._py("""
            from string import Template
            from flask import request, render_template_string
            def a():
                return render_template_string("Hi {{n}}", n=request.args["n"])
            def b():
                return Template(request.args["t"]).substitute()
        """)
        self.assertNotIn("ssti", [v for v, _ in got])

    def test_python_universal_sanitizer_still_universal(self):
        # "ssti" joined INJECTION_CLASSES; an int() cast must stay a full sanitizer.
        got = self._py("""
            from flask import request, render_template_string
            def a():
                n = int(request.args["n"])
                return render_template_string("x" + str(n))
        """)
        self.assertEqual(got, [])

    # --- JavaScript ----------------------------------------------------------

    def test_js_engines_compile_request_source(self):
        got = self._js("""
            const express = require('express');
            const app = express();
            app.get('/a', (req, res) => { const o = ejs.render(req.query.t, {}); res.json({o}); });
            app.get('/b', (req, res) => { const f = pug.compile(req.body.src); res.json({}); });
            app.get('/c', (req, res) => { const f = Handlebars.compile(req.query.t); res.json({}); });
            app.get('/d', (req, res) => { const o = env.renderString(req.query.t, {}); res.json({o}); });
            app.get('/e', (req, res) => { const f = _.template(req.query.t); res.json({}); });
        """)
        self.assertEqual([v for v, _ in got], ["ssti"] * 5)

    def test_js_render_with_context_is_not_ssti(self):
        got = self._js("""
            const express = require('express');
            const app = express();
            app.get('/a', (req, res) => { res.render('page', { x: req.query.x }); });
            app.get('/b', (req, res) => { const o = ejs.render('<p><%= x %></p>', { x: req.query.x }); res.json({o}); });
        """)
        self.assertNotIn("ssti", [v for v, _ in got])

    # --- PHP -----------------------------------------------------------------

    def test_php_twig_blade_smarty_sources(self):
        got = self._php("""<?php
            $t = $_GET['t'];
            $p = $twig->createTemplate($t);
            $h = Blade::render($_POST['body'], []);
            $smarty->display('string:' . $_GET['t']);
        """)
        self.assertEqual(got, [("ssti", "createTemplate"), ("ssti", "Blade::render"),
                               ("ssti", "display")])

    def test_php_file_templates_are_not_ssti(self):
        got = self._php("""<?php
            $html = $twig->render('page.twig', ['n' => $_GET['n']]);
            $smarty->display('index.tpl');
            $data = Blade::render('<p>{{ $n }}</p>', ['n' => $_GET['n']]);
        """)
        self.assertNotIn("ssti", [v for v, _ in got])

    def test_php_ssti_reported_before_echo_xss(self):
        got = self._php("<?php echo $twig->createTemplate($_GET['t'])->render([]);")
        self.assertEqual([v for v, _ in got], ["ssti"])

    # --- shared --------------------------------------------------------------

    def test_ssti_is_dynamically_confirmable(self):
        # 5.x added an SSTI oracle (arithmetic-product check), so an SSTI finding
        # with a recoverable request parameter now becomes a live target.
        from sbvf.sast.bridge import DYNAMIC_VULNS, derive_endpoints
        self.assertIn("ssti", DYNAMIC_VULNS)
        f = {"vuln": "ssti", "method": "GET", "param": "q", "framework": "php-native",
             "file": "t.php", "line": 1, "location": "t.php:1"}
        eps, skipped = derive_endpoints([f])
        self.assertEqual([(e.vuln, e.path, e.param) for e in eps], [("ssti", "/t.php", "q")])
        self.assertEqual(skipped, [])

    def test_ssti_metadata_and_label(self):
        from sbvf.sast.model import INJECTION_CLASSES, VULN_INFO
        self.assertIn("ssti", INJECTION_CLASSES)
        self.assertEqual(VULN_INFO["ssti"]["cwe"], "CWE-1336")
        f, = PhpAnalyzer("php-native").analyze("a.php", "<?php $twig->createTemplate($_GET['t']);")
        self.assertEqual(f.confidence, "likely")

    def test_labelled_sample_scores_perfectly(self):
        from sbvf.sast.benchmark import benchmark_sample
        r = benchmark_sample(os.path.join(SAMPLES, "ssti"))
        self.assertEqual(r["expected"], 9)
        self.assertEqual((r["false_negative"], r["false_positive"]), ([], []))


class TestHistorySecretsParse(unittest.TestCase):
    """Pure parsing/reconciliation for git-history secret scanning (improvement 7.6)."""

    def _log(self, *sections):
        return "".join(sections)

    def test_parse_log_added_lines_with_commit_and_line(self):
        from sbvf.sast.history_secrets import parse_log
        text = self._log(
            "\x1fabc123 2026-01-01T00:00:00+00:00\n",
            "diff --git a/a.py b/a.py\n",
            "--- a/a.py\n",
            "+++ b/a.py\n",
            "@@ -0,0 +1,2 @@\n",
            "+line one\n",
            "+line two\n",
        )
        blocks = parse_log(text)
        self.assertEqual(len(blocks), 1)
        sha, date, path, lines = blocks[0]
        self.assertEqual((sha, path), ("abc123", "a.py"))
        self.assertEqual(date, "2026-01-01T00:00:00+00:00")
        self.assertEqual(lines, [(1, "line one"), (2, "line two")])

    def test_parse_log_multi_file_commit(self):
        from sbvf.sast.history_secrets import parse_log
        text = self._log(
            "\x1fsha1 d1\n",
            "diff --git a/one.py b/one.py\n+++ b/one.py\n@@ -0,0 +3 @@\n+x\n",
            "diff --git a/two.py b/two.py\n+++ b/two.py\n@@ -0,0 +7 @@\n+y\n",
        )
        blocks = parse_log(text)
        self.assertEqual([(b[2], b[3]) for b in blocks],
                         [("one.py", [(3, "x")]), ("two.py", [(7, "y")])])

    def test_parse_log_ignores_deleted_file(self):
        from sbvf.sast.history_secrets import parse_log
        text = self._log(
            "\x1fsha d\n",
            "diff --git a/gone.py b/gone.py\n--- a/gone.py\n+++ /dev/null\n"
            "@@ -1,2 +0,0 @@\n-a\n-b\n",
        )
        self.assertEqual(parse_log(text), [])

    def test_parse_log_context_and_deletions_advance_counter(self):
        from sbvf.sast.history_secrets import parse_log
        text = self._log(
            "\x1fsha d\n",
            "+++ b/x.php\n",
            "@@ -1,3 +1,4 @@\n",
            " ctx1\n",           # new line 1
            "-removed\n",        # old side only; new counter unchanged
            "+inserted\n",       # new line 2
            " ctx3\n",           # new line 3
        )
        self.assertEqual(parse_log(text), [("sha", "d", "x.php", [(2, "inserted")])])

    def test_parse_log_body_lookalike_header_counted(self):
        # An added line whose CONTENT starts with "+++ " must be a body line.
        from sbvf.sast.history_secrets import parse_log
        text = self._log(
            "\x1fsha d\n",
            "diff --git a/n.md b/n.md\n+++ b/n.md\n@@ -0,0 +1,2 @@\n",
            "++ a line starting with plus-plus\n",
            "+normal\n",
        )
        self.assertEqual(parse_log(text),
                         [("sha", "d", "n.md", [(1, "+ a line starting with plus-plus"),
                                                (2, "normal")])])

    def test_apply_history_annotates_live_secret(self):
        # A secret still in the working tree annotates its existing finding; no dup.
        from sbvf.sast.history_secrets import apply_history
        result = {"findings": [{"vuln": "hardcoded_secret", "file": "a.py",
                                "line": 1, "code": 'key = "***"', "severity": "high"}],
                  "counts": {}}
        hits = [{"file": "a.py", "line": 1, "code": 'key = "***"', "sink": "key",
                 "how": "h", "first_commit": "oldsha", "first_date": "d", "live": True}]
        out = apply_history(result, hits, {"commits_scanned": 2, "max_commits": 200,
                                           "shallow": False, "secrets_in_history": 1})
        self.assertEqual(len(out["findings"]), 1)                    # no duplicate
        self.assertEqual(out["findings"][0]["history"]["first_commit"], "oldsha")
        self.assertEqual(out["history"]["still_in_worktree"], 1)
        self.assertEqual(out["history"]["deleted_secrets"], 0)

    def test_apply_history_adds_deleted_secret(self):
        # A secret gone from the working tree becomes a new finding to rotate.
        from sbvf.sast.history_secrets import apply_history
        result = {"findings": [], "counts": {}}
        hits = [{"file": "a.py", "line": 4, "code": 'key = "***"', "sink": "key",
                 "how": "h", "first_commit": "abcdef123456", "first_date": "2026-01-02",
                 "live": False}]
        out = apply_history(result, hits, {"commits_scanned": 3, "max_commits": 200,
                                           "shallow": False, "secrets_in_history": 1})
        self.assertEqual(len(out["findings"]), 1)
        f = out["findings"][0]
        self.assertEqual(f["vuln"], "hardcoded_secret")
        self.assertTrue(f["deleted_from_worktree"])
        self.assertEqual(f["history"]["first_commit"], "abcdef123456")
        self.assertIn("rotate", f["message"].lower())
        self.assertEqual(out["history"]["deleted_secrets"], 1)


@unittest.skipUnless(shutil.which("git"), "git not installed")
class TestHistorySecretsGit(unittest.TestCase):
    """End-to-end history scan on a real temp repo (improvement 7.6)."""

    def _git(self, *args):
        subprocess.run(["git", "-C", self.repo, *args], check=True,
                       capture_output=True, text=True,
                       env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t.t",
                            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t.t"})

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.repo = os.path.join(self.tmp, "r")
        os.makedirs(self.repo)
        self._git("init")

    def tearDown(self):
        import shutil as _sh
        _sh.rmtree(self.tmp, ignore_errors=True)

    def _write(self, name, text):
        with open(os.path.join(self.repo, name), "w", encoding="utf-8") as fh:
            fh.write(text)

    def test_committed_then_deleted_secret_is_found_once(self):
        from sbvf.sast.history_secrets import scan_history, apply_history
        self._write("a.py", 'api_key = "apitestval-0001"\n')
        self._git("add", "a.py"); self._git("commit", "-m", "add")
        self._write("a.py", "x = 1\n")                         # secret deleted
        self._git("add", "-A"); self._git("commit", "-m", "remove")

        hits, meta = scan_history(self.repo, max_commits=50)
        self.assertFalse(meta["shallow"])
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["file"], "a.py")
        # the introducing (oldest) commit, not the deletion
        intro = subprocess.run(["git", "-C", self.repo, "rev-list", "--max-parents=0", "HEAD"],
                               capture_output=True, text=True).stdout.strip()
        self.assertEqual(hits[0]["first_commit"], intro)

        # merged into a working-tree result (which has no live secret) -> 1 new finding
        out = apply_history({"findings": [], "counts": {}}, hits, meta)
        self.assertEqual(out["history"]["deleted_secrets"], 1)
        self.assertTrue(out["findings"][0]["deleted_from_worktree"])

        # redaction invariant: the raw value appears nowhere in the merged result
        import json as _json
        self.assertNotIn("apitestval-0001", _json.dumps(out))

    def test_placeholder_is_not_reported(self):
        from sbvf.sast.history_secrets import scan_history
        self._write("c.py", 'token = "changeme"\n')
        self._git("add", "c.py"); self._git("commit", "-m", "ph")
        hits, _meta = scan_history(self.repo, max_commits=50)
        self.assertEqual(hits, [])

    def test_test_fixture_secret_is_vetoed(self):
        from sbvf.sast.history_secrets import scan_history
        os.makedirs(os.path.join(self.repo, "tests"))
        self._write(os.path.join("tests", "fix.py"), 'api_key = "fixtureval-0001"\n')
        self._git("add", "-A"); self._git("commit", "-m", "fixture")
        hits, _meta = scan_history(self.repo, max_commits=50)
        self.assertEqual(hits, [])          # file_veto skips tests/ fixtures

    def test_rotated_in_place_reports_old_value(self):
        # A key replaced in the SAME variable (same redacted line) is two distinct
        # secrets: the old value is deleted (rotate), the new one is live.
        from sbvf.sast.history_secrets import scan_history, apply_history
        self._write("a.py", 'api_key = "oldtestval-0001"\n')
        self._git("add", "a.py"); self._git("commit", "-m", "old key")
        self._write("a.py", 'api_key = "newtestval-0002"\n')
        self._git("add", "-A"); self._git("commit", "-m", "rotate key")

        hits, meta = scan_history(self.repo, max_commits=50)
        self.assertEqual(len(hits), 2)                       # old + new, not collapsed
        live = [h for h in hits if h["live"]]
        dead = [h for h in hits if not h["live"]]
        self.assertEqual(len(live), 1)
        self.assertEqual(len(dead), 1)                       # the OLD value to rotate

        # merge with a working-tree result that has the live NEW finding
        wt = {"findings": [{"vuln": "hardcoded_secret", "file": "a.py", "line": 1,
                            "code": 'api_key = "***"', "severity": "high"}],
              "counts": {}}
        out = apply_history(wt, hits, meta)
        self.assertEqual(out["history"]["deleted_secrets"], 1)
        self.assertEqual(out["history"]["still_in_worktree"], 1)
        import json as _json
        blob = _json.dumps(out)
        self.assertNotIn("oldtestval-0001", blob)      # redaction holds
        self.assertNotIn("newtestval-0002", blob)

    def test_non_source_file_is_out_of_scope(self):
        # Parity with the working-tree scan: a secret only ever in a .json config
        # (not a scanned source language) produces no history hit.
        from sbvf.sast.history_secrets import scan_history
        self._write("config.json", '{"api_key": "jsontestval-01"}\n')
        self._git("add", "config.json"); self._git("commit", "-m", "cfg")
        self._write("config.json", '{"api_key": ""}\n')
        self._git("add", "-A"); self._git("commit", "-m", "clear")
        hits, _meta = scan_history(self.repo, max_commits=50)
        self.assertEqual(hits, [])

    def test_history_survives_min_confidence_filter(self):
        # --history folds in before filters: a deleted secret stays reported even
        # when --min-confidence would otherwise reshape the set, and a live secret
        # is never mislabelled "deleted".
        from sbvf.sast.history_secrets import scan_history, apply_history
        from sbvf.sast.engine import filter_by_confidence
        self._write("a.py", 'api_key = "deadtestval-01"\n')
        self._git("add", "a.py"); self._git("commit", "-m", "add")
        self._write("a.py", 'secret_token = "livetestval-02"\n')  # old gone, new live
        self._git("add", "-A"); self._git("commit", "-m", "swap")

        wt = scan_path(self.repo)
        hits, meta = scan_history(self.repo, max_commits=50)
        merged = apply_history(wt, hits, meta)
        # one deleted (old), one live (new, already a working-tree finding)
        self.assertEqual(merged["history"]["deleted_secrets"], 1)
        self.assertEqual(merged["history"]["still_in_worktree"], 1)
        # applying a confidence filter afterwards must not crash or resurrect values
        filtered = filter_by_confidence(merged, "possible")
        import json as _json
        self.assertNotIn("deadtestval-01", _json.dumps(filtered))


class TestOwaspMapping(unittest.TestCase):
    """Every vulnerability class carries a valid OWASP Top 10 code for both
    editions (reviewer 7.9 compliance mapping). A typo in the table fails here."""

    def _vuln_classes(self):
        from sbvf.sast.model import VULN_INFO
        # the real vuln classes carry a "cwe"; the severity-tier entries do not
        return {k: v for k, v in VULN_INFO.items()
                if isinstance(v, dict) and "cwe" in v}

    def test_every_class_maps_to_a_valid_category(self):
        from sbvf.sast.model import OWASP_2021, OWASP_2025
        for name, info in self._vuln_classes().items():
            self.assertIn(info.get("owasp_2021"), OWASP_2021,
                          f"{name}: bad/missing owasp_2021")
            self.assertIn(info.get("owasp_2025"), OWASP_2025,
                          f"{name}: bad/missing owasp_2025")

    def test_severity_tiers_have_no_owasp(self):
        # critical/high/medium/low are severity metadata, not vuln classes.
        from sbvf.sast.model import VULN_INFO
        for tier in ("critical", "high", "medium", "low"):
            if tier in VULN_INFO:
                self.assertNotIn("owasp_2025", VULN_INFO[tier])

    def test_owasp_label_format_and_known_mappings(self):
        from sbvf.sast.model import owasp_label
        self.assertEqual(owasp_label("sqli", "2025"), "A05:2025 - Injection")
        self.assertEqual(owasp_label("sqli", "2021"), "A03:2021 - Injection")
        # SSRF is the headline mover: its own 2021 category, folded into A01 in 2025
        self.assertTrue(owasp_label("ssrf", "2021").startswith("A10:2021"))
        self.assertTrue(owasp_label("ssrf", "2025").startswith("A01:2025"))
        # a dependency CVE: 2021 components -> 2025 supply chain
        self.assertTrue(owasp_label("vulnerable_dependency", "2025").startswith("A03:2025"))
        # verified against the official per-category CWE lists (owasp.org/Top10):
        # CWE-209 is on the 2021 A04 Insecure Design list; the error-handling theme
        # became its own 2025 A10 category
        self.assertTrue(owasp_label("error_info_leak", "2021").startswith("A04:2021"))
        self.assertTrue(owasp_label("error_info_leak", "2025").startswith("A10:2025"))
        # CWE-327 Broken Crypto: 2021 A02 Cryptographic Failures -> 2025 A04
        self.assertTrue(owasp_label("weak_crypto", "2021").startswith("A02:2021"))
        self.assertTrue(owasp_label("weak_crypto", "2025").startswith("A04:2025"))
        self.assertEqual(owasp_label("not_a_class", "2025"), "")


class TestReport(unittest.TestCase):
    """CSV and HTML exporters (reviewer 7.9): injection-safe and exploitability-first."""

    RESULT = {
        "root": "/app", "frameworks": ["flask"], "files_scanned": 4,
        "findings": [
            # a possible (pattern) finding first in the list, to prove re-ordering
            {"vuln": "security_misconfig", "file": "s.py", "line": 1,
             "code": "DEBUG=True", "severity": "medium", "rule": "A02-debug"},
            # a proven one that must sort to the top
            {"vuln": "xss", "file": "=danger.php", "line": 2,
             "code": '"><img src=x onerror=alert(1)>', "sink": "echo",
             "source": "$_GET", "severity": "high",
             "message": "</style><script>pwn()</script>",
             "dynamic": {"confirmed": True}},
        ],
    }

    def test_csv_header_and_formula_injection_guard(self):
        from sbvf.sast.report import to_csv, CSV_COLUMNS
        csv_txt = to_csv(self.RESULT)
        rows = csv_txt.splitlines()
        self.assertEqual(rows[0], ",".join(CSV_COLUMNS))
        # the file cell "=danger.php" must be neutralised with a leading apostrophe
        self.assertTrue(any(c.startswith("'=danger.php") for c in rows[1].split(",")),
                        "formula-injection cell not prefixed")

    def test_csv_exploitability_first(self):
        from sbvf.sast.report import to_csv
        rows = to_csv(self.RESULT).splitlines()[1:]
        # proven xss sorts above the possible misconfig even though it was second
        self.assertIn("xss", rows[0])

    def test_report_groups_third_party_last_with_scope(self):
        from sbvf.sast.report import to_csv, to_html, CSV_COLUMNS
        res = {
            "root": "r", "frameworks": [], "files_scanned": 3,
            "findings": [
                {"vuln": "xss", "file": "vendor/lib/a.js", "line": 1, "severity": "high",
                 "confidence": "likely", "message": "lib"},
                {"vuln": "sqli", "file": "app/own.py", "line": 2, "severity": "high",
                 "confidence": "likely", "message": "own"},
            ],
            "vendored_files": {"vendor/lib/a.js": "third-party library: vendor/lib"},
        }
        rows = to_csv(res).splitlines()
        self.assertIn("scope", CSV_COLUMNS)
        self.assertIn("vendored_reason", CSV_COLUMNS)
        body = rows[1:]
        self.assertIn("app/own.py", body[0])       # first-party sorts first
        self.assertIn("first-party", body[0])
        self.assertIn("vendor/lib/a.js", body[1])   # third-party last
        self.assertIn("third-party", body[1])
        html = to_html(res)
        self.assertIn("bundled third-party", html)            # the note banner
        self.assertIn('class="badge scope-third"', html)      # the badge in the table
        self.assertIn("<th>Scope</th>", html)                 # the column header
        # A report with no vendored files keeps the original 8-column table.
        plain = to_html({"root": "r", "frameworks": [], "files_scanned": 1,
                         "findings": [{"vuln": "sqli", "file": "a.py", "line": 1,
                                       "severity": "high", "confidence": "likely"}]})
        self.assertNotIn("<th>Scope</th>", plain)
        self.assertNotIn('class="badge scope-third"', plain)   # badge unused (CSS rule may remain)

    def test_html_escapes_everything_and_sets_csp(self):
        from sbvf.sast.report import to_html
        html_txt = to_html(self.RESULT)
        self.assertIn("<!DOCTYPE html>", html_txt)
        self.assertIn("default-src 'none'", html_txt)
        # no attacker-controlled markup survives as live tags
        self.assertNotIn("<script>pwn", html_txt)
        self.assertNotIn("<img src=x onerror", html_txt)
        self.assertIn("&lt;", html_txt)                 # escaping happened
        # OWASP compliance breakdown is present
        self.assertIn("OWASP Top 10", html_txt)

    def test_html_omits_proof_response_excerpt(self):
        from sbvf.sast.report import to_html
        res = {"root": "/a", "frameworks": [], "files_scanned": 1, "findings": [
            {"vuln": "sqli", "file": "a.py", "line": 1, "code": "x", "severity": "high",
             "dynamic": {"confirmed": True,
                         "proof": {"response_excerpt": "PROOF-BODY-MARKER-XYZ"}}},
        ]}
        self.assertNotIn("PROOF-BODY-MARKER-XYZ", to_html(res))


class TestScanCodeEncoding(unittest.TestCase):
    """scan_code's progress output must not crash when stdout cannot encode a
    non-ASCII path/finding. The MCP server shells out to `scan_code ... --json`
    and captures stdout, so on Windows the stream falls back to cp1252 and a CJK
    path used to raise UnicodeEncodeError and abort the scan."""

    def test_non_encodable_output_does_not_crash(self):
        import io
        from sbvf import scan_code
        with tempfile.TemporaryDirectory() as d:
            # a CJK directory + filename and a finding, so on_step prints the path
            sub = os.path.join(d, "\u6a21\u5757")      # 模块
            os.makedirs(sub)
            with open(os.path.join(sub, "\u65e5\u672c\u8a9e.py"), "w", encoding="utf-8") as fh:
                fh.write("import os\nos.system(input())\n")
            # a cp1252 stream (errors=strict) is exactly the Windows-pipe case
            cp1252_out = io.TextIOWrapper(io.BytesIO(), encoding="cp1252", errors="strict")
            cp1252_err = io.TextIOWrapper(io.BytesIO(), encoding="cp1252", errors="strict")
            old_out, old_err = sys.stdout, sys.stderr
            sys.stdout, sys.stderr = cp1252_out, cp1252_err
            try:
                try:
                    scan_code.main([d])                # must reconfigure the streams
                except SystemExit:
                    pass                               # exits non-zero when findings exist
            finally:
                sys.stdout, sys.stderr = old_out, old_err
            # the finding line (with the CJK path) was written, not dropped
            cp1252_out.seek(0)
            self.assertIn("\u6a21\u5757", cp1252_out.buffer.getvalue().decode("utf-8"))


class TestVendoredClassifier(unittest.TestCase):
    """classify_vendored separates third-party findings from first-party ones by
    EVIDENCE (path + licence/manifest/banner), never by share of findings, and
    never groups a proven finding. See sbvf/sast/vendored.py."""

    JQUERY = ("/*!\n * jQuery JavaScript Library v1.12.4\n * https://jquery.com/\n"
              " * Copyright jQuery Foundation\n * Released under the MIT license\n */\n"
              "function x(){}\n")
    # a Yii-style first-party header: @license URL + a dotted number only in prose
    YII_CORE = ("<?php\n/**\n * CHttpRequest class file.\n * @author Q X\n"
                " * @link https://www.yiiframework.com/\n"
                " * @license https://www.yiiframework.com/license/\n */\n\n"
                "/**\n * Note, the pathinfo is decoded starting from 1.1.4.\n */\n"
                "class CHttpRequest {}\n")
    WP_PLUGIN = ("<?php\n/*\nPlugin Name: My Plugin\nVersion: 2.3.1\n"
                 "License: GPL2\n*/\nfunction mine(){}\n")
    COMPANY = ("<?php\n// Copyright (c) 2024 Acme Corp. All rights reserved.\n"
               "class Foo {}\n")

    def _classify(self, tree, findings, **kw):
        """tree: {relpath: file-contents}; findings: list of relpaths (or (path, dyn))."""
        import tempfile
        from sbvf.sast.vendored import classify_vendored
        with tempfile.TemporaryDirectory() as d:
            for rel, content in tree.items():
                p = os.path.join(d, rel.replace("/", os.sep))
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(content)
            fd = []
            for f in findings:
                if isinstance(f, tuple):
                    fd.append({"file": f[0], "dynamic": f[1]})
                else:
                    fd.append({"file": f})
            return classify_vendored(d, fd, **kw)

    def test_strong_path_segments_group(self):
        for seg in ("third_party", "thirdparty", "bower_components"):
            v = self._classify({f"{seg}/pkg/a.js": "x=1\n"}, [f"{seg}/pkg/a.js"])
            self.assertIn(f"{seg}/pkg/a.js", v, seg)

    def test_yii_protected_extensions_group(self):
        v = self._classify({"protected/extensions/foo/F.php": "<?php\n"},
                           ["protected/extensions/foo/F.php"])
        self.assertIn("protected/extensions/foo/F.php", v)

    def test_vendors_dir_needs_corroboration(self):
        # first-party "vendors/" (suppliers) with a real finding and NO licence/banner
        # must NOT be grouped
        v = self._classify({"app/vendors/views.py": "q='select '+x\n"},
                           ["app/vendors/views.py"])
        self.assertEqual(v, {})
        # ...but a licence file in the package dir corroborates it
        v = self._classify({"app/vendors/acme/x.py": "q=1\n",
                            "app/vendors/acme/LICENSE": "MIT\n"},
                           ["app/vendors/acme/x.py"])
        self.assertIn("app/vendors/acme/x.py", v)

    def test_banner_groups_a_lone_library_file(self):
        v = self._classify({"web/js/jquery.js": self.JQUERY}, ["web/js/jquery.js"])
        self.assertIn("web/js/jquery.js", v)

    def test_real_world_banners_group(self):
        # Shapes seen in the wild: one-line jQuery, jQuery UI with a "-" separator,
        # and a "### Name vX - date ###" plugin header.
        banners = {
            "a.js": "/*! jQuery v3.6.0 | (c) OpenJS Foundation | jquery.org/license */\n",
            "b.js": "/*! jQuery UI - v1.12.1 - 2016-09-14\n* http://jqueryui.com\n"
                    "* Copyright jQuery Foundation; Licensed MIT */\n",
            "c.js": "/*\n ### jQuery Multiple File Upload Plugin v1.48 - 2012-07-19 ###\n"
                    " * Home: https://example.com/\n * Licensed under the MIT license\n */\n",
        }
        v = self._classify(banners, list(banners))
        self.assertEqual(set(v), {"a.js", "b.js", "c.js"}, v)

    def test_prose_with_licence_header_not_grouped(self):
        # A dotted number in a prose clause, even v-prefixed, is not a banner — and a
        # WordPress-style "Requires PHP x.y" line is prose too, not a library name.
        prose = {
            "x.php": "<?php\n/**\n * @license https://example.com/license\n"
                     " * Behaviour decoded starting from v1.1.4 for older clients.\n */\n"
                     "class X {}\n",
            "y.php": "<?php\n/*\n * Plugin by us. Licensed MIT.\n"
                     " * Requires PHP 7.4.0 or newer.\n */\nfunction y(){}\n",
            # a "Label: x.y" line (version after a colon) is not a library name
            "z.php": "<?php\n/*\n * Our module. Licensed under MIT.\n"
                     " * API: 2.0\n */\nfunction z(){}\n",
        }
        v = self._classify(prose, list(prose))
        self.assertEqual(v, {}, v)

    def test_first_party_lookalikes_not_grouped(self):
        tree = {"src/CHttpRequest.php": self.YII_CORE,
                "wp/my-plugin.php": self.WP_PLUGIN,
                "src/Foo.php": self.COMPANY}
        v = self._classify(tree, list(tree))
        self.assertEqual(v, {}, v)

    def test_many_findings_alone_do_not_group(self):
        # a first-party controller with 20 findings is not "probably a library"
        findings = [f"app/BigController.php" for _ in range(20)]
        v = self._classify({"app/BigController.php": "<?php\nclass C {}\n"}, findings)
        self.assertEqual(v, {})

    def test_proven_finding_is_never_grouped(self):
        # even in a clearly third-party path, a confirmed exploit stays first-party
        v = self._classify({"third_party/lib/x.js": "x=1\n"},
                           [("third_party/lib/x.js", {"confirmed": True})])
        self.assertEqual(v, {})

    def test_single_file_target_not_classified(self):
        v = self._classify({"third_party/lib/x.js": "x=1\n"},
                           ["third_party/lib/x.js"], single_file=True)
        self.assertEqual(v, {})


class TestDigitGuardSanitizer(unittest.TestCase):
    """A strict digit-validation if-guard (is_numeric/ctype_digit/anchored
    preg_match) sanitises the value it dominates, so the guarded path is not a
    false positive — but a sink on the failing or pre-guard path still fires.
    Models DVWA bac/medium. Runs under both PHP parsers in CI."""

    def _sqli(self, body):
        src = "<?php\n" + body + "\n"
        return [f for f in PhpAnalyzer("php-native").analyze("x.php", src)
                if f.vuln == "sqli"]

    def _has(self, body, vuln):
        src = "<?php\n" + body + "\n"
        return any(f.vuln == vuln
                   for f in PhpAnalyzer("php-native").analyze("x.php", src))

    # ---- the guard dominates the sink -> no false positive ----
    def test_negated_else_copy(self):
        # DVWA bac/medium shape: validate the superglobal, copy it in the else.
        self.assertEqual(self._sqli(
            "if (!preg_match('/^\\d+$/', $_GET['user_id'])) { echo 'bad'; }"
            " else { $id = $_GET['user_id'];"
            " mysqli_query($c, \"SELECT * FROM u WHERE id = '$id'\"); }"), [])

    def test_positive_is_numeric(self):
        self.assertEqual(self._sqli(
            "if (is_numeric($_GET['id'])) { $id = $_GET['id'];"
            " mysqli_query($c, \"SELECT * FROM u WHERE id = '$id'\"); }"), [])

    def test_negated_exit_then_sink(self):
        self.assertEqual(self._sqli(
            "if (!ctype_digit($_GET['id'])) { exit; }"
            " mysqli_query($c, \"SELECT * FROM u WHERE id = '\" . $_GET['id'] . \"'\");"), [])

    def test_direct_superglobal_in_block(self):
        self.assertEqual(self._sqli(
            "if (is_numeric($_GET['id'])) {"
            " mysqli_query($c, \"SELECT * FROM u WHERE id = '\" . $_GET['id'] . \"'\"); }"), [])

    def test_preg_match_eq_one(self):
        self.assertEqual(self._sqli(
            "if (preg_match('/^\\d+$/', $_GET['id']) === 1) {"
            " mysqli_query($c, \"SELECT * FROM u WHERE id = '\" . $_GET['id'] . \"'\"); }"), [])

    # ---- the guard does NOT dominate / is too weak -> still fires ----
    def test_sink_before_guard_fires(self):
        self.assertTrue(self._sqli(
            "mysqli_query($c, \"SELECT * FROM u WHERE id = '\" . $_GET['id'] . \"'\");"
            " if (!is_numeric($_GET['id'])) { exit; }"))

    def test_failing_branch_fires(self):
        self.assertTrue(self._sqli(
            "if (!is_numeric($_GET['id'])) {"
            " mysqli_query($c, \"SELECT * FROM u WHERE id = '\" . $_GET['id'] . \"'\"); }"))

    def test_guard_without_exit_fires(self):
        self.assertTrue(self._sqli(
            "if (!is_numeric($_GET['id'])) { echo 'bad'; }"
            " mysqli_query($c, \"SELECT * FROM u WHERE id = '\" . $_GET['id'] . \"'\");"))

    def test_nested_exit_does_not_dominate(self):
        self.assertTrue(self._sqli(
            "if (!is_numeric($_GET['id'])) { if ($log) { exit; } }"
            " mysqli_query($c, \"SELECT * FROM u WHERE id = '\" . $_GET['id'] . \"'\");"))

    def test_or_in_positive_guard_fires(self):
        self.assertTrue(self._sqli(
            "if (is_numeric($_GET['id']) || $admin) { $id = $_GET['id'];"
            " mysqli_query($c, \"SELECT * FROM u WHERE id = '$id'\"); }"))

    def test_and_in_negated_guard_fires(self):
        self.assertTrue(self._sqli(
            "if (!is_numeric($_GET['id']) && $strict) { exit; }"
            " mysqli_query($c, \"SELECT * FROM u WHERE id = '\" . $_GET['id'] . \"'\");"))

    def test_reassignment_after_guard_fires(self):
        self.assertTrue(self._sqli(
            "if (is_numeric($_GET['id'])) { $id = $_GET['id']; $id = $_GET['other'];"
            " mysqli_query($c, \"SELECT * FROM u WHERE id = '$id'\"); }"))

    def test_other_variable_not_validated_fires(self):
        self.assertTrue(self._sqli(
            "if (is_numeric($_GET['a'])) { $b = $_GET['b'];"
            " mysqli_query($c, \"SELECT * FROM u WHERE id = '$b'\"); }"))

    def test_unanchored_regex_fires(self):
        self.assertTrue(self._sqli(
            "if (preg_match('/\\d+/', $_GET['id'])) {"
            " mysqli_query($c, \"SELECT * FROM u WHERE id = '\" . $_GET['id'] . \"'\"); }"))

    def test_multiline_flag_fires(self):
        self.assertTrue(self._sqli(
            "if (preg_match('/^\\d+$/m', $_GET['id'])) {"
            " mysqli_query($c, \"SELECT * FROM u WHERE id = '\" . $_GET['id'] . \"'\"); }"))

    def test_alternation_regex_fires(self):
        self.assertTrue(self._sqli(
            "if (preg_match('/^\\d+$|^x$/', $_GET['id'])) {"
            " mysqli_query($c, \"SELECT * FROM u WHERE id = '\" . $_GET['id'] . \"'\"); }"))

    def test_word_charset_in_unquoted_context_fires(self):
        self.assertTrue(self._sqli(
            "if (preg_match('/^\\w+$/', $_GET['id'])) {"
            " mysqli_query($c, \"SELECT * FROM u WHERE id = \" . $_GET['id']); }"))

    def test_substr_subject_does_not_validate(self):
        self.assertTrue(self._sqli(
            "if (preg_match('/^\\d+$/', substr($_GET['id'], 0, 3))) {"
            " mysqli_query($c, \"SELECT * FROM u WHERE id = '\" . $_GET['id'] . \"'\"); }"))

    def test_isset_and_is_numeric_quiet(self):
        # A ``&&`` chain keeps the guard on any operand: isset(..) && is_numeric(..).
        self.assertEqual(self._sqli(
            "if (isset($_GET['id']) && is_numeric($_GET['id'])) {"
            " mysqli_query($c, \"SELECT * FROM u WHERE id = '\" . $_GET['id'] . \"'\"); }"), [])

    def test_bare_var_copy_quiet(self):
        self.assertEqual(self._sqli(
            "$id = $_GET['id']; if (!is_numeric($id)) { exit; }"
            " $q = \"SELECT * FROM u WHERE id = '$id'\"; mysqli_query($c, $q);"), [])

    def test_mixed_rhs_still_tainted(self):
        # One guarded input does not clean a second, unguarded, tainted value.
        self.assertTrue(self._sqli(
            "$name = $_GET['name']; if (is_numeric($_GET['id'])) {"
            " $q = \"SELECT * FROM u WHERE id = \" . $_GET['id'] . \" AND n = '$name'\";"
            " mysqli_query($c, $q); }"))

    def test_trailing_text_after_condition_fires(self):
        self.assertTrue(self._sqli(
            "if (!is_numeric($_GET['id'])) if ($log) { exit; }"
            " mysqli_query($c, \"SELECT * FROM u WHERE id = '\" . $_GET['id'] . \"'\");"))

    def test_reassignment_mid_statement_fires(self):
        self.assertTrue(self._sqli(
            "$id = $_GET['id']; if (!is_numeric($id)) { exit; }"
            " if ($x) $id = $_GET['o'];"
            " mysqli_query($c, \"SELECT * FROM u WHERE id = '$id'\");"))

    def test_foreach_rebind_fires(self):
        self.assertTrue(self._sqli(
            "$id = $_GET['id']; if (!is_numeric($id)) { exit; }"
            " foreach ($_POST['ids'] as $id) {"
            " mysqli_query($c, \"SELECT * FROM u WHERE id = '$id'\"); }"))

    def test_switch_case_boundary_fires(self):
        # An exiting guard in one case does not dominate a sink in another. The
        # intermediate `$m = 1;` makes the `if` its own statement so the guard parses.
        self.assertTrue(self._sqli(
            "switch ($_GET['mode']) {"
            " case 'a': $m = 1; if (!is_numeric($_GET['id'])) { exit; } break;"
            " case 'b': mysqli_query($c, \"SELECT * FROM u WHERE id = '\""
            " . $_GET['id'] . \"'\"); break; }"))

    def test_endif_boundary_fires(self):
        self.assertTrue(self._sqli(
            "if ($a): $m = 1; if (!is_numeric($_GET['id'])) { exit; } endif;"
            " mysqli_query($c, \"SELECT * FROM u WHERE id = '\" . $_GET['id'] . \"'\");"))

    def test_list_destructure_rebind_fires(self):
        self.assertTrue(self._sqli(
            "$id = $_GET['id']; if (!is_numeric($id)) { exit; }"
            " list($id, $x) = explode(',', $_POST['p']);"
            " mysqli_query($c, \"SELECT * FROM u WHERE id = '$id'\");"))

    def test_conditional_reassign_does_not_leak(self):
        # The guard only covers the if-body; the value keeps its pre-block taint on the
        # path that skips the block, so the safe label must not leak past block exit.
        self.assertTrue(self._sqli(
            "$id = $_GET['id']; if (is_numeric($_GET['id'])) { $id = $_GET['id']; }"
            " mysqli_query($c, \"SELECT * FROM u WHERE id = '$id'\");"))

    def test_idor_still_fires_under_digit_guard(self):
        # Validating a value's FORMAT is not an access-control check: IDOR survives.
        self.assertTrue(self._has(
            "if (is_numeric($_GET['id'])) { $id = $_GET['id'];"
            " $u = User::find($id); echo $u->name; }", "idor"))

    def test_idor_fires_direct_under_negated_guard(self):
        self.assertTrue(self._has(
            "if (!is_numeric($_GET['id'])) { exit; }"
            " $u = User::find($_GET['id']); echo $u->name;", "idor"))

    def test_idor_fires_through_if_else(self):
        self.assertTrue(self._has(
            "if (is_numeric($_GET['id'])) { $id = $_GET['id']; } else { $id = 1; }"
            " $u = User::find($id); echo $u->name;", "idor"))

    def test_idor_fires_through_copy_chain(self):
        self.assertTrue(self._has(
            "if (is_numeric($_GET['id'])) { $id = $_GET['id']; $uid = $id;"
            " $u = User::find($uid); echo $u->name; }", "idor"))

    def test_idor_quiet_when_int_cast(self):
        # An (int) cast is a real sanitizer of the access key -> no IDOR.
        self.assertFalse(self._has(
            "if (is_numeric($_GET['id'])) { $id = $_GET['id']; }"
            " $u = User::find((int)$id); echo $u->name;", "idor"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
