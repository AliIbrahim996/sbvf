"""Offline unit tests for the scanner-comparison normalizers
(``benchmarks/semgrep_compare.py``): Semgrep, Bandit and njsscan JSON -> SBVF taxonomy.

No Docker and no network — every test feeds a trimmed, real-shaped tool report (the
shapes captured from the pinned images) through the normalizers. Fixtures deliberately
omit each tool's source-echo fields (Bandit ``code``, njsscan ``match_string``), which
on a real app can contain the app's own hardcoded secrets.

Runnable with pytest or ``python -m tests.test_scanner_compare``.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from benchmarks.semgrep_compare import (  # noqa: E402
    APP_LANGS, CWE_MAP, _apply_excludes, _cwe_int, build_adapters, build_cwe_map,
    normalize_bandit, normalize_njsscan, normalize_semgrep,
)


class TestCweInt(unittest.TestCase):
    def test_string_forms(self):
        self.assertEqual(_cwe_int("CWE-89"), 89)
        self.assertEqual(_cwe_int("CWE-79: Cross-site Scripting"), 79)
        self.assertEqual(_cwe_int("cwe_502"), 502)

    def test_bare_int_and_numeric_string(self):
        self.assertEqual(_cwe_int(78), 78)       # Bandit issue_cwe.id
        self.assertEqual(_cwe_int("94"), 94)

    def test_non_cwe(self):
        self.assertIsNone(_cwe_int(None))
        self.assertIsNone(_cwe_int("n/a"))
        self.assertIsNone(_cwe_int(True))


class TestBanditNormalizer(unittest.TestCase):
    SAMPLE = {
        "errors": [],
        "results": [
            {"test_id": "B307", "test_name": "blacklist",
             "issue_cwe": {"id": 78}, "filename": "./app.py", "line_number": 3},
            {"test_id": "B102", "test_name": "exec_used",
             "issue_cwe": {"id": 78}, "filename": "./app.py", "line_number": 4},
            {"test_id": "B602", "test_name": "subprocess_popen_with_shell_equals_true",
             "issue_cwe": {"id": 78}, "filename": "./app.py", "line_number": 5},
            {"test_id": "B404", "test_name": "blacklist",
             "issue_cwe": {"id": 78}, "filename": "./app.py", "line_number": 1},
            {"test_id": "B999", "test_name": "made_up",
             "issue_cwe": {"id": 1234567}, "filename": "./app.py", "line_number": 9},
        ],
    }

    def test_exec_eval_overridden_to_code_injection(self):
        findings, _ = normalize_bandit(self.SAMPLE)
        by_line = {f["line"]: f["vuln"] for f in findings}
        self.assertEqual(by_line[3], "code_injection")   # B307 eval (tagged CWE-78)
        self.assertEqual(by_line[4], "code_injection")   # B102 exec (tagged CWE-78)

    def test_real_shell_stays_command_injection(self):
        findings, _ = normalize_bandit(self.SAMPLE)
        by_line = {f["line"]: f["vuln"] for f in findings}
        self.assertEqual(by_line[5], "command_injection")  # B602 shell=True
        self.assertEqual(by_line[1], "command_injection")  # B404 import (native CWE-78)

    def test_unmapped_cwe_dropped_not_reclassified(self):
        findings, info = normalize_bandit(self.SAMPLE)
        self.assertEqual(len(findings), 4)
        self.assertEqual(info["dropped_unmapped"], 1)
        self.assertEqual(info["unmapped_cwes"], [1234567])

    def test_paths_made_relative(self):
        findings, _ = normalize_bandit(self.SAMPLE)
        self.assertTrue(all(f["file"] == "app.py" for f in findings))


class TestNjsscanNormalizer(unittest.TestCase):
    SAMPLE = {
        "njsscan_version": "1.0.2",
        "errors": [],
        "nodejs": {
            "node_sqli_injection": {
                "metadata": {"cwe": "CWE-89: SQL Injection"},
                "files": [{"file_path": "/src/routes/db.js", "match_lines": [12, 12]}],
            },
        },
        "templates": {
            "ejs_ect_template": {
                "metadata": {"cwe": "CWE-79: Cross-site Scripting"},
                "files": [{"file_path": "/src/views/p.ejs", "match_lines": [1, 1]}],
            },
        },
    }

    def test_reads_both_sections(self):
        findings, info = normalize_njsscan(self.SAMPLE)
        vulns = {f["vuln"] for f in findings}
        self.assertIn("sqli", vulns)          # nodejs section
        self.assertIn("xss", vulns)           # templates section (would be lost if skipped)
        self.assertEqual(info["version"], "1.0.2")

    def test_file_and_line(self):
        findings, _ = normalize_njsscan(self.SAMPLE)
        xss = next(f for f in findings if f["vuln"] == "xss")
        self.assertEqual(xss["file"], "views/p.ejs")
        self.assertEqual(xss["line"], 1)

    def test_unmapped_cwe_counted(self):
        sample = {"njsscan_version": "1.0.2", "errors": [], "templates": {},
                  "nodejs": {"r": {"metadata": {"cwe": "CWE-1004: httponly"},
                                   "files": [{"file_path": "/src/a.js",
                                              "match_lines": [1, 1]}]}}}
        findings, info = normalize_njsscan(sample)
        self.assertEqual(findings, [])
        self.assertEqual(info["dropped_unmapped"], 1)
        self.assertEqual(info["unmapped_cwes"], [1004])


class TestSemgrepNormalizer(unittest.TestCase):
    def test_cwe_list_and_drop(self):
        data = {"version": "1.0", "errors": [], "results": [
            {"path": "/src/a.py", "start": {"line": 7},
             "extra": {"metadata": {"cwe": ["CWE-89: SQLi"]}}},
            {"path": "/src/b.py", "start": {"line": 2},
             "extra": {"metadata": {"cwe": "CWE-1004: no-sbvf-class"}}},
        ]}
        findings, info = normalize_semgrep(data)
        self.assertEqual([f["vuln"] for f in findings], ["sqli"])
        self.assertEqual(info["dropped_unmapped"], 1)
        self.assertEqual(info["unmapped_cwes"], [1004])


class TestExcludesAndConfig(unittest.TestCase):
    def test_apply_excludes_drops_skipped_dirs(self):
        findings = [{"vuln": "xss", "file": "data/static/codefixes/x.ts", "line": 1},
                    {"vuln": "sqli", "file": "routes/db.js", "line": 2}]
        kept = _apply_excludes(findings)
        self.assertEqual([f["file"] for f in kept], ["routes/db.js"])

    def test_cwe_map_core_classes(self):
        m = build_cwe_map()
        self.assertEqual(m, CWE_MAP)
        self.assertEqual(m.get(89), "sqli")
        self.assertEqual(m.get(78), "command_injection")
        self.assertEqual(m.get(95), "code_injection")   # hierarchy synonym

    def test_language_applicability(self):
        ads = {a.key: a for a in build_adapters()}
        self.assertTrue(ads["semgrep"].applies_to("dvwa"))      # multi-language
        self.assertTrue(ads["bandit"].applies_to("dsvw"))       # python
        self.assertFalse(ads["bandit"].applies_to("dvna"))      # not python
        self.assertTrue(ads["njsscan"].applies_to("dvna"))      # js
        self.assertFalse(ads["njsscan"].applies_to("juiceshop"))  # ts -> n/a, not a miss
        self.assertIn("juiceshop", APP_LANGS)


if __name__ == "__main__":
    unittest.main(verbosity=2)
