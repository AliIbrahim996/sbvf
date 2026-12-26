"""Tests for the AI second-opinion detector (reviewer 7.8).

Everything runs offline with a scripted FakeProvider: no network, no real LLM. These
tests prove the *mechanism* (anonymization, validation, merge, the privacy gate and
the prompt-injection delimiting) -- never that a real model detects well; that is
what the manual `benchmarks/ai_detection.py` snapshot measures."""
import json
import os
import tempfile
import unittest

from sbvf import aidetect
from sbvf.aidetect import (anonymize_source, merge_findings, neutral_label,
                           validate_candidates)
from sbvf.agents.detector import CODE_CLOSE, CODE_OPEN, DetectorAgent
from sbvf.agents.provider import LLMProvider


class FakeProvider(LLMProvider):
    """Returns a fixed JSON response, ignoring the prompt. No network."""
    name = "fake"

    def __init__(self, response: str):
        super().__init__(model="fake-1")
        self._response = response

    def complete(self, system, user, *, max_tokens=1024):
        return self._response


ALLOWED = {"sqli", "xss", "command_injection", "file_inclusion"}


class TestAnonymize(unittest.TestCase):
    def test_preserves_line_count(self):
        src = "a = 1\n// SQL injection here\nb = 2\n"
        self.assertEqual(src.count("\n"), anonymize_source(src).count("\n"))

    def test_redacts_hint_comments_keeps_code(self):
        src = "$q = $_GET['id'];  // classic SQL injection sink\nrun($q);\n"
        out = anonymize_source(src)
        self.assertNotIn("SQL injection", out)
        self.assertIn("$q = $_GET['id'];", out)   # code survives
        self.assertIn("run($q);", out)

    def test_leaves_urls_alone(self):
        src = 'u = "http://example.com/x"  # harmless\n'
        out = anonymize_source(src)
        self.assertIn("http://example.com/x", out)

    def test_block_comment_hint_blanked(self):
        src = "/* this is the SQL injection source */\ncode()\n"
        out = anonymize_source(src)
        self.assertNotIn("injection", out)
        self.assertEqual(src.count("\n"), out.count("\n"))

    def test_neutral_label_keeps_extension(self):
        self.assertEqual(neutral_label("vulnerabilities/sqli/low.php", 7), "module_007.php")


class TestValidate(unittest.TestCase):
    SRC = "line one\n$id = $_GET['id'];\nquery($id);\nline four\n"

    def test_valid_quote_snaps_line(self):
        cands = [{"vuln": "sqli", "line": 2, "line_quote": "$id = $_GET['id'];",
                  "param": "id", "method": "GET", "sink": "query", "why": "x"}]
        valid, skipped = validate_candidates(cands, "a.php", self.SRC, "php-native", ALLOWED)
        self.assertEqual(len(valid), 1)
        self.assertEqual(skipped, [])
        f = valid[0]
        self.assertEqual(f["line"], 2)
        self.assertEqual(f["file"], "a.php")
        self.assertEqual(f["framework"], "php-native")
        self.assertEqual(f["method"], "GET")
        self.assertEqual(f["detector"], "ai")

    def test_line_number_drift_is_snapped(self):
        cands = [{"vuln": "sqli", "line": 4, "line_quote": "query($id);"}]  # off by 1
        valid, _ = validate_candidates(cands, "a.php", self.SRC, "php-native", ALLOWED)
        self.assertEqual(valid[0]["line"], 3)   # snapped to the real match

    def test_quote_not_found_skipped(self):
        cands = [{"vuln": "sqli", "line": 2, "line_quote": "DROP TABLE users"}]
        valid, skipped = validate_candidates(cands, "a.php", self.SRC, "php-native", ALLOWED)
        self.assertEqual(valid, [])
        self.assertIn("not found", skipped[0]["reason"])

    def test_quote_far_from_reported_line_skipped(self):
        # quote exists at line 3 but reported as line 50 -> outside +/-3 -> skipped
        cands = [{"vuln": "sqli", "line": 50, "line_quote": "query($id);"}]
        valid, skipped = validate_candidates(cands, "a.php", self.SRC, "php-native", ALLOWED)
        self.assertEqual(valid, [])

    def test_class_outside_taxonomy_skipped(self):
        cands = [{"vuln": "telepathy", "line": 2, "line_quote": "$id = $_GET['id'];"}]
        valid, skipped = validate_candidates(cands, "a.php", self.SRC, "php-native", ALLOWED)
        self.assertEqual(valid, [])
        self.assertIn("taxonomy", skipped[0]["reason"])

    def test_short_quote_skipped(self):
        cands = [{"vuln": "sqli", "line": 2, "line_quote": "$"}]
        valid, skipped = validate_candidates(cands, "a.php", self.SRC, "php-native", ALLOWED)
        self.assertEqual(valid, [])

    def test_validates_against_anonymized_text_with_original_code(self):
        # The model saw the comment-blanked line and quotes the code; validation must
        # still match (against `sent`) and report the ORIGINAL line as `code`.
        src = "$q = $_GET['id'];  // classic SQL injection sink\nrun($q);\n"
        sent = anonymize_source(src)
        self.assertNotIn("injection", sent)                     # comment blanked
        cands = [{"vuln": "sqli", "line": 1, "line_quote": "$q = $_GET['id'];"}]
        valid, skipped = validate_candidates(cands, "a.php", sent, "php-native",
                                             ALLOWED, display_source=src)
        self.assertEqual(len(valid), 1, skipped)
        self.assertIn("SQL injection sink", valid[0]["code"])    # code from original

    def test_respaced_quote_still_matches(self):
        src = "x = $_GET['id'];\n"
        cands = [{"vuln": "sqli", "line": 1, "line_quote": "x = $_GET[ 'id' ];"}]
        valid, _ = validate_candidates(cands, "a.php", src, "php-native", ALLOWED)
        self.assertEqual(len(valid), 1)


class TestMerge(unittest.TestCase):
    def test_overlap_vs_ai_only(self):
        engine = [{"file": "a.php", "vuln": "sqli", "line": 10}]
        ai = [
            {"file": "a.php", "vuln": "sqli", "line": 11},       # within +/-2 -> overlap
            {"file": "a.php", "vuln": "xss", "line": 10},        # diff class -> ai_only
            {"file": "b.php", "vuln": "sqli", "line": 10},       # diff file -> ai_only
        ]
        out = merge_findings(engine, ai)
        self.assertEqual(len(out["overlap"]), 1)
        self.assertEqual(len(out["ai_only"]), 2)
        self.assertEqual(len(out["union"]), 1 + 2)   # engine + ai_only


class TestDetectorAgent(unittest.TestCase):
    def test_hardening_delimiters_and_data_language(self):
        agent = DetectorAgent(FakeProvider("{}"), sorted(ALLOWED))
        self.assertIn(CODE_OPEN, agent.system_prompt)
        self.assertIn("DATA", agent.system_prompt.upper())
        user = agent.build_user({"label": "m.php", "code": "evil()"})
        self.assertIn(CODE_OPEN, user)
        self.assertIn(CODE_CLOSE, user)
        self.assertIn("evil()", user)

    def test_candidates_normalize_and_filter(self):
        resp = json.dumps({"findings": [
            {"vuln": "sqli", "line": 2, "line_quote": "q", "method": "weird"},
            {"vuln": "not_a_class", "line": 1, "line_quote": "x"},     # dropped
        ]})
        agent = DetectorAgent(FakeProvider(resp), sorted(ALLOWED))
        cands = agent.candidates("m.php", "code")
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0]["method"], "GET")      # bad method coerced


class TestDetectPathsEndToEnd(unittest.TestCase):
    def test_enabled_gate_and_merge(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "handler.py")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("import os\n"
                         "def h(req):\n"
                         "    cmd = req.args.get('c')\n"
                         "    os.system(cmd)\n")
            resp = json.dumps({"findings": [
                {"vuln": "command_injection", "line": 4,
                 "line_quote": "os.system(cmd)", "param": "c", "method": "GET",
                 "sink": "os.system", "why": "req arg to os.system"}]})
            provider = FakeProvider(resp)

            # privacy gate: off unless explicitly enabled
            with self.assertRaises(PermissionError):
                aidetect.detect_paths(d, provider, enabled=False)

            out = aidetect.detect_paths(d, provider, enabled=True,
                                        allowed_classes=sorted(ALLOWED))
            # the validated AI candidate is present and quote-verified
            self.assertTrue(any(f["vuln"] == "command_injection" and f["detector"] == "ai"
                                for f in out["ai_valid"]))
            # union never contains an unvalidated candidate
            for f in out["union"]:
                if f.get("detector") == "ai":
                    self.assertTrue(f["code"])  # real line text, from the file

    def test_unvalidated_never_reaches_union(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "a.py"), "w", encoding="utf-8") as fh:
                fh.write("x = 1\ny = 2\n")
            # quote does not exist in the file -> must be skipped, not merged
            resp = json.dumps({"findings": [
                {"vuln": "sqli", "line": 1, "line_quote": "DELETE FROM accounts"}]})
            out = aidetect.detect_paths(d, FakeProvider(resp), enabled=True,
                                        allowed_classes=sorted(ALLOWED))
            self.assertEqual(out["ai_valid"], [])
            self.assertTrue(any("not found" in s.get("reason", "") for s in out["skipped"]))


class TestBenchmarkScoring(unittest.TestCase):
    def test_score_result_three_rows(self):
        from benchmarks.ai_detection import score_result
        detect = {
            "engine": [{"vuln": "sqli", "file": "vulnerabilities/sqli/source/low.php"}],
            "ai_valid": [{"vuln": "file_inclusion", "file": "vulnerabilities/fi/index.php"}],
            "union": [{"vuln": "sqli", "file": "vulnerabilities/sqli/source/low.php"},
                      {"vuln": "file_inclusion", "file": "vulnerabilities/fi/index.php"}],
            "ai_only": [{"vuln": "file_inclusion", "file": "vulnerabilities/fi/index.php"}],
            "overlap": [],
        }
        expected = [
            {"vuln": "sqli", "vuln_paths": ["vulnerabilities/sqli/source/low.php"]},
            {"vuln": "file_inclusion", "file_hint": "vulnerabilities/fi/"},
        ]
        scored = score_result(detect, expected)
        # engine finds sqli but misses file inclusion; AI-alone finds only fi;
        # the union recalls both -> the whole point of the proof.
        self.assertIn("file_inclusion", scored["engine"]["missed"])
        self.assertIn("file_inclusion", scored["ai_alone"]["found"])
        self.assertEqual(scored["union"]["recall"], 1.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
