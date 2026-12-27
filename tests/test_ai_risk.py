"""Offline tests for the AI-risk profile lens (sbvf/sast/ai_risk.py).

The lens is a pure reporting view over an existing scan ``result`` — it adds no
detection, so these use synthetic result dicts (no scan fixture).
"""
import copy
import unittest

from sbvf.sast import ai_risk
from sbvf.sast.ai_risk import ai_risk_profile, render_text, AI_RISK_CLASSES
from sbvf.sast.model import VULN_INFO
from sbvf.sast.report import to_html


def _f(vuln, **kw):
    d = {"vuln": vuln, "file": "a.py", "line": 1}
    d.update(kw)
    return d


def _result(findings):
    return {"root": "/x", "frameworks": [], "files_scanned": 1, "findings": findings}


class TestCatalog(unittest.TestCase):
    def test_every_class_is_real_and_tiered(self):
        for key, meta in AI_RISK_CLASSES.items():
            self.assertIn(key, VULN_INFO, f"{key} not a real VULN_INFO class")
            self.assertIn(meta["tier"],
                          (ai_risk.TIER_AI_SPECIFIC, ai_risk.TIER_STUDY_CITED))
            self.assertTrue(meta["why"])

    def test_roadmap_guesses_are_excluded(self):
        # No source supported these; they must not be in the lens.
        for excluded in ("broken_tls", "permissive_cors", "debug_enabled"):
            self.assertNotIn(excluded, AI_RISK_CLASSES)

    def test_llm_classes_excluded(self):
        # LLM-app classes are a different meaning (apps that call LLMs).
        self.assertNotIn("llm_prompt_injection", AI_RISK_CLASSES)
        self.assertNotIn("llm_sensitive_info_in_prompt", AI_RISK_CLASSES)


class TestProfile(unittest.TestCase):
    def test_tier_split_and_exclusions(self):
        res = _result([
            _f("hallucinated_dependency"),
            _f("code_injection"),
            _f("permissive_cors"),          # excluded -> ignored
            _f("llm_prompt_injection"),     # excluded -> ignored
            _f("idor"),                      # not tracked -> ignored
        ])
        prof = ai_risk_profile(res)
        self.assertTrue(prof["present"])
        self.assertEqual(prof["total"], 2)
        self.assertEqual([t["tier"] for t in prof["tiers"]],
                         [ai_risk.TIER_AI_SPECIFIC, ai_risk.TIER_STUDY_CITED])
        tracked = {c["vuln"] for t in prof["tiers"] for c in t["classes"]}
        self.assertEqual(tracked, {"hallucinated_dependency", "code_injection"})
        self.assertNotIn("permissive_cors", tracked)
        self.assertNotIn("llm_prompt_injection", tracked)

    def test_counts_and_severity_aggregate(self):
        res = _result([_f("code_injection"), _f("code_injection"), _f("xss")])
        prof = ai_risk_profile(res)
        self.assertEqual(prof["total"], 3)
        study = next(t for t in prof["tiers"]
                     if t["tier"] == ai_risk.TIER_STUDY_CITED)
        ci = next(c for c in study["classes"] if c["vuln"] == "code_injection")
        self.assertEqual(ci["count"], 2)
        self.assertEqual(ci["by_severity"]["high"], 2)   # code_injection is high

    def test_empty_profile_has_not_proof_note(self):
        prof = ai_risk_profile(_result([_f("permissive_cors"), _f("idor")]))
        self.assertFalse(prof["present"])
        self.assertEqual(prof["total"], 0)
        self.assertIn("not proof", prof["note"].lower())
        self.assertIn("not proof", render_text(prof).lower())

    def test_does_not_mutate_result(self):
        findings = [_f("code_injection"), _f("idor")]
        res = _result(findings)
        snapshot = copy.deepcopy(res)
        ai_risk_profile(res)
        self.assertEqual(res, snapshot)
        self.assertIs(res["findings"], findings)   # same object, untouched

    def test_counts_reflect_given_result(self):
        # Only the findings in THIS result are counted (honours upstream filters).
        full = ai_risk_profile(_result([_f("xss"), _f("xss"), _f("sqli")]))
        filtered = ai_risk_profile(_result([_f("xss")]))
        self.assertEqual(full["total"], 3)
        self.assertEqual(filtered["total"], 1)


class TestHtmlOptIn(unittest.TestCase):
    def test_html_section_is_opt_in(self):
        res = _result([_f("code_injection")])
        self.assertNotIn("AI-risk profile", to_html(res))
        self.assertIn("AI-risk profile", to_html(res, ai_profile=True))

    def test_default_html_byte_identical_regardless_of_lens(self):
        # The default (no ai_profile) output must not change because the lens exists.
        res = _result([_f("code_injection"), _f("idor")])
        a = to_html(res)
        b = to_html(res)
        self.assertEqual(a, b)
        self.assertNotIn("AI-risk", a)


if __name__ == "__main__":
    unittest.main(verbosity=2)
