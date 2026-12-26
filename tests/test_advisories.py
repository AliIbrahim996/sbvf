"""Offline tests for the deploy-time advisory snapshot fetcher
(scripts/fetch_advisories.py). No network: `_get` is stubbed. These guard the
GitHub-advisory -> board-row projection, where the shape varies (e.g.
first_patched_version is sometimes an object, sometimes a bare string, sometimes
null) and withdrawn/ecosystem-mismatch rows must be dropped.
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

import fetch_advisories as fa   # noqa: E402


def _adv(ghsa, eco, name, fixed, **extra):
    a = {"ghsa_id": ghsa, "cve_id": "CVE-X", "summary": "s", "severity": "critical",
         "published_at": "2026-01-01T00:00:00Z", "html_url": "https://x/" + ghsa,
         "vulnerabilities": [{"package": {"ecosystem": eco, "name": name},
                              "first_patched_version": fixed}]}
    a.update(extra)
    return a


class TestNorm(unittest.TestCase):
    def test_first_patched_version_object(self):
        r = fa._norm(_adv("G1", "pip", "foo", {"identifier": "1.2.3"}), "pip", "PyPI")
        self.assertEqual((r["package"], r["fixed"], r["ecosystem"]), ("foo", ["1.2.3"], "PyPI"))

    def test_first_patched_version_bare_string(self):
        r = fa._norm(_adv("G2", "npm", "bar", "2.0.0"), "npm", "npm")
        self.assertEqual((r["package"], r["fixed"]), ("bar", ["2.0.0"]))

    def test_first_patched_version_null(self):
        r = fa._norm(_adv("G3", "composer", "vendor/baz", None), "composer", "Packagist")
        self.assertEqual((r["package"], r["fixed"]), ("vendor/baz", []))

    def test_ecosystem_mismatch_yields_no_package(self):
        # an advisory whose only coordinate is a different ecosystem -> no package
        r = fa._norm(_adv("G4", "go", "q", "1.0"), "pip", "PyPI")
        self.assertEqual(r["package"], "")

    def test_maven_group_artifact_name(self):
        r = fa._norm(_adv("G5", "maven", "org.springframework:spring-web",
                          {"identifier": "5.3.39"}), "maven", "Maven")
        self.assertEqual((r["package"], r["fixed"], r["ecosystem"]),
                         ("org.springframework:spring-web", ["5.3.39"], "Maven"))


class TestFetch(unittest.TestCase):
    def test_withdrawn_mismatch_and_duplicates_are_dropped(self):
        payload = [
            _adv("G-keep", "pip", "good", {"identifier": "9.9"}),
            _adv("G-withdrawn", "pip", "bad", {"identifier": "1.0"},
                 withdrawn_at="2026-02-01T00:00:00Z"),      # retracted -> drop
            _adv("G-mismatch", "go", "elsewhere", "1.0"),   # wrong ecosystem -> no pkg -> drop
            _adv("G-keep", "pip", "good", {"identifier": "9.9"}),   # duplicate ghsa -> drop
        ]

        def fake_get(url):
            return payload if "ecosystem=pip&severity=critical" in url else []

        with mock.patch.object(fa, "_get", side_effect=fake_get):
            rows = fa.fetch()
        self.assertEqual([r["ghsa"] for r in rows], ["G-keep"])
        self.assertEqual(rows[0]["package"], "good")


if __name__ == "__main__":
    unittest.main(verbosity=2)
