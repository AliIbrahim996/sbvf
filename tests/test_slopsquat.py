"""Tests for opt-in slopsquat / hallucinated-dependency detection
(sbvf/sast/slopsquat.py).

The whole suite runs OFFLINE and deterministically: the registry fetch and the
clock are injected (``fetch`` / ``now``), so no network and no wall-clock time
reach the code under test. Fixtures are written INLINE into a tempdir — no
manifest naming a nonexistent package is ever committed.

Runnable with pytest or `python -m tests.test_slopsquat`.
"""
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sbvf.sast import slopsquat as s                        # noqa: E402
from sbvf.sast.engine import counts_of_dicts                # noqa: E402
from sbvf.sast.model import VULN_INFO, OWASP_2021, OWASP_2025, owasp_label  # noqa: E402
from sbvf.sast.report import to_csv, to_html                # noqa: E402
from sbvf.sast.sarif import to_sarif                         # noqa: E402

NOW = datetime(2026, 12, 26, tzinfo=timezone.utc)


def _write(root, rel, text):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def _fetch_map(mapping):
    """Build an injected fetch from {(eco, norm): RegistryStatus}; default unknown."""
    def fetch(eco, norm):
        return mapping.get((eco, norm),
                           s.RegistryStatus("unknown", None, "not in fixture"))
    return fetch


class TestEditDistance(unittest.TestCase):
    def test_substitution(self):
        self.assertTrue(s.within_one_edit("requezts", "requests"))

    def test_insertion_and_deletion(self):
        self.assertTrue(s.within_one_edit("urllib", "urllib3"))
        self.assertTrue(s.within_one_edit("expresss", "express"))

    def test_adjacent_transposition(self):
        # a swap is distance 2 in Levenshtein but a single typo (Damerau d=1)
        self.assertTrue(s.within_one_edit("reqeusts", "requests"))

    def test_non_adjacent_double_change_is_not_one(self):
        self.assertFalse(s.within_one_edit("rxqxests", "requests"))

    def test_equal_is_not_a_neighbour(self):
        self.assertFalse(s.within_one_edit("requests", "requests"))

    def test_far_apart(self):
        self.assertFalse(s.within_one_edit("abc", "abcdef"))


class TestNearestPopular(unittest.TestCase):
    def test_finds_a_neighbour(self):
        self.assertEqual(s.nearest_popular("npm", "expresss"), "express")
        self.assertEqual(s.nearest_popular("PyPI", "reqeusts"), "requests")

    def test_exact_popular_name_is_not_flagged(self):
        self.assertIsNone(s.nearest_popular("PyPI", "requests"))
        self.assertIsNone(s.nearest_popular("npm", "express"))

    def test_short_names_are_ignored(self):
        # below the min length, distance-1 neighbours are noise
        self.assertIsNone(s.nearest_popular("PyPI", "rsa"))

    def test_no_neighbour(self):
        self.assertIsNone(s.nearest_popular("PyPI", "totally-unique-xyz"))


class TestNormalize(unittest.TestCase):
    def test_pep503(self):
        self.assertEqual(s.normalize_pypi("Flask_Login"), "flask-login")
        self.assertEqual(s.normalize_pypi("zope.interface"), "zope-interface")

    def test_npm_lowercase(self):
        self.assertEqual(s.normalize_npm("Lodash"), "lodash")


class TestPackageJson(unittest.TestCase):
    def _extract(self, text):
        return s.extract_package_json("package.json", text)

    def test_deps_and_dev_deps(self):
        got = {d.norm for d in self._extract(
            '{"dependencies": {"express": "^4.0.0"}, '
            '"devDependencies": {"jest": "29.0.0"}}')}
        self.assertEqual(got, {"express", "jest"})

    def test_scoped_name_skipped(self):
        got = [d for d in self._extract('{"dependencies": {"@corp/internal": "1.0.0"}}')]
        self.assertEqual(got, [])

    def test_npm_alias_resolved_to_real_target(self):
        got = self._extract('{"dependencies": {"left": "npm:left-pad@^1.0.0"}}')
        self.assertEqual([(d.name, d.norm) for d in got], [("left-pad", "left-pad")])

    def test_vcs_url_file_workspace_github_skipped(self):
        got = self._extract('{"dependencies": {'
                            '"a": "git+https://x/a.git", '
                            '"b": "https://x/b.tgz", '
                            '"c": "file:../c", '
                            '"d": "workspace:*", '
                            '"e": "user/repo"}}')
        self.assertEqual(got, [])

    def test_plain_ranges_and_tags_kept(self):
        got = {d.norm for d in self._extract(
            '{"dependencies": {"axios": "*", "chalk": "latest", "debug": ">=4"}}')}
        self.assertEqual(got, {"axios", "chalk", "debug"})


class TestRequirements(unittest.TestCase):
    def _extract(self, text):
        return s.extract_requirements("requirements.txt", text)

    def test_names_extracted_and_normalized(self):
        got = {d.norm for d in self._extract(
            "Flask==2.0\nrequests>=2.0\nPyYAML\n")}
        self.assertEqual(got, {"flask", "requests", "pyyaml"})

    def test_options_vcs_url_and_direct_refs_skipped(self):
        got = self._extract(
            "-r base.txt\n"
            "-e .\n"
            "git+https://github.com/x/y.git#egg=y\n"
            "https://example.com/pkg.whl\n"
            "mypkg @ https://example.com/mypkg.whl\n")
        self.assertEqual(got, [])

    def test_extras_and_markers_stripped(self):
        got = self._extract("celery[redis]==5.0 ; python_version>='3.8'\n")
        self.assertEqual([d.norm for d in got], ["celery"])

    def test_private_index_skips_whole_file(self):
        got = self._extract("--index-url https://pypi.mycorp.local/simple\nsecretpkg==1.0\n")
        self.assertEqual(got, [])

    def test_public_index_is_fine(self):
        got = {d.norm for d in self._extract(
            "--index-url https://pypi.org/simple\nrequests==2.0\n")}
        self.assertEqual(got, {"requests"})


class TestComposerJson(unittest.TestCase):
    def _extract(self, text):
        return s.extract_composer_json("composer.json", text)

    def test_require_and_require_dev(self):
        got = {d.norm for d in self._extract(
            '{"require": {"monolog/monolog": "^3.0"}, '
            '"require-dev": {"phpunit/phpunit": "^10.0"}}')}
        self.assertEqual(got, {"monolog/monolog", "phpunit/phpunit"})

    def test_platform_and_slashless_skipped(self):
        got = self._extract('{"require": {"php": ">=8.1", "ext-json": "*", '
                            '"lib-curl": "*", "composer-runtime-api": "^2.0", '
                            '"guzzlehttp/guzzle": "^7.0"}}')
        self.assertEqual([d.norm for d in got], ["guzzlehttp/guzzle"])

    def test_name_is_lowercased(self):
        got = self._extract('{"require": {"Monolog/MonoLog": "^3.0"}}')
        self.assertEqual([(d.name, d.norm) for d in got],
                         [("Monolog/MonoLog", "monolog/monolog")])

    def test_virtual_implementation_name_skipped(self):
        # a *-implementation virtual package 404s on Packagist -> never a Declared
        got = self._extract('{"require": {"psr/http-client-implementation": "1.0", '
                            '"monolog/monolog": "^3.0"}}')
        self.assertEqual([d.norm for d in got], ["monolog/monolog"])


class TestComposerPrivate(unittest.TestCase):
    """`repositories` handling lives in private_ecosystems (whole-ecosystem skip)."""

    def _priv(self, text):
        return s._composer_private(json.loads(text))

    def test_custom_composer_repo_is_private(self):
        self.assertTrue(self._priv('{"repositories": [{"type": "composer", '
                                   '"url": "https://repo.mycorp.internal"}]}'))

    def test_packagist_disabled_dict_form_is_private(self):
        self.assertTrue(self._priv('{"repositories": {"packagist.org": false}}'))

    def test_wpackagist_is_private_not_substring_public(self):
        # wpackagist.org must NOT pass as public Packagist (substring trap)
        self.assertTrue(self._priv('{"repositories": [{"type": "composer", '
                                   '"url": "https://wpackagist.org"}]}'))

    def test_vcs_and_package_repos_are_private(self):
        self.assertTrue(self._priv('{"repositories": [{"type": "vcs", '
                                   '"url": "https://github.com/acme/lib"}]}'))
        self.assertTrue(self._priv('{"repositories": [{"type": "package", '
                                   '"package": {"name": "acme/lib"}}]}'))

    def test_explicit_public_packagist_is_not_private(self):
        self.assertFalse(self._priv('{"repositories": [{"type": "composer", '
                                    '"url": "https://repo.packagist.org"}]}'))

    def test_no_repositories_is_not_private(self):
        self.assertFalse(self._priv('{"require": {"monolog/monolog": "^3.0"}}'))

    def test_root_path_repo_makes_nested_names_private(self):
        # Composer honours `repositories` from the root; a nested composer.json
        # without it must still be skipped -> whole ecosystem private.
        calls = []

        def fetch(eco, norm):
            calls.append((eco, norm))
            return s.RegistryStatus("missing", None, "404")

        with tempfile.TemporaryDirectory() as d:
            _write(d, "composer.json",
                   '{"repositories": [{"type": "path", "url": "packages/*"}], '
                   '"require": {"acme/app": "@dev"}}')
            _write(d, "packages/foo/composer.json",
                   '{"require": {"ghostvendor/ghostpkg": "^1.0"}}')
            self.assertIn("Packagist", s.private_ecosystems(d))
            findings, report = s.scan_declared(d, now=NOW, fetch=fetch)
        self.assertEqual(calls, [])
        self.assertEqual(findings, [])
        self.assertGreater(report["skipped"], 0)


class TestComposerScan(unittest.TestCase):
    def test_missing_packagist_name_is_hallucinated(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "composer.json", '{"require": {"ghostvendor/ghostpkg": "^1.0"}}')
            findings, report = s.scan_declared(d, now=NOW, fetch=_fetch_map({
                ("Packagist", "ghostvendor/ghostpkg"):
                    s.RegistryStatus("missing", None, "404")}))
        self.assertEqual([f["vuln"] for f in findings], ["hallucinated_dependency"])
        self.assertEqual(report["missing"], 1)

    def test_recent_packagist_typosquat_is_suspicious(self):
        recent = NOW - timedelta(days=10)
        with tempfile.TemporaryDirectory() as d:
            # one edit from guzzlehttp/guzzle (in popular_packagist.txt)
            _write(d, "composer.json", '{"require": {"guzzlehttp/guzzlr": "^1.0"}}')
            findings, _ = s.scan_declared(d, now=NOW, fetch=_fetch_map({
                ("Packagist", "guzzlehttp/guzzlr"):
                    s.RegistryStatus("exists", recent, "")}))
        self.assertEqual([f["vuln"] for f in findings], ["suspicious_dependency"])

    def test_composer_lock_resolved_not_queried(self):
        calls = []

        def fetch(eco, norm):
            calls.append((eco, norm))
            return s.RegistryStatus("missing", None, "404")

        with tempfile.TemporaryDirectory() as d:
            _write(d, "composer.json", '{"require": {"ghostvendor/ghostpkg": "^1.0"}}')
            _write(d, "composer.lock",
                   '{"packages": [{"name": "ghostvendor/ghostpkg", "version": "1.0.0"}],'
                   ' "packages-dev": []}')
            findings, report = s.scan_declared(d, now=NOW, fetch=fetch)
        self.assertEqual(calls, [])
        self.assertEqual(report["resolved"], 1)
        self.assertEqual(findings, [])


class TestPyprojectExtract(unittest.TestCase):
    def test_pep621_tables(self):
        raw = (
            '[build-system]\nrequires = ["setuptools>=61", "wheel"]\n'
            '[project]\nname = "myapp"\n'
            'dependencies = ["requests>=2", "flask", "nu @ https://x/y.whl", "./local"]\n'
            '[project.optional-dependencies]\ndev = ["pytest"]\n'
            '[dependency-groups]\ntest = ["coverage", {include-group = "dev"}]\n')
        norms = sorted(d.norm for d in s.extract_pyproject("pyproject.toml", raw))
        self.assertEqual(norms, ["coverage", "flask", "pytest",
                                 "requests", "setuptools", "wheel"])

    def test_direct_ref_and_file_specs_skipped(self):
        raw = ('[project]\nname="z"\n'
               'dependencies = ["pkg @ git+https://x", "./rel", "https://x/y.whl"]\n')
        self.assertEqual(s.extract_pyproject("pyproject.toml", raw), [])

    def test_malformed_toml_is_empty(self):
        self.assertEqual(s.extract_pyproject("pyproject.toml", "this = = not toml"), [])

    def test_wrong_types_do_not_raise(self):
        raw = '[project]\ndependencies = "oops"\noptional-dependencies = 5\n'
        self.assertEqual(s.extract_pyproject("pyproject.toml", raw), [])

    def test_line_numbers(self):
        raw = ('[project]\nname="z"\n'
               'dependencies = ["flask", "ghostpkg"]\n'          # both on line 3
               '[project.optional-dependencies]\n'
               'dev = [\n  "pytest",\n  "coverage",\n]\n')        # lines 6, 7
        byname = {d.norm: d.line for d in s.extract_pyproject("pyproject.toml", raw)}
        self.assertEqual(byname["flask"], 3)
        self.assertEqual(byname["ghostpkg"], 3)                  # not collapsed/shifted
        self.assertEqual(byname["pytest"], 6)
        self.assertEqual(byname["coverage"], 7)


class TestPyprojectLocalNames(unittest.TestCase):
    def test_self_sibling_uv_sources_poetry_path(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "pyproject.toml",
                   '[project]\nname = "myapp"\ndependencies = ["requests", "mypkg"]\n'
                   '[tool.uv.sources]\nmypkg = { workspace = true }\n'
                   '[tool.poetry.dependencies]\nsibling = { path = "../sibling" }\n')
            self.assertEqual(s._local_names(d), {"myapp", "mypkg", "sibling"})


class TestPyprojectPrivate(unittest.TestCase):
    def _priv(self, toml_text):
        import tomllib
        return s._pyproject_private(tomllib.loads(toml_text))

    def test_uv_index_url_private(self):
        self.assertTrue(self._priv('[tool.uv]\nindex-url = "https://nexus.corp/simple"\n'))

    def test_uv_index_array_private(self):
        self.assertTrue(self._priv(
            '[[tool.uv.index]]\nname="corp"\nurl="https://nexus.corp/simple"\n'))

    def test_uv_explicit_index_not_private(self):
        self.assertFalse(self._priv(
            '[[tool.uv.index]]\nname="c"\nurl="https://nexus.corp/s"\nexplicit=true\n'))

    def test_poetry_primary_private_explicit_public(self):
        self.assertTrue(self._priv(
            '[[tool.poetry.source]]\nname="c"\nurl="https://c.corp"\npriority="primary"\n'))
        self.assertFalse(self._priv(
            '[[tool.poetry.source]]\nname="c"\nurl="https://c.corp"\npriority="explicit"\n'))

    def test_poetry_pypi_no_url_public(self):
        self.assertFalse(self._priv(
            '[[tool.poetry.source]]\nname="PyPI"\npriority="primary"\n'))

    def test_pdm_source_private(self):
        self.assertTrue(self._priv(
            '[[tool.pdm.source]]\nname="p"\nurl="https://p.corp/simple"\n'))

    def test_public_pypi_index_not_private(self):
        self.assertFalse(self._priv('[tool.uv]\nindex-url = "https://pypi.org/simple"\n'))

    def test_lookalike_host_is_private(self):
        # mypypi.org is NOT public PyPI — exact-host match must catch it
        self.assertTrue(self._priv('[tool.uv]\nindex-url = "https://mypypi.org/simple"\n'))

    def test_uv_extra_index_url_list_private(self):
        # uv's TOML form is a list; a str-only check would read this as public
        self.assertTrue(self._priv(
            '[tool.uv]\nextra-index-url = ["https://nexus.corp/simple"]\n'))

    def test_uv_toml_private_zero_queries(self):
        calls = []

        def fetch(eco, norm):
            calls.append((eco, norm))
            return s.RegistryStatus("missing", None, "404")

        with tempfile.TemporaryDirectory() as d:
            _write(d, "uv.toml", 'index-url = "https://nexus.corp/simple"\n')
            _write(d, "pyproject.toml", '[project]\nname="z"\ndependencies=["internal"]\n')
            findings, report = s.scan_declared(d, fetch=fetch, now=NOW)
        self.assertEqual(calls, [])
        self.assertIn("PyPI", report["private_ecosystems"])

    def test_ecosystem_private_zero_queries(self):
        calls = []

        def fetch(eco, norm):
            calls.append((eco, norm))
            return s.RegistryStatus("missing", None, "404")

        with tempfile.TemporaryDirectory() as d:
            _write(d, "pyproject.toml",
                   '[tool.uv]\nindex-url = "https://nexus.corp/simple"\n'
                   '[project]\nname="z"\ndependencies=["internal-thing"]\n')
            findings, report = s.scan_declared(d, fetch=fetch, now=NOW)
        self.assertEqual(calls, [])
        self.assertIn("PyPI", report["private_ecosystems"])
        self.assertEqual(findings, [])

    def test_private_requirements_blocks_pyproject_names(self):
        # ecosystem-wide hole fix: a private requirements index must also skip the
        # pyproject PyPI names, not only that one file's names
        calls = []

        def fetch(eco, norm):
            calls.append((eco, norm))
            return s.RegistryStatus("missing", None, "404")

        with tempfile.TemporaryDirectory() as d:
            _write(d, "requirements.txt", "--index-url https://nexus.corp/simple\nfoo\n")
            _write(d, "pyproject.toml", '[project]\nname="z"\ndependencies=["bar"]\n')
            findings, report = s.scan_declared(d, fetch=fetch, now=NOW)
        self.assertEqual(calls, [])
        self.assertIn("PyPI", report["private_ecosystems"])


class TestPyprojectScan(unittest.TestCase):
    def test_missing_pyproject_name_hallucinated(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "pyproject.toml",
                   '[project]\nname="app"\ndependencies=["ghostpkg-xyz"]\n')
            findings, report = s.scan_declared(d, now=NOW, fetch=_fetch_map({
                ("PyPI", "ghostpkg-xyz"): s.RegistryStatus("missing", None, "404")}))
        self.assertEqual([f["vuln"] for f in findings], ["hallucinated_dependency"])

    def test_self_and_workspace_names_not_queried(self):
        calls = []
        old = NOW - timedelta(days=800)

        def fetch(eco, norm):
            calls.append((eco, norm))
            return s.RegistryStatus("exists", old, "")

        with tempfile.TemporaryDirectory() as d:
            _write(d, "pyproject.toml",
                   '[project]\nname="myapp"\ndependencies=["requests","mypkg"]\n'
                   '[project.optional-dependencies]\nall=["myapp[all]"]\n'
                   '[tool.uv.sources]\nmypkg = { workspace = true }\n')
            findings, report = s.scan_declared(d, fetch=fetch, now=NOW)
        self.assertEqual(calls, [("PyPI", "requests")])       # self + workspace skipped
        self.assertEqual(report["skipped"], 2)

    def test_uv_lock_resolved_not_queried(self):
        calls = []

        def fetch(eco, norm):
            calls.append((eco, norm))
            return s.RegistryStatus("missing", None, "404")

        with tempfile.TemporaryDirectory() as d:
            _write(d, "pyproject.toml", '[project]\nname="z"\ndependencies=["requests"]\n')
            _write(d, "uv.lock",
                   'version = 1\n[[package]]\nname = "requests"\nversion = "2.0"\n')
            findings, report = s.scan_declared(d, fetch=fetch, now=NOW)
        self.assertEqual(calls, [])
        self.assertEqual(report["resolved"], 1)

    def test_monorepo_memoizes_fetch(self):
        calls = []
        old = NOW - timedelta(days=800)

        def fetch(eco, norm):
            calls.append((eco, norm))
            return s.RegistryStatus("exists", old, "")

        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/pyproject.toml",
                   '[project]\nname="a"\ndependencies=["setuptools"]\n')
            _write(d, "b/pyproject.toml",
                   '[project]\nname="b"\ndependencies=["setuptools"]\n')
            s.scan_declared(d, fetch=fetch, now=NOW)
        self.assertEqual(calls.count(("PyPI", "setuptools")), 1)   # queried once


class TestResolvedNames(unittest.TestCase):
    def test_lockfile_names_collected_requirements_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "package-lock.json",
                   '{"packages": {"node_modules/express": {"version": "4.18.2"}}}')
            _write(d, "requirements.txt", "requests==2.0\n")   # NOT a lockfile here
            got = s.resolved_names(d)
        self.assertIn(("npm", "express"), got)
        self.assertNotIn(("PyPI", "requests"), got)


class TestScanDeclared(unittest.TestCase):
    def test_missing_name_is_hallucinated(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "requirements.txt", "reqwests-http-client==1.0\n")
            fetch = _fetch_map({("PyPI", "reqwests-http-client"):
                                s.RegistryStatus("missing", None, "404")})
            findings, report = s.scan_declared(d, fetch=fetch, now=NOW)
        self.assertEqual(report["missing"], 1)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f["vuln"], "hallucinated_dependency")
        self.assertEqual(f["confidence"], "possible")
        self.assertEqual(f["code"], "PyPI:reqwests-http-client")

    def test_recent_neighbour_is_suspicious(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "package.json", '{"dependencies": {"expresss": "1.0.0"}}')
            recent = NOW - timedelta(days=10)
            fetch = _fetch_map({("npm", "expresss"):
                                s.RegistryStatus("exists", recent, "")})
            findings, report = s.scan_declared(d, fetch=fetch, now=NOW)
        self.assertEqual(report["suspicious"], 1)
        self.assertEqual(findings[0]["vuln"], "suspicious_dependency")
        self.assertEqual(findings[0]["slopsquat"]["neighbour"], "express")

    def test_existing_old_neighbour_is_not_flagged(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "package.json", '{"dependencies": {"expresss": "1.0.0"}}')
            old = NOW - timedelta(days=800)
            fetch = _fetch_map({("npm", "expresss"):
                                s.RegistryStatus("exists", old, "")})
            findings, report = s.scan_declared(d, fetch=fetch, now=NOW)
        self.assertEqual(findings, [])
        self.assertEqual(report["suspicious"], 0)

    def test_unknown_is_recorded_not_reported(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "requirements.txt", "somepkg==1.0\n")
            fetch = _fetch_map({("PyPI", "somepkg"):
                                s.RegistryStatus("unknown", None, "timeout")})
            findings, report = s.scan_declared(d, fetch=fetch, now=NOW)
        self.assertEqual(findings, [])
        self.assertEqual(report["unknown"], 1)
        self.assertIn("PyPI:somepkg", report["unknown_names"])

    def test_lockfile_resolved_name_not_queried(self):
        calls = []

        def fetch(eco, norm):
            calls.append((eco, norm))
            return s.RegistryStatus("missing", None, "404")

        with tempfile.TemporaryDirectory() as d:
            _write(d, "package.json", '{"dependencies": {"express": "4.18.2"}}')
            _write(d, "package-lock.json",
                   '{"packages": {"node_modules/express": {"version": "4.18.2"}}}')
            findings, report = s.scan_declared(d, fetch=fetch, now=NOW)
        self.assertEqual(calls, [])                 # resolved in lockfile -> never queried
        self.assertEqual(report["resolved"], 1)
        self.assertEqual(report["queried"], 0)
        self.assertEqual(findings, [])

    def test_counts_integration(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "requirements.txt", "ghostpkg-xyz==1.0\n")
            _write(d, "package.json", '{"dependencies": {"expresss": "1.0.0"}}')
            recent = NOW - timedelta(days=5)
            fetch = _fetch_map({
                ("PyPI", "ghostpkg-xyz"): s.RegistryStatus("missing", None, "404"),
                ("npm", "expresss"): s.RegistryStatus("exists", recent, "")})
            findings, _ = s.scan_declared(d, fetch=fetch, now=NOW)
        counts = counts_of_dicts(findings)
        self.assertEqual(counts["by_severity"]["high"], 1)      # hallucinated
        self.assertEqual(counts["by_severity"]["medium"], 1)    # suspicious
        self.assertEqual(counts["by_confidence"]["possible"], 2)

    def test_no_manifests_is_clean(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "readme.md", "nothing here\n")
            findings, report = s.scan_declared(d, fetch=_fetch_map({}), now=NOW)
        self.assertEqual(findings, [])
        self.assertEqual(report["declared"], 0)


class TestPrivateEcosystems(unittest.TestCase):
    def test_project_npmrc_private(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, ".npmrc", "registry=https://npm.mycorp.local/\n")
            self.assertIn("npm", s.private_ecosystems(d))

    def test_public_npmrc_not_private(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, ".npmrc", "registry=https://registry.npmjs.org/\n")
            self.assertNotIn("npm", s.private_ecosystems(d))

    def test_pip_conf_private(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "pip.conf", "[global]\nindex-url = https://pypi.mycorp.local/simple\n")
            self.assertIn("PyPI", s.private_ecosystems(d))

    def test_pip_conf_lookalike_host_private(self):
        # mypypi.org is NOT public PyPI — exact-host match must catch it in pip.conf
        with tempfile.TemporaryDirectory() as d:
            _write(d, "pip.conf", "[global]\nindex-url = https://mypypi.org/simple\n")
            self.assertIn("PyPI", s.private_ecosystems(d))

    def test_env_pip_index_url_private(self):
        with tempfile.TemporaryDirectory() as d:
            old = os.environ.get("PIP_INDEX_URL")
            os.environ["PIP_INDEX_URL"] = "https://pypi.mycorp.local/simple"
            try:
                self.assertIn("PyPI", s.private_ecosystems(d))
            finally:
                if old is None:
                    os.environ.pop("PIP_INDEX_URL", None)
                else:
                    os.environ["PIP_INDEX_URL"] = old

    def test_private_ecosystem_names_not_queried(self):
        calls = []

        def fetch(eco, norm):
            calls.append((eco, norm))
            return s.RegistryStatus("missing", None, "404")

        with tempfile.TemporaryDirectory() as d:
            _write(d, ".npmrc", "registry=https://npm.mycorp.local/\n")
            _write(d, "package.json", '{"dependencies": {"internal-widget": "1.0.0"}}')
            findings, report = s.scan_declared(d, fetch=fetch, now=NOW)
        self.assertEqual(calls, [])
        self.assertEqual(report["skipped"], 1)
        self.assertEqual(findings, [])


class _Handler(BaseHTTPRequestHandler):
    responses = {}                      # path -> (status, body-dict-or-None)

    def log_message(self, *a):
        pass

    def do_GET(self):
        status, body = self.responses.get(self.path, (404, None))
        self.send_response(status)
        self.end_headers()
        if body is not None:
            self.wfile.write(json.dumps(body).encode("utf-8"))


class TestRegistryStatus(unittest.TestCase):
    """Exercise the real registry_status / _http_json against a local server."""

    def setUp(self):
        _Handler.responses = {
            "/pypi/ghostpkg/json": (404, None),
            "/pypi/boompkg/json": (500, None),
            "/pypi/realpkg/json": (200, {"releases": {
                "1.0": [{"upload_time_iso_8601": "2020-01-02T00:00:00Z"}],
                "1.1": [{"upload_time_iso_8601": "2019-05-01T00:00:00Z"}]}}),
            "/goodnpm": (200, {"time": {"created": "2021-07-01T00:00:00Z"}}),
            "/ghostnpm": (404, None),
            "/p2/ghost/pkg.json": (404, None),
            "/p2/real/pkg.json": (200, {"packages": {"real/pkg": [
                {"version": "2.0.0", "time": "2022-03-04T00:00:00Z"},
                {"version": "1.0.0", "time": "2021-02-01T00:00:00Z"}]}}),
        }
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def test_pypi_404_is_missing(self):
        r = s.registry_status("PyPI", "ghostpkg", pypi_base=self.base)
        self.assertEqual(r.state, "missing")

    def test_pypi_500_is_unknown(self):
        r = s.registry_status("PyPI", "boompkg", pypi_base=self.base)
        self.assertEqual(r.state, "unknown")

    def test_pypi_200_earliest_upload(self):
        r = s.registry_status("PyPI", "realpkg", pypi_base=self.base)
        self.assertEqual(r.state, "exists")
        self.assertEqual(r.first_release,
                         datetime(2019, 5, 1, tzinfo=timezone.utc))

    def test_npm_200_created(self):
        r = s.registry_status("npm", "goodnpm", npm_base=self.base)
        self.assertEqual(r.state, "exists")
        self.assertEqual(r.first_release,
                         datetime(2021, 7, 1, tzinfo=timezone.utc))

    def test_npm_404_is_missing(self):
        r = s.registry_status("npm", "ghostnpm", npm_base=self.base)
        self.assertEqual(r.state, "missing")

    def test_packagist_404_is_missing(self):
        r = s.registry_status("Packagist", "ghost/pkg", packagist_base=self.base)
        self.assertEqual(r.state, "missing")

    def test_packagist_200_earliest_time(self):
        r = s.registry_status("Packagist", "real/pkg", packagist_base=self.base)
        self.assertEqual(r.state, "exists")
        self.assertEqual(r.first_release,
                         datetime(2021, 2, 1, tzinfo=timezone.utc))

    def test_connection_refused_is_unknown(self):
        # a definitely-closed port -> URLError, must be unknown (never missing)
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        r = s.registry_status("PyPI", "whatever",
                              pypi_base=f"http://127.0.0.1:{port}", timeout=2.0)
        self.assertEqual(r.state, "unknown")


class TestExportersAcceptSlopsquatFindings(unittest.TestCase):
    """A slopsquat finding dict must flow through CSV / HTML / SARIF exporters."""

    def _result(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "requirements.txt", "ghostpkg-xyz==1.0\n")
            fetch = _fetch_map({("PyPI", "ghostpkg-xyz"):
                                s.RegistryStatus("missing", None, "404")})
            findings, _ = s.scan_declared(d, fetch=fetch, now=NOW)
        return {"root": "x", "frameworks": {}, "files_scanned": 1,
                "findings": findings, "counts": counts_of_dicts(findings)}

    def test_csv(self):
        out = to_csv(self._result())
        self.assertIn("CWE-1357", out)
        self.assertIn("A03", out)

    def test_html(self):
        out = to_html(self._result())
        self.assertIn("CWE-1357", out)

    def test_sarif(self):
        out = json.dumps(to_sarif(self._result()))
        self.assertIn("CWE-1357", out)


class TestVulnInfoClasses(unittest.TestCase):
    def test_classes_registered_with_cwe_and_owasp(self):
        for name, sev in (("hallucinated_dependency", "high"),
                          ("suspicious_dependency", "medium")):
            info = VULN_INFO[name]
            self.assertEqual(info["cwe"], "CWE-1357")
            self.assertEqual(info["severity"], sev)
            self.assertEqual(info["owasp_2025"], "A03")
            self.assertEqual(info["owasp_2021"], "A08")
            self.assertIn(info["owasp_2021"], OWASP_2021)
            self.assertIn(info["owasp_2025"], OWASP_2025)

    def test_owasp_label(self):
        self.assertEqual(owasp_label("hallucinated_dependency", "2025"),
                         "A03:2025 - Software Supply Chain Failures")
        self.assertEqual(owasp_label("suspicious_dependency", "2021"),
                         "A08:2021 - Software and Data Integrity Failures")


if __name__ == "__main__":
    unittest.main(verbosity=2)
