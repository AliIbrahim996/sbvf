"""Offline tests for Maven managed-version resolution (sbvf/sast/maven.py).

Every test injects a fake ``fetch`` (a dict of coordinate -> POM XML), so nothing
touches the network. They pin the correctness-critical Maven semantics: parent
property override, import-scope isolation, precedence, and skip-on-uncertainty.
"""
import os
import shutil
import tempfile
import unittest
from unittest import mock

from sbvf.sast import maven
from sbvf.sast.maven import resolve_managed, parse_pom_model


def _pom(group, artifact, version, *, parent=None, props=None, managed=None,
         deps=None, repos=None):
    """Build a minimal pom.xml string."""
    out = ['<project xmlns="http://maven.apache.org/POM/4.0.0">']
    if parent:
        out.append(f"<parent><groupId>{parent[0]}</groupId>"
                   f"<artifactId>{parent[1]}</artifactId>"
                   f"<version>{parent[2]}</version></parent>")
    out.append(f"<groupId>{group}</groupId><artifactId>{artifact}</artifactId>"
               f"<version>{version}</version>")
    if repos:
        out.append("<repositories>")
        for url in repos:
            out.append(f"<repository><id>x</id><url>{url}</url></repository>")
        out.append("</repositories>")
    if props:
        out.append("<properties>")
        for k, v in props.items():
            out.append(f"<{k}>{v}</{k}>")
        out.append("</properties>")
    if managed:
        out.append("<dependencyManagement><dependencies>")
        for e in managed:                      # (g,a,v[,import])
            if len(e) == 4 and e[3] == "import":
                out.append(f"<dependency><groupId>{e[0]}</groupId>"
                           f"<artifactId>{e[1]}</artifactId><version>{e[2]}</version>"
                           f"<type>pom</type><scope>import</scope></dependency>")
            else:
                out.append(f"<dependency><groupId>{e[0]}</groupId>"
                           f"<artifactId>{e[1]}</artifactId>"
                           f"<version>{e[2]}</version></dependency>")
        out.append("</dependencies></dependencyManagement>")
    if deps:
        out.append("<dependencies>")
        for d in deps:                         # (g,a,v) ; v="" -> no <version>
            out.append(f"<dependency><groupId>{d[0]}</groupId>"
                       f"<artifactId>{d[1]}</artifactId>"
                       + (f"<version>{d[2]}</version>" if d[2] else "")
                       + "</dependency>")
        out.append("</dependencies>")
    out.append("</project>")
    return "\n".join(out)


class _Tmp(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="sbvf_mvn_")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def _write(self, name, content):
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)

    @staticmethod
    def _fetch(mapping):
        def fetch(g, a, v):
            return mapping.get((g, a, v))
        return fetch


class TestParentOverride(_Tmp):
    def test_child_property_overrides_parent_managed_version(self):
        # Parent manages foo via ${foo.version}=1.0.0; child redefines it to 2.0.0.
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0", parent=("com.ex", "parent", "1.0"),
            props={"foo.version": "2.0.0"}, deps=[("org.lib", "foo", "")]))
        parent = _pom("com.ex", "parent", "1.0",
                      props={"foo.version": "1.0.0"},
                      managed=[("org.lib", "foo", "${foo.version}")])
        deps, report = resolve_managed(
            self.dir, fetch=self._fetch({("com.ex", "parent", "1.0"): parent}))
        got = {d.name: d.version for d in deps}
        self.assertEqual(got.get("org.lib:foo"), "2.0.0")   # child wins
        self.assertEqual(report["resolved"], 1)


class TestImportScopeIsolation(_Tmp):
    def test_child_property_does_not_override_imported_bom(self):
        # BOM manages foo via its OWN ${foo.version}=1.0.0; the project also sets
        # foo.version=2.0.0, which must NOT leak into the imported BOM's context.
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0", props={"foo.version": "2.0.0"},
            managed=[("com.ex", "bom", "1.0", "import")],
            deps=[("org.lib", "foo", "")]))
        bom = _pom("com.ex", "bom", "1.0", props={"foo.version": "1.0.0"},
                   managed=[("org.lib", "foo", "${foo.version}")])
        deps, _ = resolve_managed(
            self.dir, fetch=self._fetch({("com.ex", "bom", "1.0"): bom}))
        got = {d.name: d.version for d in deps}
        self.assertEqual(got.get("org.lib:foo"), "1.0.0")   # BOM's own context


class TestPrecedence(_Tmp):
    def test_explicit_beats_import_and_first_import_wins(self):
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0",
            managed=[("org.lib", "foo", "9.9.9"),            # explicit (declared first)
                     ("com.ex", "boma", "1.0", "import"),
                     ("com.ex", "bomb", "1.0", "import")],
            deps=[("org.lib", "foo", ""), ("org.lib", "bar", "")]))
        boma = _pom("com.ex", "boma", "1.0",
                    managed=[("org.lib", "foo", "1.0.0"), ("org.lib", "bar", "1.0.0")])
        bomb = _pom("com.ex", "bomb", "1.0",
                    managed=[("org.lib", "bar", "2.0.0")])
        deps, _ = resolve_managed(self.dir, fetch=self._fetch({
            ("com.ex", "boma", "1.0"): boma, ("com.ex", "bomb", "1.0"): bomb}))
        got = {d.name: d.version for d in deps}
        self.assertEqual(got.get("org.lib:foo"), "9.9.9")   # explicit wins
        self.assertEqual(got.get("org.lib:bar"), "1.0.0")   # first import wins


class TestSkipUncertain(_Tmp):
    def test_unresolved_property_is_skipped_and_counted(self):
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0",
            managed=[("org.lib", "baz", "${missing.version}")],
            deps=[("org.lib", "baz", "")]))
        deps, report = resolve_managed(self.dir, fetch=self._fetch({}))
        self.assertEqual([d for d in deps if d.name == "org.lib:baz"], [])
        self.assertGreaterEqual(report["unresolved"], 1)

    def test_version_range_is_skipped(self):
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0",
            managed=[("org.lib", "r", "[1.0,2.0)")],
            deps=[("org.lib", "r", "")]))
        deps, report = resolve_managed(self.dir, fetch=self._fetch({}))
        self.assertEqual([d for d in deps if d.name == "org.lib:r"], [])
        self.assertGreaterEqual(report["unresolved"], 1)


class TestPrivacyGuard(_Tmp):
    def test_private_repository_disables_fetch(self):
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0", parent=("com.ex", "parent", "1.0"),
            repos=["https://nexus.acme.internal/repo"],
            deps=[("org.lib", "foo", "")]))
        stub = mock.Mock(return_value=_pom("com.ex", "parent", "1.0",
                         managed=[("org.lib", "foo", "1.0.0")]))
        deps, report = resolve_managed(self.dir, fetch=stub)
        stub.assert_not_called()                 # no coordinate leaked to Central
        self.assertTrue(report["private"])
        self.assertEqual(report["resolved"], 0)

    def test_repo_local_parent_resolves_without_fetch(self):
        # A multi-module repo: the parent is in the repo, so no fetch is needed.
        self._write("app/pom.xml", _pom(
            "com.ex", "app", "1.0", parent=("com.ex", "parent", "1.0"),
            deps=[("org.lib", "foo", "")]))
        self._write("pom.xml", _pom(
            "com.ex", "parent", "1.0",
            managed=[("org.lib", "foo", "3.1.4")]))
        stub = mock.Mock(return_value=None)
        deps, report = resolve_managed(self.dir, fetch=stub)
        got = {d.name: d.version for d in deps}
        self.assertEqual(got.get("org.lib:foo"), "3.1.4")
        stub.assert_not_called()                 # resolved from the repo


class TestUntrustedFetch(_Tmp):
    def test_doctype_pom_is_refused(self):
        self.assertIsNone(parse_pom_model(
            '<!DOCTYPE project [<!ENTITY x "y">]>\n<project></project>'))

    def test_fetched_doctype_parent_leaves_dep_unresolved(self):
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0", parent=("com.ex", "parent", "1.0"),
            deps=[("org.lib", "foo", "")]))
        evil = '<!DOCTYPE project [<!ENTITY x "y">]>\n' + _pom(
            "com.ex", "parent", "1.0", managed=[("org.lib", "foo", "1.0.0")])
        deps, report = resolve_managed(
            self.dir, fetch=self._fetch({("com.ex", "parent", "1.0"): evil}))
        self.assertEqual([d for d in deps if d.name == "org.lib:foo"], [])


class TestChainSafety(_Tmp):
    def test_parent_cycle_stops_cleanly(self):
        # a -> b -> a parent cycle must not loop forever.
        self._write("a/pom.xml", _pom(
            "com.ex", "a", "1.0", parent=("com.ex", "b", "1.0"),
            deps=[("org.lib", "foo", "")]))
        self._write("b/pom.xml", _pom(
            "com.ex", "b", "1.0", parent=("com.ex", "a", "1.0")))
        deps, report = resolve_managed(self.dir, fetch=self._fetch({}))
        self.assertIsInstance(deps, list)        # returned without hanging/raising


class TestScopeOfResolution(_Tmp):
    def test_plugin_and_profile_deps_are_not_resolved(self):
        raw = """<project xmlns="http://maven.apache.org/POM/4.0.0">
<groupId>com.ex</groupId><artifactId>app</artifactId><version>1.0</version>
<dependencyManagement><dependencies>
  <dependency><groupId>org.lib</groupId><artifactId>plug</artifactId><version>1.0.0</version></dependency>
</dependencies></dependencyManagement>
<build><plugins><plugin><groupId>org.apache</groupId><artifactId>p</artifactId>
  <dependencies><dependency><groupId>org.lib</groupId><artifactId>plug</artifactId></dependency></dependencies>
</plugin></plugins></build>
<profiles><profile><id>x</id><dependencies>
  <dependency><groupId>org.lib</groupId><artifactId>prof</artifactId></dependency>
</dependencies></profile></profiles>
</project>"""
        self._write("pom.xml", raw)
        deps, _ = resolve_managed(self.dir, fetch=self._fetch({}))
        names = {d.name for d in deps}
        self.assertNotIn("org.lib:plug", names)   # plugin dep not followed
        self.assertNotIn("org.lib:prof", names)   # profile dep not followed


class TestDefaultUnchanged(_Tmp):
    def test_collect_deps_ignores_managed_deps_without_resolution(self):
        # The default path (collect_deps / --osv without --maven-resolve) must not
        # see a version-less managed dependency — only the literal-version one.
        from sbvf.sast.osv import collect_deps
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0",
            deps=[("org.lib", "pinned", "1.2.3"), ("org.lib", "managed", "")]))
        names = {d.name for d in collect_deps(self.dir)}
        self.assertIn("org.lib:pinned", names)
        self.assertNotIn("org.lib:managed", names)


class TestNoManagedDeps(_Tmp):
    def test_literal_only_pom_yields_nothing(self):
        # A pom whose direct deps all carry a literal version: nothing to resolve.
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0", deps=[("org.lib", "foo", "1.2.3")]))
        stub = mock.Mock(return_value=None)
        deps, report = resolve_managed(self.dir, fetch=stub)
        self.assertEqual(deps, [])
        self.assertEqual(report["resolved"], 0)
        stub.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
