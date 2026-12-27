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
        for d in deps:                         # (g,a,v) tuple, or a dict (see below)
            out.append(_dep_block(d))
        out.append("</dependencies>")
    out.append("</project>")
    return "\n".join(out)


def _dep_block(d) -> str:
    """A <dependency> element from a (g,a,v) tuple, or a dict with keys
    group/artifact/version/scope/optional/exclusions (list of (g,a))."""
    if isinstance(d, tuple):
        d = {"group": d[0], "artifact": d[1], "version": d[2]}
    s = [f"<dependency><groupId>{d['group']}</groupId>"
         f"<artifactId>{d['artifact']}</artifactId>"]
    if d.get("version"):
        s.append(f"<version>{d['version']}</version>")
    if d.get("scope"):
        s.append(f"<scope>{d['scope']}</scope>")
    if d.get("optional"):
        s.append("<optional>true</optional>")
    if d.get("exclusions"):
        s.append("<exclusions>")
        for eg, ea in d["exclusions"]:
            s.append(f"<exclusion><groupId>{eg}</groupId>"
                     f"<artifactId>{ea}</artifactId></exclusion>")
        s.append("</exclusions>")
    s.append("</dependency>")
    return "".join(s)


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


# ===================================================================== transitive

class _TransitiveBase(_Tmp):
    """Helpers for transitive-walk tests: a root module whose dependencyManagement
    acts as the BOM (pins transitive versions), plus a fake fetch of library POMs."""

    def _resolve(self, mapping):
        return resolve_managed(self.dir, fetch=self._fetch(mapping), transitive=True)

    @staticmethod
    def _names(deps):
        return {d.name: d for d in deps}


class TestTransitiveBasic(_TransitiveBase):
    def test_root_pinned_transitive_is_emitted_with_via(self):
        # app --(direct, version-less)--> starter --(compile)--> lib
        # root dependencyManagement (the BOM) pins starter and lib versions.
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0",
            managed=[("org.s", "starter", "5.0.0"), ("org.l", "lib", "9.9.9")],
            deps=[("org.s", "starter", "")]))
        starter = _pom("org.s", "starter", "5.0.0", deps=[("org.l", "lib", "")])
        lib = _pom("org.l", "lib", "9.9.9")
        deps, report = self._resolve({
            ("org.s", "starter", "5.0.0"): starter,
            ("org.l", "lib", "9.9.9"): lib})
        got = self._names(deps)
        self.assertIn("org.l:lib", got)              # transitive emitted
        self.assertEqual(got["org.l:lib"].version, "9.9.9")
        self.assertEqual(got["org.l:lib"].via, "org.s:starter")
        self.assertFalse(report["truncated"])
        self.assertEqual(report["transitive"], 1)

    def test_root_management_overrides_child_declared_version(self):
        # starter's POM declares lib 1.0.0, but the root BOM pins lib 2.0.0: the
        # emitted version is the root-pinned one, and the POM traversed for lib is 2.0.0.
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0",
            managed=[("org.s", "starter", "5.0.0"), ("org.l", "lib", "2.0.0")],
            deps=[("org.s", "starter", "")]))
        starter = _pom("org.s", "starter", "5.0.0", deps=[("org.l", "lib", "1.0.0")])
        fetched = {}

        def fetch(g, a, v):
            fetched[(g, a)] = v
            return {("org.s", "starter", "5.0.0"): starter,
                    ("org.l", "lib", "2.0.0"): _pom("org.l", "lib", "2.0.0")}.get((g, a, v))
        deps, _ = resolve_managed(self.dir, fetch=fetch, transitive=True)
        got = self._names(deps)
        self.assertEqual(got["org.l:lib"].version, "2.0.0")   # root BOM wins
        self.assertEqual(fetched[("org.l", "lib")], "2.0.0")  # traversed the pinned POM

    def test_versionless_transitive_without_version_is_unresolved(self):
        # lib is reachable but NO version is determinable anywhere (not root-pinned,
        # not declared, not in the starter's own management): counted unresolved.
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0",
            managed=[("org.s", "starter", "5.0.0")],
            deps=[("org.s", "starter", "")]))
        starter = _pom("org.s", "starter", "5.0.0", deps=[("org.l", "lib", "")])
        deps, report = self._resolve({
            ("org.s", "starter", "5.0.0"): starter})
        self.assertNotIn("org.l:lib", self._names(deps))
        self.assertGreaterEqual(report["unresolved"], 1)
        self.assertTrue(report["truncated"])


class TestTransitiveMediation(_TransitiveBase):
    def test_unpinned_literal_transitive_is_mediated(self):
        # lib has a literal version in the starter's POM, not root-pinned: with
        # mediation it is now emitted (nearest-wins) and counted as mediated.
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0",
            managed=[("org.s", "starter", "5.0.0")],
            deps=[("org.s", "starter", "")]))
        starter = _pom("org.s", "starter", "5.0.0", deps=[("org.l", "lib", "1.2.3")])
        deps, report = self._resolve({
            ("org.s", "starter", "5.0.0"): starter,
            ("org.l", "lib", "1.2.3"): _pom("org.l", "lib", "1.2.3")})
        got = self._names(deps)
        self.assertEqual(got["org.l:lib"].version, "1.2.3")
        self.assertEqual(report["mediated"], 1)
        self.assertEqual(report["pinned"], 0)

    def test_nearest_wins_maven_example(self):
        # Maven's documented example: A->B->C->D 2.0 (depth 4) and A->E->D 1.0
        # (depth 3). D 1.0 is nearer, so 1.0 wins. (None root-pinned.)
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0",
            managed=[("g", "b", "1"), ("g", "e", "1")],   # only direct deps pinned
            deps=[("g", "b", ""), ("g", "e", "")]))
        b = _pom("g", "b", "1", deps=[("g", "c", "1")])
        c = _pom("g", "c", "1", deps=[("g", "d", "2.0")])
        e = _pom("g", "e", "1", deps=[("g", "d", "1.0")])
        deps, _ = self._resolve({
            ("g", "b", "1"): b, ("g", "c", "1"): c, ("g", "e", "1"): e,
            ("g", "d", "2.0"): _pom("g", "d", "2.0"),
            ("g", "d", "1.0"): _pom("g", "d", "1.0")})
        self.assertEqual(self._names(deps)["g:d"].version, "1.0")   # nearest wins

    def test_equal_depth_first_declared_wins(self):
        # b (declared first) -> dup 1.0 ; c -> dup 2.0 ; both depth 2 -> 1.0 wins.
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0",
            managed=[("g", "b", "1"), ("g", "c", "1")],
            deps=[("g", "b", ""), ("g", "c", "")]))
        b = _pom("g", "b", "1", deps=[("g", "dup", "1.0")])
        c = _pom("g", "c", "1", deps=[("g", "dup", "2.0")])
        deps, _ = self._resolve({
            ("g", "b", "1"): b, ("g", "c", "1"): c,
            ("g", "dup", "1.0"): _pom("g", "dup", "1.0"),
            ("g", "dup", "2.0"): _pom("g", "dup", "2.0")})
        self.assertEqual(self._names(deps)["g:dup"].version, "1.0")   # first declared

    def test_root_pin_beats_nearer_declaration(self):
        # root BOM pins lib 9.9.9; a nearer declaration says 1.0 -> pin wins.
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0",
            managed=[("g", "b", "1"), ("g", "lib", "9.9.9")],
            deps=[("g", "b", "")]))
        b = _pom("g", "b", "1", deps=[("g", "lib", "1.0")])
        deps, report = self._resolve({
            ("g", "b", "1"): b,
            ("g", "lib", "9.9.9"): _pom("g", "lib", "9.9.9"),
            ("g", "lib", "1.0"): _pom("g", "lib", "1.0")})
        self.assertEqual(self._names(deps)["g:lib"].version, "9.9.9")
        self.assertEqual(report["pinned"], 1)

    def test_pruning_loser_subtree_not_emitted(self):
        # b@1 (nearest) brings x; a deeper b@2 (under c) brings y. Only b@1's POM is
        # traversed, so y is never seen.
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0",
            managed=[("g", "b", "1"), ("g", "c", "1")],
            deps=[("g", "b", ""), ("g", "c", "")]))
        b1 = _pom("g", "b", "1", deps=[("g", "x", "1.0")])
        c = _pom("g", "c", "1", deps=[("g", "b", "2")])      # deeper b@2
        b2 = _pom("g", "b", "2", deps=[("g", "y", "1.0")])
        deps, _ = self._resolve({
            ("g", "b", "1"): b1, ("g", "c", "1"): c, ("g", "b", "2"): b2,
            ("g", "x", "1.0"): _pom("g", "x", "1.0"),
            ("g", "y", "1.0"): _pom("g", "y", "1.0")})
        got = self._names(deps)
        self.assertIn("g:x", got)                 # from the winning b@1
        self.assertNotIn("g:y", got)              # pruned: b@2 not traversed

    def test_node_own_management_fills_versionless_child(self):
        # mid declares lib with no version; mid's OWN parent manages lib 4.5.6.
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0",
            managed=[("g", "mid", "1")], deps=[("g", "mid", "")]))
        mid = _pom("g", "mid", "1", parent=("g", "mid-parent", "1"),
                   deps=[("g", "lib", "")])
        midp = _pom("g", "mid-parent", "1", managed=[("g", "lib", "4.5.6")])
        deps, report = self._resolve({
            ("g", "mid", "1"): mid, ("g", "mid-parent", "1"): midp,
            ("g", "lib", "4.5.6"): _pom("g", "lib", "4.5.6")})
        self.assertEqual(self._names(deps)["g:lib"].version, "4.5.6")
        self.assertEqual(report["mediated"], 1)

    def test_mediated_trusted_only_up_to_truncation_depth(self):
        # A depth-2 fetch failure (bad -> ghost, ghost POM absent) sets d_min = 2.
        # A mediated winner AT depth 2 (m2lib, via good) is kept; one at depth 3
        # (m3lib, via good -> chain) is dropped, since an unresolved sibling subtree
        # could have declared it nearer.
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0",
            managed=[("g", "good", "1"), ("g", "bad", "1"), ("g", "chain", "1")],
            deps=[("g", "good", ""), ("g", "bad", "")]))
        good = _pom("g", "good", "1",
                    deps=[("g", "m2lib", "1.0"), ("g", "chain", "")])
        chain = _pom("g", "chain", "1", deps=[("g", "m3lib", "1.0")])
        bad = _pom("g", "bad", "1", deps=[("g", "ghost", "1.0")])   # ghost POM absent
        deps, report = self._resolve({
            ("g", "good", "1"): good, ("g", "chain", "1"): chain, ("g", "bad", "1"): bad,
            ("g", "m2lib", "1.0"): _pom("g", "m2lib", "1.0"),
            ("g", "m3lib", "1.0"): _pom("g", "m3lib", "1.0")})
        got = self._names(deps)
        self.assertTrue(report["truncated"])
        self.assertIn("g:m2lib", got)             # depth 2 <= d_min(2): kept
        self.assertEqual(got["g:m2lib"].version, "1.0")
        self.assertNotIn("g:m3lib", got)          # depth 3 > d_min(2): dropped
        self.assertIn("g:chain", got)             # depth 2, root-pinned: kept

    def test_cross_scope_version_conflict_is_not_guessed(self):
        # test path (declared first) -> lib 1.0 at depth 2; compile path -> mid ->
        # lib 2.0 at depth 3. lib is production-reachable but the nearest (winning)
        # occurrence is on a test path AND versions conflict -> ambiguous -> not
        # emitted (counted unresolved), never guessed.
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0",
            managed=[("g", "t", "1"), ("g", "c", "1"), ("g", "mid", "1")],
            deps=[{"group": "g", "artifact": "t", "scope": "test"},
                  ("g", "c", "")]))
        t = _pom("g", "t", "1", deps=[("g", "lib", "1.0")])
        c = _pom("g", "c", "1", deps=[("g", "mid", "")])
        mid = _pom("g", "mid", "1", deps=[("g", "lib", "2.0")])
        deps, report = self._resolve({
            ("g", "t", "1"): t, ("g", "c", "1"): c, ("g", "mid", "1"): mid,
            ("g", "lib", "1.0"): _pom("g", "lib", "1.0"),
            ("g", "lib", "2.0"): _pom("g", "lib", "2.0")})
        self.assertNotIn("g:lib", self._names(deps))     # ambiguous -> not guessed
        self.assertGreaterEqual(report["unresolved"], 1)

    def test_literal_direct_dep_not_re_emitted_as_transitive(self):
        # app directly depends on lib (literal); lib also appears transitively.
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0",
            managed=[("org.s", "starter", "5.0.0"), ("org.l", "lib", "9.9.9")],
            deps=[("org.s", "starter", ""), ("org.l", "lib", "9.9.9")]))
        starter = _pom("org.s", "starter", "5.0.0", deps=[("org.l", "lib", "")])
        deps, _ = self._resolve({
            ("org.s", "starter", "5.0.0"): starter,
            ("org.l", "lib", "9.9.9"): _pom("org.l", "lib", "9.9.9")})
        # lib is a direct dep (handled by collect_deps/parse_pom); the transitive walk
        # must not also emit it.
        libs = [d for d in deps if d.name == "org.l:lib"]
        self.assertEqual(libs, [])


class TestTransitiveScope(_TransitiveBase):
    def _root(self, starter_deps, managed):
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0", managed=managed, deps=[("org.s", "starter", "")]))
        return _pom("org.s", "starter", "5.0.0", deps=starter_deps)

    def test_test_and_provided_transitives_dropped(self):
        starter = self._root(
            [{"group": "org.t", "artifact": "tlib", "scope": "test"},
             {"group": "org.p", "artifact": "plib", "scope": "provided"},
             {"group": "org.c", "artifact": "clib"}],
            [("org.s", "starter", "5.0.0"), ("org.t", "tlib", "1.0"),
             ("org.p", "plib", "1.0"), ("org.c", "clib", "1.0")])
        deps, _ = self._resolve({
            ("org.s", "starter", "5.0.0"): starter,
            ("org.c", "clib", "1.0"): _pom("org.c", "clib", "1.0")})
        got = self._names(deps)
        self.assertIn("org.c:clib", got)             # compile transitive kept
        self.assertNotIn("org.t:tlib", got)          # test dropped
        self.assertNotIn("org.p:plib", got)          # provided dropped

    def test_test_scope_direct_dep_marks_subtree_dev(self):
        # app --(test)--> starter --(compile)--> clib : clib is dev=True.
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0",
            managed=[("org.s", "starter", "5.0.0"), ("org.c", "clib", "1.0")],
            deps=[{"group": "org.s", "artifact": "starter", "scope": "test"}]))
        starter = _pom("org.s", "starter", "5.0.0", deps=[("org.c", "clib", "")])
        deps, _ = self._resolve({
            ("org.s", "starter", "5.0.0"): starter,
            ("org.c", "clib", "1.0"): _pom("org.c", "clib", "1.0")})
        self.assertTrue(self._names(deps)["org.c:clib"].dev)

    def test_optional_transitive_subtree_not_followed(self):
        # starter --(optional)--> opt --> deep : neither opt nor deep is emitted.
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0",
            managed=[("org.s", "starter", "5.0.0"), ("org.o", "opt", "1.0"),
                     ("org.d", "deep", "1.0")],
            deps=[("org.s", "starter", "")]))
        starter = _pom("org.s", "starter", "5.0.0",
                       deps=[{"group": "org.o", "artifact": "opt", "optional": True}])
        opt = _pom("org.o", "opt", "1.0", deps=[("org.d", "deep", "")])
        deps, _ = self._resolve({
            ("org.s", "starter", "5.0.0"): starter,
            ("org.o", "opt", "1.0"): opt,
            ("org.d", "deep", "1.0"): _pom("org.d", "deep", "1.0")})
        got = self._names(deps)
        self.assertNotIn("org.o:opt", got)
        self.assertNotIn("org.d:deep", got)


class TestTransitiveExclusions(_TransitiveBase):
    def test_exact_exclusion_removes_subtree(self):
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0",
            managed=[("org.s", "starter", "5.0.0"), ("org.x", "excl", "1.0")],
            deps=[{"group": "org.s", "artifact": "starter",
                   "exclusions": [("org.x", "excl")]}]))
        starter = _pom("org.s", "starter", "5.0.0", deps=[("org.x", "excl", "")])
        deps, _ = self._resolve({
            ("org.s", "starter", "5.0.0"): starter,
            ("org.x", "excl", "1.0"): _pom("org.x", "excl", "1.0")})
        self.assertNotIn("org.x:excl", self._names(deps))

    def test_wildcard_exclusion_removes_all(self):
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0",
            managed=[("org.s", "starter", "5.0.0"), ("org.x", "excl", "1.0")],
            deps=[{"group": "org.s", "artifact": "starter",
                   "exclusions": [("*", "*")]}]))
        starter = _pom("org.s", "starter", "5.0.0", deps=[("org.x", "excl", "")])
        deps, _ = self._resolve({
            ("org.s", "starter", "5.0.0"): starter,
            ("org.x", "excl", "1.0"): _pom("org.x", "excl", "1.0")})
        self.assertNotIn("org.x:excl", self._names(deps))


class TestTransitiveStructure(_TransitiveBase):
    def test_parent_inherited_deps_are_followed(self):
        # starter inherits a dependency from ITS parent POM.
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0",
            managed=[("org.s", "starter", "5.0.0"), ("org.c", "clib", "1.0")],
            deps=[("org.s", "starter", "")]))
        starter = _pom("org.s", "starter", "5.0.0",
                       parent=("org.s", "starter-parent", "5.0.0"))
        sparent = _pom("org.s", "starter-parent", "5.0.0", deps=[("org.c", "clib", "")])
        deps, _ = self._resolve({
            ("org.s", "starter", "5.0.0"): starter,
            ("org.s", "starter-parent", "5.0.0"): sparent,
            ("org.c", "clib", "1.0"): _pom("org.c", "clib", "1.0")})
        self.assertIn("org.c:clib", self._names(deps))

    def test_diamond_emitted_once(self):
        # app -> a -> c and app -> b -> c : c emitted once.
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0",
            managed=[("org.a", "a", "1.0"), ("org.b", "b", "1.0"),
                     ("org.c", "c", "1.0")],
            deps=[("org.a", "a", ""), ("org.b", "b", "")]))
        a = _pom("org.a", "a", "1.0", deps=[("org.c", "c", "")])
        b = _pom("org.b", "b", "1.0", deps=[("org.c", "c", "")])
        deps, _ = self._resolve({
            ("org.a", "a", "1.0"): a, ("org.b", "b", "1.0"): b,
            ("org.c", "c", "1.0"): _pom("org.c", "c", "1.0")})
        cs = [d for d in deps if d.name == "org.c:c"]
        self.assertEqual(len(cs), 1)

    def test_dependency_cycle_terminates(self):
        # a -> b -> a : must not loop.
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0",
            managed=[("org.a", "a", "1.0"), ("org.b", "b", "1.0")],
            deps=[("org.a", "a", "")]))
        a = _pom("org.a", "a", "1.0", deps=[("org.b", "b", "")])
        b = _pom("org.b", "b", "1.0", deps=[("org.a", "a", "")])
        deps, report = self._resolve({
            ("org.a", "a", "1.0"): a, ("org.b", "b", "1.0"): b})
        self.assertIn("org.b:b", self._names(deps))   # returns without hanging


class TestTransitiveSafety(_TransitiveBase):
    def test_failed_fetch_marks_truncated(self):
        # starter's POM can't be fetched -> its subtree is unknown; truncated set.
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0",
            managed=[("org.s", "starter", "5.0.0"), ("org.c", "clib", "1.0")],
            deps=[("org.s", "starter", "")]))
        deps, report = self._resolve({})             # no POMs available
        self.assertTrue(report["truncated"])

    def test_internal_group_transitive_not_fetched(self):
        # starter pulls in an internal com.ex:internal (same group as the project):
        # it must not be fetched from Central, and is not emitted.
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0",
            managed=[("org.s", "starter", "5.0.0"), ("com.ex", "internal", "1.0")],
            deps=[("org.s", "starter", "")]))
        starter = _pom("org.s", "starter", "5.0.0", deps=[("com.ex", "internal", "")])
        stub_hits = {"n": 0}

        def fetch(g, a, v):
            if g == "com.ex":
                stub_hits["n"] += 1                  # should never happen
            return {("org.s", "starter", "5.0.0"): starter}.get((g, a, v))
        deps, _ = resolve_managed(self.dir, fetch=fetch, transitive=True)
        self.assertEqual(stub_hits["n"], 0)          # internal coord never fetched
        self.assertNotIn("com.ex:internal", self._names(deps))

    def test_transitive_off_adds_no_transitive_key(self):
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0",
            managed=[("org.s", "starter", "5.0.0")],
            deps=[("org.s", "starter", "")]))
        _deps, report = resolve_managed(
            self.dir, fetch=self._fetch({}), transitive=False)
        self.assertNotIn("transitive", report)
        self.assertNotIn("truncated", report)

    def test_direct_mode_literal_only_with_parent_does_not_fetch(self):
        # Regression guard: a POM with no version-less deps must not fetch its parent
        # in direct mode (1.10.0 behaviour; byte-identical for multi-module repos).
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0", parent=("org.ext", "parent", "1.0"),
            deps=[("org.l", "lib", "1.2.3")]))
        stub = mock.Mock(return_value=None)
        deps, report = resolve_managed(self.dir, fetch=stub, transitive=False)
        stub.assert_not_called()
        self.assertEqual(report["resolved"], 0)


class TestTransitiveAttribution(_TransitiveBase):
    def test_production_path_wins_dev_and_via(self):
        # tstarter(test) --> lib at depth 2; cstarter(compile) --> mid --> lib at
        # depth 3. Even though the test path is nearer, lib ships in production: it
        # must be dev=False and attributed to the compile starter.
        self._write("pom.xml", _pom(
            "com.ex", "app", "1.0",
            managed=[("org.t", "tstarter", "1.0"), ("org.c", "cstarter", "1.0"),
                     ("org.m", "mid", "1.0"), ("org.l", "lib", "9.9.9")],
            deps=[{"group": "org.t", "artifact": "tstarter", "scope": "test"},
                  ("org.c", "cstarter", "")]))
        tstarter = _pom("org.t", "tstarter", "1.0", deps=[("org.l", "lib", "")])
        cstarter = _pom("org.c", "cstarter", "1.0", deps=[("org.m", "mid", "")])
        mid = _pom("org.m", "mid", "1.0", deps=[("org.l", "lib", "")])
        deps, _ = self._resolve({
            ("org.t", "tstarter", "1.0"): tstarter,
            ("org.c", "cstarter", "1.0"): cstarter,
            ("org.m", "mid", "1.0"): mid,
            ("org.l", "lib", "9.9.9"): _pom("org.l", "lib", "9.9.9")})
        lib = self._names(deps)["org.l:lib"]
        self.assertFalse(lib.dev)                     # production wins
        self.assertEqual(lib.via, "org.c:cstarter")   # attributed to compile starter

    def test_transitive_line_points_at_the_direct_dependency(self):
        # The transitive finding's line is the version-less starter's <artifactId>
        # line in pom.xml (not 1, and not stolen by the direct pass's cursor).
        raw = _pom("com.ex", "app", "1.0",
                   managed=[("org.s", "starter", "5.0.0"), ("org.l", "lib", "9.9.9")],
                   deps=[("org.s", "starter", "")])
        self._write("pom.xml", raw)
        expected = next(i for i, ln in enumerate(raw.splitlines(), 1)
                        if "<artifactId>starter</artifactId>" in ln)
        starter = _pom("org.s", "starter", "5.0.0", deps=[("org.l", "lib", "")])
        deps, _ = self._resolve({
            ("org.s", "starter", "5.0.0"): starter,
            ("org.l", "lib", "9.9.9"): _pom("org.l", "lib", "9.9.9")})
        lib = self._names(deps)["org.l:lib"]
        self.assertEqual(lib.line, expected)
        self.assertGreaterEqual(lib.line, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
