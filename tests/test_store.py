"""Round-trip tests for the persistence layer.

These require a reachable PostgreSQL (via DATABASE_URL) and psycopg installed;
they are skipped otherwise, so the suite stays green on the stdlib-only core.
Run against the compose DB, e.g.:
    DATABASE_URL=postgresql://sbvf:sbvf@localhost:5432/sbvf py -3.12 -m unittest tests.test_store
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sbvf import store                                   # noqa: E402

_HAS_DB = store.db.is_enabled()
try:
    import psycopg  # noqa: F401
    _HAS_PSYCOPG = True
except Exception:
    _HAS_PSYCOPG = False


def _sample_result():
    return {
        "root": "testbed/sast_samples/php_native",
        "frameworks": {"php": "php-native", "python": "", "node": ""},
        "files_scanned": 1,
        "counts": {"by_vuln": {"sqli": 1}, "by_severity": {"high": 1, "medium": 0, "low": 0}},
        "findings": [{
            "vuln": "sqli", "cwe": "CWE-89", "severity": "high", "title": "SQL Injection",
            "file": "vuln.php", "line": 9, "column": 0, "sink": "mysqli_query",
            "source": "$_GET['id']", "param": "id", "method": "GET", "function": "",
            "framework": "php-native", "rule": "", "code": "$res = mysqli_query($c,$q);",
            "message": "tainted input reaches sink", "how_in": "GET id flows to mysqli_query",
            "impact": "DB read/write", "owner": "Backend", "action": "Fix this sprint",
            "exposure": ["Data", "Accounts"], "fix": ["Use prepared statements"],
            "location": "vuln.php:9",
        }],
    }


@unittest.skipUnless(_HAS_DB and _HAS_PSYCOPG,
                     "needs DATABASE_URL + psycopg (persistence layer)")
class TestStoreRoundTrip(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        assert store.migrate.init(), "schema migration failed"

    def test_save_get_list_activity_delete(self):
        scan_id = store.repository.save_scan(
            _sample_result(), target="php_native", scan_type="sample", duration_ms=12)
        self.assertIsInstance(scan_id, int)

        scan = store.repository.get_scan(scan_id)
        self.assertIsNotNone(scan)
        self.assertEqual(scan["files_scanned"], 1)
        self.assertEqual(len(scan["findings"]), 1)
        f = scan["findings"][0]
        self.assertEqual((f["vuln"], f["cwe"], f["severity"]), ("sqli", "CWE-89", "high"))
        self.assertEqual(f["exposure"], ["Data", "Accounts"])
        self.assertEqual(f["fix"], ["Use prepared statements"])

        ids = [s["id"] for s in store.repository.list_scans(limit=100)]
        self.assertIn(scan_id, ids)

        acts = store.repository.list_activity(scan_id=scan_id)
        self.assertTrue(any(a["action"] == "scan.created" for a in acts))

        self.assertTrue(store.repository.delete_scan(scan_id))
        self.assertIsNone(store.repository.get_scan(scan_id))

    def test_empty_findings_scan(self):
        scan_id = store.repository.save_scan(
            {"root": "x", "frameworks": {}, "files_scanned": 0,
             "counts": {}, "findings": []}, scan_type="sample")
        self.assertIsInstance(scan_id, int)
        self.assertEqual(store.repository.get_scan(scan_id)["findings"], [])
        store.repository.delete_scan(scan_id)

    def test_osv_advisory_round_trip(self):
        """A vulnerable_dependency finding's `osv` detail and the scan-level OSV
        report survive save -> get; a non-OSV finding carries no `osv` key."""
        osv_detail = {"id": "GHSA-xxxx", "cve": "CVE-2020-1", "aliases": ["CVE-2020-1"],
                      "severity": "high", "severity_label": "High", "fixed": ["2.0.0"],
                      "reachable": False, "ecosystem": "PyPI", "package": "demo",
                      "version": "1.0.0", "dev": False}
        result = _sample_result()
        result["osv"] = {"queried": 1, "lockfiles": ["requirements.txt"],
                         "dependencies": 1, "advisories": 1, "truncated": False}
        result["findings"].append({
            "vuln": "vulnerable_dependency", "cwe": "CWE-1395", "severity": "high",
            "title": "Vulnerable dependency", "file": "requirements.txt", "line": 1,
            "sink": "demo@1.0.0", "source": "PyPI lockfile", "code": "GHSA-xxxx",
            "message": "demo 1.0.0 is affected by CVE-2020-1", "confidence": "possible",
            "osv": osv_detail,
        })
        scan_id = store.repository.save_scan(result, scan_type="local")
        self.assertIsInstance(scan_id, int)
        scan = store.repository.get_scan(scan_id)
        self.assertEqual(scan.get("osv", {}).get("advisories"), 1)
        by_vuln = {f["vuln"]: f for f in scan["findings"]}
        self.assertEqual(by_vuln["vulnerable_dependency"]["osv"], osv_detail)
        self.assertNotIn("osv", by_vuln["sqli"])     # stripped when empty
        store.repository.delete_scan(scan_id)

    def test_vendored_map_round_trip(self):
        """The scan's third-party (`vendored_files`) map survives save -> get;
        it is absent when nothing was classified (content-derived, so it cannot
        be recomputed from the DB once the scanned tree is gone)."""
        result = _sample_result()
        result["vendored_files"] = {"web/js/jquery.js": "third-party library (banner)"}
        scan_id = store.repository.save_scan(result, scan_type="local")
        self.assertIsInstance(scan_id, int)
        scan = store.repository.get_scan(scan_id)
        self.assertEqual(scan.get("vendored_files"),
                         {"web/js/jquery.js": "third-party library (banner)"})
        store.repository.delete_scan(scan_id)

        plain_id = store.repository.save_scan(_sample_result(), scan_type="local")
        self.assertNotIn("vendored_files", store.repository.get_scan(plain_id))  # absent when empty
        store.repository.delete_scan(plain_id)


@unittest.skipUnless(_HAS_DB and _HAS_PSYCOPG,
                     "needs DATABASE_URL + psycopg (persistence layer)")
class TestMultiUser(unittest.TestCase):
    """Accounts, sessions, and per-user scan scoping (multi-user basics)."""

    @classmethod
    def setUpClass(cls):
        assert store.migrate.init(), "schema migration failed"

    def _unique(self, base):
        import uuid
        return f"{base}-{uuid.uuid4().hex[:8]}"

    def test_create_user_first_is_admin_and_unique(self):
        name = self._unique("user")
        u = store.repository.create_user(name, "password123")
        self.assertIsNotNone(u)
        self.assertIn(u["role"], ("admin", "user"))   # first ever is admin; later 'user'
        self.assertIsNone(store.repository.create_user(name, "password123"))  # duplicate

    def test_verify_user(self):
        name = self._unique("login")
        store.repository.create_user(name, "password123")
        self.assertIsNotNone(store.repository.verify_user(name, "password123"))
        self.assertIsNone(store.repository.verify_user(name, "wrong-password"))
        self.assertIsNone(store.repository.verify_user("no-such-user", "password123"))

    def test_session_lifecycle(self):
        name = self._unique("sess")
        u = store.repository.create_user(name, "password123")
        token = store.repository.create_session(u["id"])
        self.assertTrue(token)
        got = store.repository.get_session_user(token)
        self.assertEqual(got["id"], u["id"])
        self.assertTrue(store.repository.delete_session(token))
        self.assertIsNone(store.repository.get_session_user(token))   # revoked

    def test_scan_ownership_isolation(self):
        a = store.repository.create_user(self._unique("owner-a"), "password123")
        b = store.repository.create_user(self._unique("owner-b"), "password123")
        sid = store.repository.save_scan(_sample_result(), target="x", owner_id=a["id"])
        self.assertIsInstance(sid, int)
        # owner A sees it; B does not; admin override does.
        self.assertIsNotNone(store.repository.get_scan(sid, owner_id=a["id"]))
        self.assertIsNone(store.repository.get_scan(sid, owner_id=b["id"]))
        self.assertIsNotNone(store.repository.get_scan(sid, owner_id=b["id"], is_admin=True))
        a_ids = [s["id"] for s in store.repository.list_scans(owner_id=a["id"])]
        b_ids = [s["id"] for s in store.repository.list_scans(owner_id=b["id"])]
        self.assertIn(sid, a_ids)
        self.assertNotIn(sid, b_ids)
        # B cannot delete A's scan; A can.
        self.assertFalse(store.repository.delete_scan(sid, owner_id=b["id"]))
        self.assertIsNotNone(store.repository.get_scan(sid, owner_id=a["id"]))
        self.assertTrue(store.repository.delete_scan(sid, owner_id=a["id"]))

    def test_unscoped_calls_still_see_all(self):
        # auth-off callers (no owner_id) keep single-user behaviour: see every scan.
        u = store.repository.create_user(self._unique("legacy"), "password123")
        sid = store.repository.save_scan(_sample_result(), target="x", owner_id=u["id"])
        self.assertIn(sid, [s["id"] for s in store.repository.list_scans(limit=200)])
        self.assertIsNotNone(store.repository.get_scan(sid))
        store.repository.delete_scan(sid)


class TestStoreDisabledSafe(unittest.TestCase):
    """With no DB the repository must degrade to safe no-ops (never raise)."""

    @unittest.skipIf(_HAS_DB, "DATABASE_URL is set; disabled-path test not applicable")
    def test_noops(self):
        self.assertEqual(store.repository.list_scans(), [])
        self.assertIsNone(store.repository.get_scan(1))
        self.assertIsNone(store.repository.save_scan({"findings": []}))
        self.assertFalse(store.repository.delete_scan(1))
        self.assertEqual(store.repository.list_activity(), [])

    @unittest.skipIf(_HAS_DB, "DATABASE_URL is set; disabled-path test not applicable")
    def test_auth_noops(self):
        self.assertEqual(store.repository.count_users(), 0)
        self.assertIsNone(store.repository.create_user("alice", "password123"))
        self.assertIsNone(store.repository.verify_user("alice", "password123"))
        self.assertIsNone(store.repository.create_session(1))
        self.assertIsNone(store.repository.get_session_user("tok"))
        self.assertFalse(store.repository.delete_session("tok"))
        self.assertFalse(store.auth.auth_enabled())    # off without a DB


class _FakeCursor:
    """Records SQL; answers fetches from a script keyed on the last statement."""

    def __init__(self, script):
        self.calls, self.script, self.last, self.rowcount = [], script, "", 1

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=None):
        self.calls.append((sql, params))
        self.last = sql

    def executemany(self, sql, rows):
        self.calls.append((sql, list(rows)))
        self.last = sql

    def fetchone(self):
        return self.script("one", self.last)

    def fetchall(self):
        return self.script("all", self.last)


class _FakeConn:
    def __init__(self, cur):
        self.cur = cur

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def cursor(self):
        return self.cur

    def execute(self, sql, params=None):
        self.cur.execute(sql, params)

    def commit(self):
        pass

    def rollback(self):
        pass


class _FakePool:
    def __init__(self, cur):
        self.cur = cur

    def connection(self):
        return _FakeConn(self.cur)


class TestRepositorySqlShape(unittest.TestCase):
    """No database needed: check the SQL the repository builds is self-consistent.

    The store tests above need a live PostgreSQL and skip in CI; these catch the
    realistic typo class (a column added to the INSERT or SELECT but not to its
    placeholders / row values / names list) without one.
    """

    DYN = {"confirmed": True, "checks": [{"vuln": "sqli", "proof": {"status": 500}}]}

    def _run(self, fn, script=lambda kind, sql: None):
        import re
        from unittest import mock
        cur = _FakeCursor(script)
        with mock.patch.object(store.repository.db, "get_pool", return_value=_FakePool(cur)), \
                mock.patch.object(store.repository, "_jsonb", side_effect=lambda v: v):
            out = fn()
        return out, cur, re

    def test_findings_insert_columns_placeholders_and_rows_agree(self):
        res = _sample_result()
        res["findings"][0]["dynamic"] = self.DYN
        script = lambda kind, sql: (42,) if kind == "one" else None
        scan_id, cur, re = self._run(lambda: store.repository.save_scan(res), script)
        self.assertEqual(scan_id, 42)
        sql, rows = next((c for c in cur.calls if "INSERT INTO findings" in c[0]))
        cols = [c.strip() for c in re.search(r"INSERT INTO findings \((.*?)\)", sql).group(1).split(",")]
        placeholders = re.search(r"VALUES \((.*?)\)", sql).group(1).count("%s")
        self.assertEqual(len(cols), placeholders)
        self.assertEqual(len(rows), 1)
        self.assertEqual(len(rows[0]), len(cols))
        self.assertEqual(rows[0][cols.index("dynamic")], self.DYN)        # evidence persisted
        self.assertEqual(rows[0][cols.index("vuln")], "sqli")

    def test_scans_insert_columns_placeholders_and_params_agree(self):
        res = _sample_result()
        res["osv"] = {"queried": 2, "advisories": 1, "truncated": False}
        res["vendored_files"] = {"web/js/jquery.js": "third-party library (banner)"}
        script = lambda kind, sql: (9,) if kind == "one" else None
        _, cur, re = self._run(lambda: store.repository.save_scan(res), script)
        sql, params = next((c for c in cur.calls if "INSERT INTO scans" in c[0]))
        cols = [c.strip() for c in
                re.search(r"INSERT INTO scans\s*\((.*?)\)", sql, re.S).group(1).split(",")]
        placeholders = re.search(r"VALUES\s*\((.*?)\)", sql, re.S).group(1).count("%s")
        self.assertEqual(len(cols), placeholders)
        self.assertEqual(len(params), placeholders)
        self.assertIn("osv", cols)                        # scan-level OSV report persisted
        self.assertEqual(params[cols.index("osv")], res["osv"])
        self.assertIn("vendored", cols)                   # third-party map persisted
        self.assertEqual(params[cols.index("vendored")], res["vendored_files"])

    def test_schema_declares_every_inserted_scans_column(self):
        import re
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "sbvf", "store", "schema.sql")
        with open(path, encoding="utf-8") as fh:
            ddl = fh.read()
        body = re.search(r"CREATE TABLE IF NOT EXISTS scans \((.*?)\n\);", ddl, re.S).group(1)
        declared = {ln.split()[0] for ln in body.splitlines()
                    if ln.strip() and not ln.strip().startswith("--")}
        declared |= set(re.findall(r"ALTER TABLE scans ADD COLUMN IF NOT EXISTS (\w+)", ddl))
        res = _sample_result()
        res["vendored_files"] = {"x": "y"}
        script = lambda kind, sql: (1,) if kind == "one" else None
        _, cur, re2 = self._run(lambda: store.repository.save_scan(res), script)
        sql, _ = next((c for c in cur.calls if "INSERT INTO scans" in c[0]))
        inserted = {c.strip() for c in
                    re2.search(r"INSERT INTO scans\s*\((.*?)\)", sql, re2.S).group(1).split(",")}
        self.assertEqual(inserted - declared, set())

    def test_unconfirmed_finding_stores_an_empty_object(self):
        script = lambda kind, sql: (7,) if kind == "one" else None
        _, cur, re = self._run(lambda: store.repository.save_scan(_sample_result()), script)
        sql, rows = next((c for c in cur.calls if "INSERT INTO findings" in c[0]))
        cols = [c.strip() for c in re.search(r"INSERT INTO findings \((.*?)\)", sql).group(1).split(",")]
        self.assertEqual(rows[0][cols.index("dynamic")], {})

    def test_get_scan_select_matches_names_and_labels_proven(self):
        import datetime
        import re
        values = {"vuln": "sqli", "cwe": "CWE-89", "severity": "high", "file": "a.php",
                  "line": 9, "col": 7, "rule": "", "exposure": ["Data"], "fix": ["Use bind"],
                  "dynamic": self.DYN}

        def script(kind, sql):
            if "FROM scans" in sql:
                # columns: id, created_at, display_root, scan_type, frameworks,
                # files_scanned, counts, status, duration_ms, error, owner_id, osv,
                # vendored
                return (1, datetime.datetime(2026, 12, 10), "root", "sample", {}, 1, {},
                        "completed", 5, None, None, {},
                        {"lib/x.js": "third-party library (banner)"})
            if "FROM findings" in sql:
                cols = [c.strip() for c in re.search(r"SELECT\s+(.*?)\s+FROM findings",
                                                     sql, re.S).group(1).split(",")]
                proven = tuple(values.get(c, f"<{c}>") for c in cols)
                plain = tuple(({} if c == "dynamic" else values.get(c, f"<{c}>")) for c in cols)
                return [proven, plain]
            return None
        scan, _, _ = self._run(lambda: store.repository.get_scan(1), script)
        first, second = scan["findings"]
        self.assertEqual((first["vuln"], first["column"], first["line"]), ("sqli", 7, 9))
        self.assertEqual(first["fix"], ["Use bind"])
        self.assertTrue(first["dynamic"]["confirmed"])
        self.assertEqual(first["confidence"], "proven")       # survives a reload now
        self.assertNotIn("dynamic", second)                     # API shape unchanged
        self.assertEqual(second["confidence"], "likely")
        self.assertEqual(scan["vendored_files"],                 # third-party map rehydrated
                         {"lib/x.js": "third-party library (banner)"})

    def test_schema_declares_every_inserted_findings_column(self):
        import re
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "sbvf", "store", "schema.sql")
        with open(path, encoding="utf-8") as fh:
            ddl = fh.read()
        body = re.search(r"CREATE TABLE IF NOT EXISTS findings \((.*?)\n\);", ddl, re.S).group(1)
        declared = {ln.split()[0] for ln in body.splitlines() if ln.strip() and not ln.strip().startswith("--")}
        declared |= set(re.findall(r"ALTER TABLE findings ADD COLUMN IF NOT EXISTS (\w+)", ddl))
        inserted = {"scan_id", "idx", "exposure", "fix", "dynamic", "osv"} | {c for c, _ in store.repository._FINDING_COLS}
        self.assertEqual(inserted - declared, set())


class TestAuditHelper(unittest.TestCase):
    """No database needed: pin the _audit(cur, ...) contract the in-transaction
    callers depend on — a single six-column activity_log INSERT on the caller's
    cursor, with scan_id left NULL when omitted, and no commit of its own."""

    AUDIT_SQL = "INSERT INTO activity_log"

    class _RecCursor:
        """A cursor-only recorder — has no commit/rollback, so if _audit tried to
        commit it would raise AttributeError."""
        def __init__(self):
            self.calls = []

        def execute(self, sql, params=None):
            self.calls.append((sql, params))

    def test_audit_writes_one_six_column_row_null_scan_id_by_default(self):
        import re
        from unittest import mock
        cur = self._RecCursor()
        with mock.patch.object(store.repository, "_jsonb", side_effect=lambda v: v):
            ret = store.repository._audit(cur, "x.done", entity_type="chat",
                                          entity_id=42, actor="agent:qa",
                                          details={"model": "m"})
        self.assertIsNone(ret)
        self.assertEqual(len(cur.calls), 1)                 # exactly one statement
        sql, params = cur.calls[0]
        self.assertIn(self.AUDIT_SQL, sql)
        cols = [c.strip() for c in
                re.search(r"activity_log\s*\((.*?)\)", sql, re.S).group(1).split(",")]
        self.assertEqual(cols,
                         ["scan_id", "entity_type", "entity_id", "action", "actor", "details"])
        self.assertEqual(re.search(r"VALUES\s*\((.*?)\)", sql, re.S).group(1).count("%s"), 6)
        row = dict(zip(cols, params))
        self.assertIsNone(row["scan_id"])                   # omitted -> NULL
        self.assertEqual((row["entity_type"], row["entity_id"], row["action"],
                          row["actor"], row["details"]),
                         ("chat", 42, "x.done", "agent:qa", {"model": "m"}))

    def test_delete_scan_audits_with_null_scan_id(self):
        import re
        from unittest import mock
        cur = _FakeCursor(lambda kind, sql: None)
        cur.rowcount = 1                                    # a row was deleted
        with mock.patch.object(store.repository.db, "get_pool",
                               return_value=_FakePool(cur)), \
                mock.patch.object(store.repository, "_jsonb", side_effect=lambda v: v):
            ok = store.repository.delete_scan(77)
        self.assertTrue(ok)
        sql, params = next(c for c in cur.calls if self.AUDIT_SQL in c[0])
        cols = [c.strip() for c in
                re.search(r"activity_log\s*\((.*?)\)", sql, re.S).group(1).split(",")]
        row = dict(zip(cols, params))
        self.assertIsNone(row["scan_id"])                   # FK trap: scan row is gone
        self.assertEqual(row["entity_id"], 77)              # id kept on the entity
        self.assertEqual(row["action"], "scan.deleted")
        self.assertEqual(row["details"], {"id": 77})


if __name__ == "__main__":
    unittest.main(verbosity=2)
