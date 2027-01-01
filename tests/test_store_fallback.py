"""DB-free tests for the repository's `_db_op` wrapper.

Unlike test_store / test_auth (which need a real PostgreSQL and skip without
one), these run everywhere: they pin the behaviour every data-access function
shares -- return the documented default when persistence is off, and turn any
connection failure into that same default plus a single logged line -- without
touching a database. That is exactly the contract the `_db_op` decorator
centralises, so a regression there is caught in CI with no service required.
"""
import contextlib
import io
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sbvf.store import repository as r          # noqa: E402
from sbvf.store import db                        # noqa: E402

# (name, args, kwargs, expected default) for every public data-access function.
# The expected value is what the function returns both when persistence is off
# and when the connection fails.
CASES = [
    ("save_scan", [{"findings": []}], {}, None),
    ("list_scans", [], {}, []),
    ("get_scan", [1], {}, None),
    ("delete_scan", [1], {}, False),
    ("log_activity", ["act"], {}, False),
    ("list_activity", [], {}, []),
    ("finding_ids", [1], {}, {}),
    ("save_agent_run", [1, "a", "p", "m"], {}, None),
    ("save_assessment", [1, 0], {"triage": {"is_false_positive": False}}, None),
    ("save_prioritization", [1], {}, None),
    ("get_assessments", [1], {}, []),
    ("get_prioritization", [1], {}, None),
    ("search_findings", ["q"], {}, []),
    ("save_chat_message", ["user", "hi"], {}, None),
    ("save_chat_exchange", ["q", "a"], {}, False),
    ("list_chat", [], {}, []),
    ("count_users", [], {}, 0),
    ("create_user", ["u", "pw"], {}, None),
    ("get_user_by_username", ["u"], {}, None),
    ("verify_user", ["u", "pw"], {}, None),
    ("create_session", [1], {}, None),
    ("get_session_user", ["tok"], {}, None),
    ("delete_session", ["tok"], {}, False),
]


class _RaisingPool:
    def connection(self):
        raise RuntimeError("boom")


class TestRepositoryFallbacks(unittest.TestCase):
    def setUp(self):
        self._orig = db.get_pool

    def tearDown(self):
        db.get_pool = self._orig

    def test_disabled_returns_default(self):
        db.get_pool = lambda: None
        for name, args, kwargs, default in CASES:
            with self.subTest(fn=name):
                self.assertEqual(getattr(r, name)(*args, **kwargs), default)

    def test_failure_returns_default_and_logs_once(self):
        db.get_pool = lambda: _RaisingPool()
        for name, args, kwargs, default in CASES:
            with self.subTest(fn=name):
                with contextlib.redirect_stdout(io.StringIO()) as buf:
                    self.assertEqual(getattr(r, name)(*args, **kwargs), default)
                line = buf.getvalue()
                self.assertIn(f"[sbvf.store] {name} failed: boom", line)
                self.assertEqual(line.count("\n"), 1)   # exactly one logged line

    def test_mutable_defaults_are_fresh_objects(self):
        db.get_pool = lambda: None
        for name, args, kwargs, default in CASES:
            if isinstance(default, (list, dict)):
                with self.subTest(fn=name):
                    a = getattr(r, name)(*args, **kwargs)
                    b = getattr(r, name)(*args, **kwargs)
                    self.assertEqual(a, default)
                    self.assertIsNot(a, b)              # callers never share one object

    def test_bad_argument_raises_not_swallowed(self):
        # A caller mistake must surface as TypeError, not be turned into the default.
        db.get_pool = lambda: None
        with self.assertRaises(TypeError):
            r.list_scans(1, 2, 3, 4, 5, 6)             # too many positionals
        with self.assertRaises(TypeError):
            r.get_scan(1, not_a_real_kwarg=True)


if __name__ == "__main__":
    unittest.main()
