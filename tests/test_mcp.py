"""Tests for the Provenra/SBVF MCP server (sbvf.mcp_server).

These exercise the hand-rolled JSON-RPC core, protocol-version negotiation, path
translation/confinement and the DNS-rebinding Origin guard directly (offline), plus
one real end-to-end snippet scan through the public dispatcher.
"""

import os
import unittest

from sbvf import mcp_server as m
from sbvf import __version__


class TestProtocol(unittest.TestCase):
    def test_initialize_echoes_supported_version(self):
        resp = m.handle_message({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                       "clientInfo": {"name": "c", "version": "0"}}})
        self.assertEqual(resp["result"]["protocolVersion"], "2025-11-25")
        self.assertEqual(resp["result"]["serverInfo"]["name"], "provenra-sbvf")
        self.assertEqual(resp["result"]["serverInfo"]["version"], __version__)
        self.assertIn("tools", resp["result"]["capabilities"])

    def test_initialize_falls_back_for_unknown_version(self):
        resp = m.handle_message({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "1999-01-01"}})
        self.assertEqual(resp["result"]["protocolVersion"], m.PREFERRED_PROTOCOL)

    def test_initialize_instructions_do_not_overclaim(self):
        resp = m.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                 "params": {}})
        instr = resp["result"]["instructions"].lower()
        self.assertIn("static", instr)
        # The guidance must steer the model away from over-claiming.
        self.assertIn("do not describe them as confirmed", instr)

    def test_initialized_notification_returns_none(self):
        self.assertIsNone(m.handle_message(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}))

    def test_ping(self):
        resp = m.handle_message({"jsonrpc": "2.0", "id": 9, "method": "ping"})
        self.assertEqual(resp["result"], {})
        self.assertEqual(resp["id"], 9)

    def test_tools_list_shape(self):
        resp = m.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tools = resp["result"]["tools"]
        self.assertEqual({t["name"] for t in tools},
                         {"scan_path", "scan_snippet", "check_dependencies"})
        for t in tools:
            self.assertIn("description", t)
            schema = t["inputSchema"]
            self.assertEqual(schema["type"], "object")
            self.assertFalse(schema.get("additionalProperties", True))
            # Directory listings require a title + a read-only/destructive hint.
            self.assertIn("title", t)
            self.assertIn("readOnlyHint", t["annotations"])
            self.assertTrue(t["annotations"]["readOnlyHint"])

    def test_unknown_method_is_method_not_found(self):
        resp = m.handle_message({"jsonrpc": "2.0", "id": 3, "method": "no/such"})
        self.assertEqual(resp["error"]["code"], m.METHOD_NOT_FOUND)

    def test_unknown_notification_is_silent(self):
        self.assertIsNone(m.handle_message({"jsonrpc": "2.0", "method": "no/such"}))

    def test_unknown_tool_is_tool_error(self):
        resp = m.handle_message({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "nope", "arguments": {}}})
        self.assertEqual(resp["error"]["code"], m.INVALID_PARAMS)


class TestScanSnippet(unittest.TestCase):
    def test_bad_language_is_tool_error(self):
        resp = m.handle_message({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "scan_snippet",
                       "arguments": {"code": "x = 1", "language": "cobol"}}})
        self.assertTrue(resp["result"]["isError"])

    def test_empty_code_is_tool_error(self):
        resp = m.handle_message({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "scan_snippet",
                       "arguments": {"code": "   ", "language": "python"}}})
        self.assertTrue(resp["result"]["isError"])

    def test_detects_sql_injection_in_python_snippet(self):
        code = ("from flask import Flask, request\n"
                "import sqlite3\n"
                "app = Flask(__name__)\n"
                "@app.route('/u')\n"
                "def u():\n"
                "    q = request.args.get('id')\n"
                "    sqlite3.connect('x').cursor().execute("
                "'SELECT * FROM users WHERE id=%s' % q)\n")
        resp = m.handle_message({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "scan_snippet",
                       "arguments": {"code": code, "language": "python"}}})
        self.assertFalse(resp["result"]["isError"])
        text = resp["result"]["content"][0]["text"]
        self.assertIn("CWE-89", text)
        # The finding is labelled with static confidence, never "proven"/confirmed,
        # and the summary carries the honesty disclaimer.
        self.assertIn("· likely]", text)
        self.assertNotIn("· proven]", text)
        self.assertIn("does not call a static finding confirmed", text.lower())


class TestSummarise(unittest.TestCase):
    def test_no_findings_message(self):
        out = m._summarise({"findings": [], "counts": {}}, "t")
        self.assertIn("No findings", out)

    def test_caps_to_top_findings(self):
        findings = [{"severity": "high", "confidence": "likely", "title": "X",
                     "cwe": "CWE-1", "file": f"f{i}.py", "line": i,
                     "location": f"f{i}.py:{i}", "how_in": "h"}
                    for i in range(m.TOP_FINDINGS + 5)]
        out = m._summarise({"findings": findings,
                            "counts": {"by_severity": {"high": len(findings)}}}, "t")
        self.assertIn("and 5 more", out)

    def test_third_party_sorted_last_before_cap(self):
        # A single high-severity first-party finding, buried after many
        # third-party library findings, must still be listed (sorted ahead of
        # them) and noted as third-party in the header.
        lib = [{"severity": "high", "confidence": "likely", "title": "LibBug",
                "cwe": "CWE-1", "file": "vendor/lib/x.js", "line": i,
                "location": f"vendor/lib/x.js:{i}", "how_in": "h"}
               for i in range(m.TOP_FINDINGS + 5)]
        own = {"severity": "high", "confidence": "likely", "title": "AppBug",
               "cwe": "CWE-2", "file": "app/own.py", "line": 1,
               "location": "app/own.py:1", "how_in": "h"}
        report = {"findings": lib + [own],
                  "counts": {"by_severity": {"high": len(lib) + 1}},
                  "vendored_files": {"vendor/lib/x.js": "third-party library: vendor/lib"}}
        out = m._summarise(report, "t")
        self.assertIn("AppBug", out)                       # first-party survived the cap
        self.assertLess(out.index("AppBug"), out.index("LibBug"))   # and is listed first
        self.assertIn("bundled third-party libraries", out)


class TestPathResolution(unittest.TestCase):
    def setUp(self):
        self._saved = {k: os.environ.get(k)
                       for k in ("PROVENRA_WORKSPACE", "PROVENRA_WORKSPACE_HOST")}

    def tearDown(self):
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_empty_path_rejected(self):
        with self.assertRaises(ValueError):
            m.resolve_scan_path("")

    def test_missing_path_rejected(self):
        with self.assertRaises(ValueError):
            m.resolve_scan_path(os.path.join(os.getcwd(), "definitely-not-here-xyz"))

    def test_host_prefix_translated_into_mount(self):
        import tempfile
        root = tempfile.mkdtemp(prefix="mount-")
        sub = os.path.join(root, "src")
        os.makedirs(sub, exist_ok=True)
        os.environ["PROVENRA_WORKSPACE"] = root
        os.environ["PROVENRA_WORKSPACE_HOST"] = "C:/Users/me/proj"
        got = m.resolve_scan_path("C:/Users/me/proj/src")
        self.assertEqual(os.path.realpath(got), os.path.realpath(sub))

    def test_path_outside_mount_rejected(self):
        import tempfile
        root = tempfile.mkdtemp(prefix="mount-")
        os.environ["PROVENRA_WORKSPACE"] = root
        os.environ["PROVENRA_WORKSPACE_HOST"] = "C:/Users/me/proj"
        with self.assertRaises(ValueError):
            m.resolve_scan_path("D:/somewhere/else")


class TestPluginManifest(unittest.TestCase):
    def _root(self):
        return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def test_plugin_version_matches_package(self):
        import json
        path = os.path.join(self._root(), ".claude-plugin", "plugin.json")
        with open(path, encoding="utf-8") as fh:
            manifest = json.load(fh)
        self.assertEqual(manifest["version"], __version__,
                         "bump .claude-plugin/plugin.json version with sbvf.__version__")

    def test_plugin_declares_mcp_server(self):
        import json
        path = os.path.join(self._root(), ".claude-plugin", "plugin.json")
        with open(path, encoding="utf-8") as fh:
            manifest = json.load(fh)
        self.assertIn("provenra", manifest["mcpServers"])
        self.assertEqual(manifest["mcpServers"]["provenra"]["args"],
                         ["-m", "sbvf.mcp_server"])

    def test_marketplace_catalog_valid(self):
        import json
        path = os.path.join(self._root(), ".claude-plugin", "marketplace.json")
        with open(path, encoding="utf-8") as fh:
            cat = json.load(fh)
        for key in ("name", "owner", "plugins"):
            self.assertIn(key, cat)
        self.assertEqual(cat["plugins"][0]["source"], "./")

    def test_skill_present(self):
        path = os.path.join(self._root(), "skills", "scan", "SKILL.md")
        self.assertTrue(os.path.exists(path))

    def test_registry_server_json_in_sync(self):
        import json
        path = os.path.join(self._root(), "server.json")
        with open(path, encoding="utf-8") as fh:
            server = json.load(fh)
        self.assertEqual(server["version"], __version__,
                         "bump server.json version with sbvf.__version__")
        self.assertEqual(server["packages"][0]["version"], __version__)
        # The PyPI ownership marker in the README must equal server.json's name.
        self.assertLessEqual(len(server["description"]), 100)
        readme = os.path.join(self._root(), "README.md")
        with open(readme, encoding="utf-8") as fh:
            head = fh.read(400)
        self.assertIn(f"mcp-name: {server['name']}", head)


class TestOriginGuard(unittest.TestCase):
    def setUp(self):
        self._saved = os.environ.get("PROVENRA_MCP_ALLOWED_ORIGINS")
        os.environ.pop("PROVENRA_MCP_ALLOWED_ORIGINS", None)

    def tearDown(self):
        if self._saved is None:
            os.environ.pop("PROVENRA_MCP_ALLOWED_ORIGINS", None)
        else:
            os.environ["PROVENRA_MCP_ALLOWED_ORIGINS"] = self._saved

    def test_absent_origin_allowed(self):
        self.assertTrue(m._origin_allowed(""))

    def test_localhost_origins_allowed(self):
        self.assertTrue(m._origin_allowed("http://localhost:3000"))
        self.assertTrue(m._origin_allowed("http://127.0.0.1:8765"))

    def test_foreign_origin_blocked(self):
        self.assertFalse(m._origin_allowed("http://evil.example"))

    def test_allowlist_env_permits_origin(self):
        os.environ["PROVENRA_MCP_ALLOWED_ORIGINS"] = "https://app.example"
        self.assertTrue(m._origin_allowed("https://app.example"))


class TestRunScanEncoding(unittest.TestCase):
    """The scan subprocess must be read as UTF-8. scan_code emits UTF-8 progress
    output; without an explicit encoding the parent falls back to the locale
    codec (cp1252 on Windows) and a CJK/Cyrillic path crashes the reader thread.
    Linux CI can't reach the crash, so assert the decode kwargs directly."""

    def test_subprocess_decoded_as_utf8_replace(self):
        import json
        captured = {}

        def fake_run(cmd, **kw):
            captured.update(kw)
            out = cmd[cmd.index("--json") + 1]
            with open(out, "w", encoding="utf-8") as fh:
                json.dump({"findings": [], "counts": {}}, fh)

            class _P:
                returncode, stdout, stderr = 0, "", ""
            return _P()

        orig = m.subprocess.run
        m.subprocess.run = fake_run
        try:
            m._run_scan(os.getcwd(), [])
        finally:
            m.subprocess.run = orig
        self.assertEqual(captured.get("encoding"), "utf-8")
        self.assertEqual(captured.get("errors"), "replace")


if __name__ == "__main__":
    unittest.main()
