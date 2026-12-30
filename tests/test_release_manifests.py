"""Release-manifest consistency checks.

A release publishes to three places that each carry their own version string — PyPI
(from ``sbvf/__init__.py`` via pyproject), the Claude Code plugin directory
(``.claude-plugin/plugin.json``) and the MCP Registry (``server.json``, which also
pins the PyPI package version it points at). The MCP Registry additionally refuses a
package whose README does not carry an ``mcp-name: <server name>`` ownership marker.

If any of these drift, a release tags and publishes to PyPI first and only then fails
(or publishes the wrong version) at the MCP Registry step. This suite makes a drift
fail in CI instead, and is also run as a gate in release-on-merge.yml BEFORE tagging.

Run as: ``python -m tests.test_release_manifests`` (stdlib only, no network).
"""

import json
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


def _init_version():
    src = _read("sbvf", "__init__.py")
    return re.search(r"""__version__\s*=\s*["']([^"']+)["']""", src).group(1)


class TestReleaseManifests(unittest.TestCase):
    def setUp(self):
        self.version = _init_version()
        self.server = json.loads(_read("server.json"))
        self.plugin = json.loads(_read(".claude-plugin", "plugin.json"))

    def test_server_json_version_matches_init(self):
        self.assertEqual(self.server["version"], self.version,
                         "server.json 'version' must match sbvf.__version__")

    def test_server_json_package_version_matches_init(self):
        pkg = self.server["packages"][0]
        self.assertEqual(pkg["version"], self.version,
                         "server.json packages[0].version must match sbvf.__version__")

    def test_server_json_package_is_the_pypi_dist(self):
        pkg = self.server["packages"][0]
        self.assertEqual(pkg["registryType"], "pypi")
        self.assertEqual(pkg["identifier"], "provenra")

    def test_plugin_json_version_matches_init(self):
        self.assertEqual(self.plugin["version"], self.version,
                         ".claude-plugin/plugin.json 'version' must match sbvf.__version__")

    def test_readme_carries_mcp_ownership_marker(self):
        # The MCP Registry validates ownership by finding `mcp-name: <server name>` in
        # the package README (which becomes the PyPI long-description). The token must
        # be followed by a boundary (whitespace / newline / HTML tag / `-->`), so a
        # trailing period would not count — assert the exact marker the registry reads.
        name = self.server["name"]
        readme = _read("README.md")
        pattern = r"mcp-name:\s*" + re.escape(name) + r"(?:\s|-->|$)"
        self.assertRegex(
            readme, pattern,
            "README.md must contain the MCP ownership marker "
            "'<!-- mcp-name: %s -->' for the registry to accept the publish" % name)


if __name__ == "__main__":
    unittest.main()
