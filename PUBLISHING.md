# Publishing & distribution

How to get Provenra (SBVF) in front of people across the channels that fit a
**local / self-hostable** MCP server. Status at a glance:

| Channel | Fit | Status |
| --- | --- | --- |
| Claude Code plugin marketplace | ✅ installable from this repo today | **Done** |
| Official MCP registry (`registry.modelcontextprotocol.io`) | ✅ right home for a local/installable server | **Automated** — published by CI on each release (after PyPI) |
| Anthropic connector directory (`claude.ai/directory`) | ⚠️ remote-only | **Needs hosting** — a public, authenticated HTTPS endpoint |
| MCPB desktop bundle (Claude Desktop one-click) | ℹ️ distribution only | **Optional** — directory listing is deprecated |
| OpenAI / ChatGPT | ⚠️ remote-only | **Needs hosting** — MCP connector or an OpenAPI Action |

The plugin and its MCP tools already carry the metadata a listing needs: each tool
has a `title` and a `readOnlyHint` annotation (see `sbvf/mcp_server.py`), and the
manifests declare the server, author, license and keywords.

---

## 1. Claude Code plugin marketplace — done

This repository is a plugin marketplace (`.claude-plugin/marketplace.json`) with the
`provenra` plugin (`.claude-plugin/plugin.json`). Anyone can install it:

```
/plugin marketplace add AliIbrahim996/sbvf
/plugin install provenra@provenra
```

To ship an update, bump the version in **both** `sbvf/__init__.py` and
`.claude-plugin/plugin.json` (a test in `tests/test_mcp.py` keeps them in sync) and
cut a release as usual. Users get the new version on their next
`/plugin marketplace update`.

Community aggregators (awesome-claude-code-plugins lists and similar) are
PR-to-a-list; link this repo's `/plugin marketplace add` line.

---

## 2. Official MCP registry — artifacts ready

The registry is **metadata only**: the package must exist on a public registry
(PyPI) first. The ready-to-publish descriptor is **[`server.json`](server.json)**
(valid against the 2025-12-11 schema) and the PyPI ownership marker is already in the
README (`<!-- mcp-name: io.github.AliIbrahim996/provenra -->`).

The distribution name is **`provenra`** (the import package stays `sbvf`, like
`Pillow` → `PIL`). The `provenra` console script runs the MCP server, so
`uvx provenra` launches it directly — the convention the registry's `uvx`
runtime hint expects. `server.json` already points `identifier` at `provenra`.

**Step 1 — publish the package to PyPI.**

Automated (the normal path): a release built with the `/release` flow (see the README
"Releasing" section) is published to PyPI by `release-on-merge.yml` via **Trusted
Publishing** — OIDC, no token — with [PEP 740](https://peps.python.org/pep-0740/)
attestations, and the sdist/wheel are attached to the GitHub Release with build-provenance
attestations. Two [CycloneDX](https://cyclonedx.org/) SBOMs (the `provenra[all]` Python
distribution and the dashboard's npm tree, from `scripts/make_sbom.py`) are attached and
attested too — but kept out of `dist/`, so the PyPI upload stays sdist+wheel only. This
needs a **one-time Trusted Publisher** on PyPI (see below); it is already configured once
that is done. (The manual `release.yml` fallback attaches none of these assets.)

One-time PyPI Trusted Publisher setup (owner, on pypi.org): `provenra` already exists, so
go to the project's **Settings → Publishing → Add a new publisher (GitHub)** and enter —
all must match exactly:

| Field | Value |
| --- | --- |
| Owner | `AliIbrahim996` |
| Repository | `sbvf` |
| Workflow name | `release-on-merge.yml` |
| Environment | `pypi` |

Manual fallback (hand-pushed tag, or if the automated run can't publish), from the repo
root with **Python 3.12**:

```
py -3.12 -m build                   # builds dist/provenra-<version>.tar.gz + .whl
py -3.12 -m twine upload dist/*      # username __token__, password = your PyPI token
```

The README (the PyPI description) already carries the `mcp-name:` marker that
proves ownership; keep it exactly equal to `server.json`'s `name`.

**Step 2 — register with the MCP registry (automated).** `release-on-merge.yml` runs
`.github/workflows/publish-mcp.yml` as the last release job: once the new version is
live on PyPI (it polls the same `pypi.org/pypi/<name>/<version>/json` endpoint the
registry's validator reads), it authenticates with **GitHub Actions OIDC** — no secret,
because the `io.github.AliIbrahim996/*` namespace is granted to workflows in this owner's
repos — and runs `mcp-publisher publish`. Nothing to do per release.

Because the registry mirrors the version, `server.json`'s `version` and its
`packages[0].version` are bumped with each release; the pre-tag guard
(`tests/test_release_manifests.py`, also run in CI) fails the release if `server.json`,
`.claude-plugin/plugin.json` and `sbvf.__version__` disagree or the README loses the
`mcp-name:` marker.

If a release's registry step fails after PyPI already published (a transient outage,
say), re-run it on its own — **Actions → Publish to MCP Registry → Run workflow** — it
does not need the whole release to re-run. Manual fallback, from the repo root:

```
# Windows: download mcp-publisher.exe from github.com/modelcontextprotocol/registry/releases
# macOS:   brew install mcp-publisher
mcp-publisher login github          # device-flow auth; namespace must be io.github.AliIbrahim996/*
mcp-publisher validate              # checks server.json (name pattern, description <= 100 chars)
mcp-publisher publish               # sends server.json to the registry
```

> Third-party directories such as **mcprush.com** mirror the public registry/GitHub on
> their own schedule; there is nothing to publish to them directly.

---

## 3. Anthropic connector directory — needs a hosted server

The directory at `claude.ai/directory` lists **remote** MCP servers: a public
`https://` endpoint, submitted via the developer portal (`claude.ai/directory/manage`
→ MCP connector). A local/stdio server **cannot** be submitted on its own — the docs
say to ship it as a plugin instead (see §1).

To qualify here you would need to:
- Host the HTTP transport (`sbvf.mcp_server --http`) on a public HTTPS endpoint —
  this is new infrastructure and cost.
- Add real **authentication** (OAuth); the current HTTP server is unauthenticated and
  loopback-only by design.
- Meet Anthropic's security review; the tool `title` + `readOnlyHint` annotations are
  already in place, which the review expects.
- Exercise every tool through the **MCP Inspector** and as a custom connector in
  Claude before submitting.

This is a business/infra decision (who hosts it, auth, SLA), not a code change —
hold until there's a reason to run a hosted service.

---

## 4. MCPB desktop bundle — optional one-click install

Directory **listing** of MCPB extensions is deprecated, but a `.mcpb` bundle still
gives Claude Desktop users a double-click install. It is a zip of the server plus a
`manifest.json`. Build one with the `mcpb` tool
(`github.com/modelcontextprotocol/mcpb`) if direct Desktop distribution is wanted;
otherwise the plugin (§1) and registry (§2) cover Claude.

---

## 5. OpenAI / ChatGPT

There is no plugin store to submit to (the old ChatGPT plugin store was retired).
Two routes, both **remote/hosted** like §3:
- **MCP connector** — ChatGPT (developer mode / connectors) can talk to a hosted MCP
  server, the same endpoint §3 would stand up.
- **Custom GPT Action** — expose an OpenAPI endpoint a GPT calls. That is a different
  surface from MCP and a separate build.

Both need a hosted, authenticated service, so they share §3's prerequisite.
