---
name: release
description: Prepares a versioned release of sbvf from main. Proposes the next version, drafts the CHANGELOG.md section and bumps __version__ on a release/X.Y.Z branch cut from main, and opens the one "Release X.Y.Z" pull request into main. On merge, the release-on-merge workflow creates the X.Y.Z tag and the GitHub Release whose notes are that changelog section. Use only when the user types /release.
disable-model-invocation: true
---

# Release

A release is one pull request into `main` from `release/X.Y.Z`: a branch cut from
`origin/main` whose commit moves the accumulated `## [Unreleased]` entries into a new
`## [X.Y.Z]` section of `CHANGELOG.md` and bumps `__version__` in `sbvf/__init__.py`. Its
title is exactly `Release X.Y.Z`.

Tagging and publishing are automated (`.github/workflows/release-on-merge.yml`): when the
PR merges, `main`'s `__version__` is a value with no tag yet, so the workflow creates the
`X.Y.Z` tag at the merge commit, a GitHub Release whose notes are the `## [X.Y.Z]`
CHANGELOG section, publishes the sdist/wheel to PyPI (Trusted Publishing), and then
publishes `server.json` to the MCP Registry (`publish-mcp.yml`, after the version is live
on PyPI). `.github/workflows/release.yml` (tag-push trigger) is the manual fallback for a
tag pushed by hand (notes only — PyPI and the registry stay manual there). An ordinary
merge never bumps `__version__`, so the workflow is a no-op on it — the version bump is
what makes a merge a release.

Arguments, all optional: a version (`/release 1.1.0`), or `publish` to run only the
after-merge confirmation stage.

## Rules

- The user decides the version: propose one with its reason, and use theirs if they give
  another. Follow Semantic Versioning (table below).
- `CHANGELOG.md` is written by hand for people who use SBVF. Draft from the running
  `## [Unreleased]` section and the merged PRs since the last tag; never paste raw command
  output in unread.
- Ask before every outward step: pushing the `release/X.Y.Z` branch, opening the PR,
  tagging by hand. The owner merges the PR — that merge is their yes for the tag.
- Never move or delete a pushed tag, and never push to `main` directly.
- No AI attribution anywhere — not in commits, PR text, tag messages or the changelog
  (no `Co-Authored-By`, no "Generated with" lines).
- Use the `gh` CLI for GitHub; keep any token out of the output.

## Versioning

Standard SemVer, judged by what a user of SBVF must do:

| Change since the last release | Bump |
|---|---|
| **Breaking** — a user must change something: a removed or renamed CLI flag or `sbvf-*` command, a removed or changed field in the SARIF/JSON output or the dashboard HTTP API, a new required input on the review Action, a removed or renamed public function or a changed signature | MAJOR (`2.0.0`) |
| **New, backwards-compatible capability**: a new detection, rule, flag or command, or an addition to the output that keeps the existing shape | MINOR (`1.1.0`) |
| **Backwards-compatible fixes and internals only**: bug fixes, refactors, docs, tooling | PATCH (`1.0.1`) |

A MAJOR bump is disruptive, so confirm it with the owner before proposing it.

## Workflow

```
Release progress:
- [ ] 1. Check the starting point
- [ ] 2. Collect the changes
- [ ] 3. Look for contract changes
- [ ] 4. Propose the version
- [ ] 5. Prepare the release branch
- [ ] 6. Open the release pull request into main
- [ ] 7. Confirm the tag and release after the merge
```

### 1. Check the starting point

```bash
git fetch origin --tags --prune
git describe --tags --abbrev=0 --match '[0-9]*.[0-9]*.[0-9]*' origin/main 2>/dev/null || echo "no tag yet"
gh pr list --repo AliIbrahim996/sbvf --state open --search "Release in:title"
```

The last release is the newest tag. Stop if a `Release X.Y.Z` PR into `main` is already
open; reuse it instead of opening a second.

### 2. Collect the changes

The `## [Unreleased]` section of `CHANGELOG.md` is the running draft — every feature PR
adds its line there, so it should already hold most of the release. Cross-check it against
what actually merged since the last tag, and add anything missing:

```bash
git log <LAST_TAG>..origin/main --merges --format='%s' --grep='Merge pull request'
```

Describe each change for a user of SBVF (what it does for them), not how it was built.

### 3. Look for contract changes

Read the diff of the public surface since the last tag and flag anything a caller must
react to — a removed/renamed CLI flag, a changed SARIF/JSON output field, a new required
Action input, a removed/renamed public function:

```bash
git diff --stat <LAST_TAG>..origin/main -- \
  sbvf/scan_code.py sbvf/scan_repo.py sbvf/sast/sarif.py sbvf/review_bot.py \
  action.yml ui/server.py README.md
```

### 4. Propose the version

Give the user the proposed version, the change that decided it (per the table), and the
breaking changes found or "none found". Wait for a yes or another version.

### 5. Prepare the release branch

In a new sibling worktree cut from `main` (keeps the user's checkout untouched):

```bash
git worktree add -b "release/$VERSION" "../sbvf-release-$VERSION" origin/main
cd "../sbvf-release-$VERSION"
```

Then, in `CHANGELOG.md`, move the `## [Unreleased]` entries into a new dated section and
leave a fresh empty `## [Unreleased]`; update the links at the bottom. From the second
tag on, point the version link at a compare range:

```markdown
## [Unreleased]

## [1.1.0] - 2026-12-13

### Added
- Time-based (blind) SQL injection in strict live confirmation.

[Unreleased]: https://github.com/AliIbrahim996/sbvf/compare/1.1.0...HEAD
[1.1.0]: https://github.com/AliIbrahim996/sbvf/compare/1.0.0...1.1.0
```

Sections, in order and only when they have entries: Breaking, Added, Changed, Deprecated,
Removed, Fixed, Security. One line per change, for the people who use SBVF; every Breaking
line says what the user must do. Leave out tests, CI and internal-only tooling.

Bump the version to `X.Y.Z` in EVERY place it is pinned — `tests/test_release_manifests.py`
fails CI (and gates the release before tagging) on any drift from `__version__`:
- `sbvf/__init__.py` `__version__` (`pyproject.toml` reads it, so the package version follows)
- `.claude-plugin/plugin.json` `version`
- `server.json` `version` AND `packages[0].version` (both fields)

Show the `## [X.Y.Z]` section to the user, then commit the changelog and all version files
alone as `Release X.Y.Z`.

### 6. Open the release pull request into main

After a yes, push `release/$VERSION` and open the PR with the `gh` CLI: base `main`, head
`release/$VERSION`, title exactly `Release X.Y.Z`, body the changelog section plus any
breaking changes and what each caller must do. Write the body to a file and pass
`--body-file` (a body with backticks or `$()` must never be inlined). Read the PR back. The
owner merges it.

### 7. Confirm the tag and release after the merge

On merge, `release-on-merge.yml` tags `X.Y.Z` at the merge commit and publishes the GitHub
Release from the `## [X.Y.Z]` section. Confirm it:

```bash
git fetch origin --tags --prune
git rev-parse --verify --quiet "$VERSION^{commit}" || echo "no tag yet"
gh release view "$VERSION" --repo AliIbrahim996/sbvf --json tagName,name,url
```

Report the tag, the release URL, and the workflow run
(`gh run list --repo AliIbrahim996/sbvf --workflow "Release on merge"`). If no tag
appeared:

- The `Release on merge` run is still going, or it failed — read its log.
- "no `## [X.Y.Z]` section" in the log: the CHANGELOG section and `__version__` disagree.
  Fix on `main` through a normal PR, then the next push re-runs the job.
- The run never started: the merge did not change `__version__` (so it was not a release
  commit). Check the merge actually carried the version bump.

Only if the workflow cannot tag, and after a yes, tag by hand (this triggers the
`release.yml` fallback, which publishes the notes):

```bash
git tag "$VERSION" <release merge commit>
git push origin "$VERSION"
```

## Hotfix

Same shape: cut `release/X.Y.Z` from `origin/main`, add the fix (and its CHANGELOG line
under a new `## [X.Y.Z]`), bump `__version__`, open the `Release X.Y.Z` PR, and merge — the
tag and release follow automatically.
