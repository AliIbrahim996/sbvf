# Changelog

All notable changes to SBVF are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

How releases are cut is described in [Releasing](README.md#releasing).

## [Unreleased]

### Added

- **Third-party ("vendored") findings are grouped, not buried.** A scan now
  classifies which finding files are bundled third-party libraries — by evidence,
  never by share of findings: a strong path segment (`third_party/`,
  `bower_components/`, Yii `protected/extensions/<pkg>/`, …), or a corroborated
  one (`vendor/`, `lib/`, `plugins/`, … only with a `LICENSE`/`VERSION`/manifest in
  the package or a library banner in one of its files), or a lone file carrying a
  library banner (name + version on a short line near the top with a licence hint).
  A live-confirmed (`proven`) finding is never grouped. The map rides on the result
  as `vendored_files` and is persisted (a new scan-level `vendored` column). Every
  consumer orders **proven → first-party → third-party** and reorders *before* any
  truncation, so library noise never pushes a real first-party issue out of a capped
  list: the CLI end-summary gains a third-party block, the HTML report a "Scope"
  column + note, the CSV `scope`/`vendored_reason` columns, and the MCP summary and
  the MR/PR review bot's inline-comment budget both favour first-party findings. The
  dashboard (scan + history pages) moves third-party findings below the first-party
  ones into a labelled, collapsible group, and the exported PDF lists them last under
  a third-party heading (not collapsible); in both, each card/entry keeps its place
  otherwise and carries a "Third-party" label with the reason.
  Totals, severities, exit codes, `--fail-on`, fingerprints, baseline and SARIF are
  unchanged — nothing is hidden, third-party findings are only moved and labelled.

### Fixed

- **The branch picker no longer downloads every branch.** Scanning a repository
  URL with branch selection used to clone the shallow tip of *every* branch
  (`git clone --no-single-branch`) just to list them — on a repo with hundreds of
  branches that meant hundreds of MB and a minute or more before the picker even
  appeared. The dashboard now lists branches with `git ls-remote` (which downloads
  only the ref list, not any commits), then shallow-clones **only the chosen
  branch** (`--single-branch --branch`). A named `branch=` is validated against the
  real branch list first (so a typo gives "branch not found" instead of a
  misleading "is the repository public?", and a tag can't be cloned as a branch).
  The new `ls-remote` step honours the same disconnect handling as the scan itself,
  so closing the tab while branches are being listed or while the picker is open
  frees the concurrency slot within ~5s. Also fixes a latent POSIX bug in the clone
  size-cap watcher, which could signal the scanner's *own* process group when a
  command-line clone exceeded the limit.
- **An abandoned dashboard scan now frees its slot within ~5s (and a Cancel
  button).** Scanning through the Next.js proxy (`:3000`), closing the tab left
  the scan running to completion and holding one of the limited concurrency slots —
  it worked only when the browser hit the API directly (`:8080`). The proxy route
  (`frontend/app/api/[...path]/route.ts`) now passes `signal: req.signal` on the
  upstream GET/POST, so a client disconnect aborts the upstream request and closes
  the backend socket. The backend (`ui/server.py`) adds a per-scan watcher that
  peeks the client socket and stops the scan within ~0.5s of a disconnect **even in
  a silent phase** — a clone (killed via a new optional `abort` event on
  `clone_repo`) or the branch-selection prompt — instead of only noticing on its
  next write; its slot frees in the stream's `finally`. The scan page gains a
  **Cancel** button (shown while a scan runs) that closes the stream and clears any
  open branch prompt. The CLI clone path is unchanged (`abort` defaults to `None`).
- **MCP server reads the scan subprocess as UTF-8.** The companion to the
  `scan_code` fix below: the MCP server captures the child scan's stdout with
  `subprocess.run(text=True)`, which on a default Windows console decoded the
  child's (UTF-8) output as cp1252 and crashed the reader thread on a CJK/Cyrillic
  path. The call now decodes as UTF-8 (`errors="replace"`), so `scan_path` on a
  non-ASCII path completes end to end.
- **`scan_code` no longer crashes on non-ASCII output under a legacy console.**
  The progress/finding lines are printed to stdout; when stdout is a pipe (the MCP
  server shells out to `scan_code … --json` and captures it) Python falls back to the
  locale encoding — cp1252 on a default Windows install — and a scanned path or
  finding containing characters it can't represent (CJK, Cyrillic, …) raised
  `UnicodeEncodeError` and aborted the whole scan. `scan_code` now reconfigures
  stdout/stderr to UTF-8 (`errors="replace"`) on start, so a scan runs to completion
  regardless of the console encoding.
- **Documentation files are no longer misread as pip manifests.** A file whose name
  merely ends in `requirements.txt` (e.g. Yii's `docs/blog/.../start.requirements.txt`,
  a prose "Requirements Analysis" document) was parsed as a `requirements.txt` manifest,
  so every sentence became a bogus `unpinned_dependency` finding — and the opt-in
  slopsquat check could look those prose words up as package names. A shared
  content test (`supply_chain.looks_like_requirements`, also used by the `--osv` and
  `--slopsquat` passes) now recognises a real manifest by its lines rather than its
  filename: a file is skipped when non-requirement ("prose") lines outnumber
  well-formed requirements, and individual prose lines are never flagged. Real
  manifests — including hash-locked (`pkg==x --hash=...`) and options-only files
  carrying an insecure `--index-url` — are unaffected. On a Yii checkout this removes
  ~188 false positives (285 → 97 findings) with no loss of genuine ones.

## [1.23.0] - 2026-12-30

### Added

- **Automated MCP Registry publishing on each release.** After a release is published
  to PyPI, CI now publishes `server.json` to the official MCP Registry
  (`registry.modelcontextprotocol.io`) via a new reusable workflow — authenticated with
  GitHub Actions OIDC (no secret), after waiting for the new version to be live on PyPI.
  A pre-tag guard fails the release if the `server.json`, `.claude-plugin/plugin.json`
  and `__version__` versions disagree or the README's `mcp-name:` ownership marker is
  missing. Added the mcprush.com MCP-server badge to the README.
- **Distribution prep for the public directories.** The MCP tools now carry
  `readOnlyHint` annotations and titles (a listing requirement); a ready
  `server.json` (valid against the MCP registry 2025-12-11 schema) and the PyPI
  `mcp-name:` ownership marker are in place for the official MCP registry; and
  `PUBLISHING.md` documents every channel (Claude Code plugin, MCP registry, the
  remote-only connector directory, MCPB bundles, OpenAI/ChatGPT) with what is ready
  and what each needs. A test keeps `server.json`'s version in sync with the package.
- **PyPI distribution name is `provenra`** (the import package stays `sbvf`). A new
  `provenra` console script runs the MCP server, so `uvx provenra` launches it —
  the convention the registry's `uvx` runtime hint expects. `server.json`'s
  `identifier` points at `provenra`.
- **Yii 1 SQL-injection coverage (PHP depth).** The analyzer now recognises Yii 1
  request sources — `Yii::app()->request->getParam()` / `getQuery()` / `getPost()`,
  also through `->getRequest()` — with the parameter and method recovered for live
  confirmation (a bare `->getParam(` is not treated as a source). New SQL sinks:
  a tainted, dynamically-built string in a `CDbCriteria` raw-SQL property
  (`condition`/`order`/`group`/`having`/`join`/`select`), `addCondition()`, or the
  `new CDbCriteria(array('condition' => …))` constructor; and an ActiveRecord finder
  on an AR model receiver (`Model::model()->findAll("n=" . $input)`, a tainted
  array condition, or a pre-built condition variable; the `*BySql` finders are raw
  SQL). Taint now flows through `foreach ($input as $v)` to the loop variable. Bound
  forms stay clean — a parameterised condition with a `params` array, `compare()`,
  `findByPk()`, an in-memory `collect($x)->find()`, a non-model `$repo->find()`, and
  `foreach (array_map('intval', …) as $i)` are not flagged.
- **Path traversal and open redirect for PHP.** The analyzer now reports request-
  controlled filesystem paths into `file_get_contents`/`file_put_contents`/`fopen`/
  `readfile`/`unlink`/`copy`/`rename`/`move_uploaded_file` and friends as path
  traversal (CWE-22), and `header('Location: ' . <request>)` as an open redirect
  (CWE-601) — both already emitted for JavaScript and Python, now at parity for PHP,
  with the finding reaching a tainted path through a same-file helper. Request taint
  flows through a one-hop variable and a variable's reassignments. Safe twins stay
  clean: a fixed on-site redirect prefix (`view.php?id=…`) or a constant host before
  the taint; `urlencode()`; a `$_SERVER` self-link ("go back") redirect; reading the
  request body with `file_get_contents('php://input')`; a URL fetch (`http(s)://` /
  `ftp://`); an upload temp path (`$_FILES[…]['tmp_name']`) or an upload-derived
  name alone; a constant-table lookup keyed by user input; and a `realpath()` result
  checked against a base directory. A path mixing an excluded source with a real
  request source (`$_FILES` name plus `$_GET`) still fires.

### Fixed

- **Fewer false positives on Yii code.** `CHtml::encode()`, `CHtml::hiddenField()`
  and `CActiveForm::validate()` are now recognised as output-safe, so echoing their
  result is no longer reported as XSS; and the `include`/`require` sink no longer
  matches the bare word inside a string literal (e.g. the word "include" in a log
  message), which was reported as a high-severity file inclusion.
- **Per-function taint scoping (PHP).** A local variable tainted in one function no
  longer leaks into a sibling function, so a tainted `$id` in one controller action
  stops producing a false positive on a clean `$id` in another. Each function body
  is its own taint scope (closures and `fn` stay with the enclosing scope); only
  variables declared `global` cross between a function and the file scope. Calls
  through `$this->`, `self::` and `static::` to a same-file method now resolve to
  that method's summary, so a sink reached through such a wrapper is still found.

### Security

- **Signed, automated PyPI releases.** Releases now publish to PyPI from CI via
  Trusted Publishing (OIDC, no stored token) with [PEP 740](https://peps.python.org/pep-0740/)
  attestations, and the sdist/wheel attached to each GitHub Release carry build-provenance
  attestations verifiable with `gh attestation verify <file> --repo AliIbrahim996/sbvf`.

## [1.22.0] - 2026-12-28

### Added

- **MCP server and Claude Code plugin.** A new `sbvf/mcp_server.py` exposes the static
  engine over the Model Context Protocol, so an MCP client (Claude Code, Claude Desktop,
  Cursor, the MCP Inspector) can scan code on request. It is hand-rolled JSON-RPC with
  **no third-party dependencies** (the core stays standard-library only), with two
  transports — **stdio** and **stateless-JSON HTTP** — speaking the 2025 MCP protocol
  line (`initialize` → `tools/list` → `tools/call`), echoing the client's
  `protocolVersion` when supported. Three tools: `scan_path`, `scan_snippet` and
  `check_dependencies`; each runs a `scan_code --json` subprocess (full CLI parity, no
  engine changes; success judged by the report, not the exit code). HTTP binds loopback
  and validates `Origin`/`Host` against DNS-rebinding, and a host→mount path translation
  confines scans to the workspace. The repository is also a **Claude Code plugin**
  (`.claude-plugin/plugin.json` + `marketplace.json`) that registers the server and a
  `provenra:scan` skill, installable from the repo as a plugin marketplace. A
  `docker compose up mcp` service serves the endpoint on `127.0.0.1:8765` with the
  user's project mounted read-only. New `sbvf-mcp` entry point; `tests/test_mcp.py`
  (JSON-RPC core, version negotiation, path confinement, Origin guard, manifest
  version-sync) wired into CI. Findings stay static (`likely`/`possible`) and are never
  reported as confirmed.
- **Docs page on the site** (`/docs/`) covering MCP setup (plugin, Docker, stdio) and CI
  integration recipes (a CLI `--fail-on` gate, the GitHub PR-review Action, SARIF code
  scanning, GitLab SAST, and baselines), with a Docs link in the site nav.

## [1.21.0] - 2026-12-28

### Added

- **Bandit and njsscan added to the scanner-comparison benchmark.**
  `benchmarks/semgrep_compare.py` grew from SBVF-vs-Semgrep to an adapter-per-tool
  harness also covering **Bandit** (Python) and **njsscan** (JavaScript), each pinned
  by Docker image digest and scored by the same `match()` over the same clone as SBVF.
  A single-language tool is scored only on apps in its language (`n/a`, never a miss;
  njsscan does not scan `.ts`, so Juice Shop is `n/a`), and each tool is compared with
  SBVF on the same app subset so the recalls share a denominator. One CWE→class map for
  every tool, plus a declared Bandit `exec`/`eval` (B102/B307) override; one shared
  file-scope post-filter mirroring the engine's own selection, applied to every tool
  including SBVF; and one ground-truth alias, declared before the run — on DVNA only,
  the `node-serialize` RCE (CWE-502) also satisfies the documented `code_injection`,
  applied to every tool. DVNA and DSVW are now pinned to full SHAs. On the committed
  snapshot (`benchmarks/thirdparty-results.md`): SBVF 14/17 vs Semgrep 10/17 over four
  apps; 6/6 vs Bandit 4/6 on DSVW; 5/5 vs njsscan 3/5 on DVNA. 14 offline normalizer
  unit tests (`tests/test_scanner_compare.py`), wired into CI; no change to the engine
  or the default scan.

## [1.20.0] - 2026-12-27

### Added

- **LangChain coverage for the OWASP-LLM taint rules** (Python). In a file that
  imports `langchain` or a `langchain_*` package, the prompt-injection (LLM01),
  secret-in-prompt (LLM02) and improper-output-handling (LLM05) detections now
  understand LangChain. A chat model is an allowlist of constructors (`ChatOpenAI`,
  `ChatAnthropic`, `init_chat_model`, …) — deliberately NOT a `Chat*` prefix, so
  `ChatPromptTemplate` is never treated as a model — and a model-bearing value
  propagates through wrapper methods (`.bind_tools`, `.with_structured_output`,
  `.bind`, …) and a `prompt | model | parser` pipe; a variable or `self.<attr>` is
  tracked only when every binding of it qualifies. LLM01/02 fire on an instruction
  slot — a `SystemMessage(...)`, a `("system", X)` tuple, or a `{"role": "system"}`
  dict in a `from_messages` / `.invoke` list — while a user-role message and a plain
  string passed to `.invoke()` (which LangChain sends as a human message) are not
  flagged. LLM05 treats a model `.invoke()` / `.ainvoke()` result's `.content` as an
  untrusted source; `usage_metadata` and `response_metadata` are metadata and do not
  taint. No change to the default scan for files that do not import LangChain or
  another supported LLM SDK. Follow-ups: LangChain JS, a `.stream(...)` source, and a
  constant system template filled at `.invoke` time.

## [1.19.0] - 2026-12-27

### Added

- **litellm coverage for the OWASP-LLM taint rules** (Python). The prompt-injection
  (LLM01), secret-in-prompt (LLM02) and improper-output-handling (LLM05) detections
  now recognise `litellm` calls, which use the OpenAI format. litellm is resolved
  only through its actual imports — `litellm.completion` / `acompletion` /
  `text_completion` (and `atext_completion`), `import litellm as x`,
  `from litellm import completion` — never by bare name, and a local function that
  shadows the imported name is not matched. The `messages` positional argument of
  `completion(model, messages)` and the `prompt` of `text_completion(model, prompt)`
  are handled, and the OpenAI-shaped output (`resp.choices[0].message.content`) feeds
  LLM05. The LLM-call predicate is now node-based and per-SDK gated, so adding litellm
  does not widen the openai/anthropic `.create` match (a Twilio `messages.create` in a
  litellm-only file is still not an LLM call). Subscript response-metadata access
  (`resp["usage"]`, `resp["...tokens"]`, `resp["finish_reason"]`,
  `resp["system_fingerprint"]`) does not taint, while parsed model JSON such as
  `json.loads(out)["id"]` stays model text. No change to the default scan for files
  that do not import a supported LLM SDK. LangChain remains a follow-up; a
  `.stream(...)` source is not yet recognised.

## [1.18.0] - 2026-12-27

### Added

- **OWASP LLM05:2025 — Improper Output Handling** (`llm_improper_output_handling`,
  CWE-1426), a new default-scan detection for **Python** apps that import `openai` /
  `anthropic`. A second taint pass treats the model's **output**
  (`resp.choices[0].message.content`, `resp.content[0].text`, a helper that returns
  it, `await` forms) as an untrusted source and reuses the existing sinks and
  sanitizers, so model output flowing into SQL, a shell / `os.system`, `eval` /
  `exec`, a template (SSTI), rendered HTML, SSRF or a file path is reported — even
  when the prompt is a constant (no request input). Rated **possible** (model output
  is not a reproducibly attacker-controlled request parameter; never dynamically
  confirmed). Response **metadata** (`usage` / `id` / `model` / `finish_reason` /
  token counts) does not taint; a parameterized query, `int(...)`, an escaping
  template or a re-prompt stays clean; and a request-tainted flow already reported in
  pass 1 keeps its native class (e.g. `sqli`) and is not duplicated. Surfaced in
  SARIF as `external/owasp-llm/llm05`. Single-file and Python-only for now (JS/TS,
  cross-file flows, LangChain and litellm are a follow-up). No change to the default
  scan for files that do not import a supported LLM SDK.

## [1.17.0] - 2026-12-27

### Added

- **`pyproject.toml` support for the slopsquat check** (`--slopsquat`). Declared
  PyPI names are now read from PEP 621 `[project].dependencies` and
  `optional-dependencies`, `[build-system].requires`, and PEP 735
  `[dependency-groups]` (skipping `{include-group = …}`); Poetry's non-PEP-621
  `[tool.poetry.dependencies]` tables are not parsed. A name that resolves
  **locally** — the project's own name (self-referential extras / monorepo
  siblings), a `[tool.uv.sources]` entry, or a `[tool.poetry.dependencies]` pinned
  to a `path` / `git` / `url` / `source` — is skipped, never queried. `uv.lock`
  `[[package]]` names join the other lockfiles as already-resolved, and a name
  repeated across a monorepo's manifests is queried only once.
- **Ecosystem-wide private-index detection for PyPI.** A non-public uv
  (`[[tool.uv.index]]` / `index-url` / `extra-index-url` / `find-links`, in
  `pyproject.toml` or a `uv.toml`), Poetry (`[[tool.poetry.source]]`) or PDM
  (`[[tool.pdm.source]]`) index, the `UV_DEFAULT_INDEX` / `UV_INDEX` /
  `UV_INDEX_URL` / `UV_EXTRA_INDEX_URL` / `UV_FIND_LINKS` env vars, **and** a private
  `--index-url` in any `requirements` file (previously skipped only that one
  file's names) now make the whole PyPI ecosystem private, so no PyPI name is
  queried. An index marked uv `explicit` / Poetry `priority = "explicit"`, and a
  Poetry source named `PyPI` with no URL, stay public. Private-index hosts are
  matched by exact hostname (so `mypypi.org` is not mistaken for `pypi.org`). No
  change to the default scan.

## [1.16.0] - 2026-12-27

### Added

- **Dependency advisories + AI-risk profile panels on the legacy `ui/index.html`
  dashboard**, bringing it to parity with the `frontend/` dashboard. The checkout
  page's SAST view gains OSV / slopsquat / Maven (resolve, transitive) scan toggles
  (with the same implication logic as the Next.js page), a **Dependency advisories**
  panel (grouped by package, worst-severity-first, GHSA/CVE links, "Fixed in" and
  reachability chips, built safely from untrusted OSV text), and an **AI-risk
  profile** panel. The AI-risk tiers are computed server-side from the authoritative
  Python catalog (`ai_risk_profile`) and sent with the scan result, so the legacy
  page can never drift from `scan_code --ai-profile`. No change to the default scan.

## [1.15.0] - 2026-12-27

### Added

- **Composer / Packagist support for the slopsquat check** (`--slopsquat`, and the
  dashboard toggle). Declared PHP dependencies in `composer.json` (`require` /
  `require-dev`) are now checked against Packagist alongside npm/PyPI:
  `hallucinated_dependency` for a name that 404s on Packagist, and
  `suspicious_dependency` for a recently-published name one typo from a popular
  package (new `data/popular_packagist.txt`). Platform requirements (`php`, `ext-*`,
  …) are skipped; a `composer.json` with a custom `repositories` source (or
  `packagist.org` disabled) skips the whole ecosystem, mirroring the private-index
  guard for pip/npm; names already pinned in `composer.lock` are not re-queried.
  Only the bare `vendor/package` name is sent to `repo.packagist.org`. New offline
  `tests/test_slopsquat.py` cases (extractor, live-registry 404/exists, scan).

## [1.14.0] - 2026-12-27

### Added

- **OWASP-LLM taint rules for JavaScript / TypeScript.** `llm_prompt_injection`
  (LLM01) and `llm_sensitive_info_in_prompt` (LLM02), previously Python-only, now
  also fire in JS/TS files that import a known LLM SDK — `openai`,
  `@anthropic-ai/sdk`, or the Vercel AI SDK (`ai`). Request taint reaching an
  instruction slot (`system` / `instructions`, a `role: system`/`developer`
  message, or the OpenAI legacy role-less `prompt`) is flagged; a normal `user`
  message is not — including the **Vercel AI `prompt` argument**, which the SDK
  sends as a user message (confirmed against the SDK docs). Roles that can't be
  read statically (a `messages` variable/shorthand) are never treated as
  instructions. The secret check matches an inline secret literal in a prompt slot;
  the client-constructor `apiKey` is not flagged. Runs in the default scan, gated on
  the SDK import so an ordinary `.create()` (e.g. Twilio) is never mistaken for an
  LLM call; sources are the Express/NestJS inputs the engine already tracks, so
  default output for non-LLM files is byte-identical. New `tests/test_llm_taint.py`
  JS cases; the site demo's JS sample now shows a prompt-injection finding.

## [1.13.0] - 2026-12-27

### Added

- **Dashboard toggles for Maven version resolution** on the web **Scan** page:
  *Resolve Maven versions (BOM/parent)* and *…including transitive dependencies
  (tree walk)*, matching the `--maven-resolve` / `--maven-transitive` CLI flags.
  Either implies the OSV lookup they feed, and the transitive option implies
  resolution; the scan step log reports the resolved count and the pinned/mediated
  transitive split. Server wires the flags through `scan_lockfiles`; new
  `tests/test_ui_server.py` cases cover the implication rules and forwarding.

## [1.12.0] - 2026-12-27

### Added

- **Nearest-wins mediation for Maven transitive dependencies** (`--maven-transitive`):
  transitive dependencies whose version is **not** pinned by the root BOM are now
  resolved by Maven's dependency mediation (nearest definition wins; first-declared
  breaks ties), so plain-library projects with no BOM get transitive coverage too — not
  only Spring-Boot-BOM projects. Version selection uses a single scope-agnostic
  breadth-first pass (first visit = nearest; only the winner's POM is traversed, matching
  Maven's pruning), and a node's own effective `dependencyManagement` now fills in the
  versions of its version-less children. A mediated version is trusted only when it can't
  have been beaten by an unresolved part of the tree (its depth must not exceed the
  shallowest truncation depth) and never in the ambiguous cross-scope version-conflict
  case (Maven's docs leave it unspecified); such versions are counted unresolved, never
  guessed — the "never mis-version into a false CVE" guarantee is preserved. `dev`/`via`
  are computed from production reachability over the traversed edges, so an artifact
  reachable from any production path is attributed to a production dependency even when
  its nearest occurrence is on a test path. `report['maven']` now reports `pinned` and
  `mediated` counts separately. Verified on a BOM-less graph (httpclient + commons-text):
  the mediated httpcore / commons-codec / commons-logging / commons-lang3 versions match
  the published POMs exactly; `spring-petclinic` output is unchanged (100 transitives,
  all root-pinned). New offline mediation tests in `tests/test_maven.py`.

## [1.11.0] - 2026-12-27

### Added

- **Maven transitive dependency resolution** (`scan_code --maven-transitive`, opt-in,
  used with `--osv`): walks the Maven dependency **tree** and reports reachable
  transitive dependencies (`tomcat-embed-core`, `jackson-databind`, `snakeyaml`,
  `logback`, `hibernate-core`, ... pulled in by a Spring Boot starter), where many CVEs
  live, so the known-CVE lookup can check them. Applies Maven scope propagation,
  `<optional>` suppression and `<exclusions>` (incl. the `*` wildcard; verified against
  Maven's dependency-mechanism guide). Conservative about versions: a transitive dep is
  emitted only when its version is pinned by the effective root `dependencyManagement`
  (incl. imported BOMs) — exact regardless of tree shape — so an incomplete tree only
  under-reports, never mis-versions; non-root-pinned transitives are counted unresolved,
  not guessed (nearest-wins mediation is not relied on). Sets `report['maven']['truncated']`
  on any failed fetch or depth/budget cap. Never fetches coordinates under the project's
  own groupId (internal-coordinate leak guard), on top of the existing private-registry
  guard. Each transitive finding records `osv.via` (the direct dependency that pulls it
  in) and points at that dependency's line. Adds a defaulted `Dep.via` field; default and
  `--osv`/`--maven-resolve` output stay byte-identical. On `spring-petclinic` this raises
  coverage from 23 direct dependencies to 123 (100 root-BOM-pinned transitives), with
  versions spot-checked against the published `spring-boot-dependencies` BOM. New offline
  tests in `tests/test_maven.py`.

## [1.10.0] - 2026-12-27

### Added

- **Maven managed-version resolution** (`scan_code --maven-resolve`, opt-in, used
  with `--osv`): fills in versions for **direct** Maven dependencies declared without
  one — managed by a parent POM or an imported BOM, as in Spring Boot starters — so
  the known-CVE lookup can check them. Resolves the parent chain and imported BOMs
  with correct Maven semantics (child properties override the parent; an imported BOM
  resolves in its own context; first declaration wins), using repo-local parents
  without a fetch and otherwise fetching the POM from Maven Central (only
  `{group, artifact, version}` leaves the host). Skips and counts anything uncertain
  (unresolved property, version range, failed fetch) rather than guessing; makes no
  external fetch when a private `<repositories>` or `~/.m2/settings.xml` mirror is
  configured. Fetched POMs get the same XXE refusal + size cap as the pom.xml parser,
  plus depth/cycle caps. Transitive dependencies remain out of scope. On
  `spring-petclinic` this raises coverage from 4 pinned dependencies to 23. New
  module `sbvf/sast/maven.py` with offline tests; `parse_pom` is unchanged, so the
  default scan and `--osv` output are byte-identical without the flag.

## [1.9.0] - 2026-12-27

### Added

- **AI-risk profile panel in the dashboard**: the `frontend/` dashboard now renders
  the AI-risk profile (the counterpart of `scan_code --ai-profile`) on the scan and
  history pages — findings whose class is AI-specific (hallucinated / typo-squatted
  dependencies) or study-cited as frequent in AI-generated code, grouped in two
  tiers, with the same "cannot attribute authorship / no percentages / empty is not
  proof" honesty as the CLI lens. A shared catalog (`frontend/lib/ai-risk-catalog.json`)
  mirrors the Python `AI_RISK_CLASSES`; a test keeps them from drifting.
- **Dependency-hallucination check in the dashboard** (`slopsquat` opt-in, mirroring
  `scan_code --slopsquat`): a new toggle folds hallucinated/typo-squatted dependency
  findings into the scan so the panel's AI-specific tier can populate. The AI-risk
  panel is not rendered by the legacy `ui/index.html`.

## [1.8.0] - 2026-12-27

### Added

- **AI-risk profile** (`scan_code --ai-profile`): a reporting lens over the
  findings a scan already produced (no new detection). It surfaces the findings
  whose class is **AI-specific** (hallucinated / typo-squatted dependencies) or
  one that peer-reviewed studies (Fu et al., ACM TOSEM 2025; Pearce et al., IEEE
  S&P 2022) report as **frequent in AI-generated code** — insecure randomness,
  code injection, XSS, command injection, path traversal, hard-coded credentials,
  insecure deserialization, weak crypto (MD5), SQL injection — grouped under those
  two headings. Unsourced guesses (TLS `verify=False`, permissive CORS,
  `DEBUG=True`) are excluded; LLM-app classes are out of scope. The output states
  that SBVF cannot attribute authorship and prints no percentages. Opt-in: the CLI
  text and the `--html` section appear only with the flag; the default scan,
  report and exit code are unchanged.

- **Java / Maven dependency scanning** (`--osv`): the known-CVE dependency scan
  now reads `gradle.lockfile` (pinned `group:artifact:version`) and `pom.xml`
  dependencies that carry a literal version (resolving `${properties}` and
  `${project.version}`), querying the OSV.dev **Maven** ecosystem. The pom parser
  is hardened against XXE (any `<!DOCTYPE`/`<!ENTITY` is refused, size-capped) and
  skips versions managed by a parent/BOM, ranges and `dependencyManagement` —
  Spring Boot starters that omit the version need a resolved dependency tree,
  which is a follow-up. The public advisory board gains a **Java** filter, and all
  ecosystem labels are now language-first (Python, JavaScript, PHP, Java).

### Changed

- **Advisory board ordering**: the public board now lists the most severe first
  (critical before high) and newest first within each, so the newest critical
  advisories are at the top. Each advisory's summary is now a link to its GitHub
  advisory page, a larger tap target than the GHSA id alone.

### Fixed

- **Mobile site navigation**: the header's section tabs (including **Try it** and
  **Advisories**) were hidden below 760px, which left the separate pages —
  notably the public advisory board — unreachable on phones. They now wrap onto
  their own horizontally-scrollable row on small screens instead of being hidden.

## [1.7.0] - 2026-12-27

### Added

- **Public advisory board on the Provenra site** (`site/advisories.html`): a
  browsable board of recent **high/critical** advisories for the ecosystems SBVF
  scans — **PyPI, npm, Packagist** — each with its GHSA/CVE ids, published date and
  whether a fix exists, filterable by ecosystem/severity and searchable. No scan
  needed. The data is a snapshot fetched from the GitHub Advisory Database **at
  deploy time** (`scripts/fetch_advisories.py`, run by `build-site.sh`), so the page
  only ever loads JSON from our own origin — it makes no external request at
  runtime. A committed `site/data/advisories.json` is the fallback served when the
  deploy-time fetch is skipped or unavailable. Linked from the site nav.

- **Per-scan dependency advisories in the dashboard**: the `frontend/` scanner and
  history pages now surface published CVEs affecting a project's pinned
  dependencies. Tick **Known-CVE dependency scan (OSV)** before a scan and the
  backend folds an [OSV.dev](https://osv.dev) lookup into the run (same engine as
  `scan_code --osv`; opt-in, only `{ecosystem, name, version}` is sent). A
  **Dependency advisories** panel groups advisories by package, orders them
  worst-severity first, and shows each advisory's GHSA/CVE ids, the version it is
  *fixed in*, and whether the package is actually imported. The scan-level OSV
  report and each advisory are persisted (new `osv` columns on `scans` and
  `findings`), so an opened history entry shows the same panel. A lookup failure is
  recorded distinctly and never masquerades as "no advisories". The lightweight
  `ui/index.html` page does not render this panel.

### Changed

- Dropped "academic use" / "research prototype" wording from the user-facing
  surfaces — the dashboard page footers, the generated PDF report footer, and the
  README intro and ethics note — in favour of neutral product framing. (Disclaimers
  inside the bundled intentionally-vulnerable testbed apps are unchanged.)

## [1.6.0] - 2026-12-27

### Added

- **OWASP LLM Top 10 detection (prompt injection + sensitive info in prompts)**:
  the Python taint engine now understands apps that call an LLM (OpenAI /
  Anthropic SDKs). It flags `llm_prompt_injection` (CWE-1427, OWASP **LLM01:2025**)
  when untrusted request input reaches an *instruction* slot of an LLM call — a
  `system=` / `instructions=` argument, a `role:system`/`developer` message, or a
  role-less `prompt=` — so normal user-role input is not flagged; and
  `llm_sensitive_info_in_prompt` (CWE-201, OWASP **LLM02:2025**) when a hard-coded
  secret literal flows into a prompt sent to the provider. LLM analysis runs only
  in files that import a supported SDK (so `.create()` never collides with ORM
  calls), and the client-constructor `api_key=` is not treated as a prompt leak.
  Surfaced as SARIF `external/owasp-llm/...` tags; mapped to the nearest web Top 10
  categories for the existing exports (Injection; Cryptographic Failures). This is
  default static analysis (no flag); scans of code with no LLM calls are unchanged.

## [1.5.0] - 2026-12-26

### Added

- **Slopsquat / hallucinated-dependency detection** (`--slopsquat`, opt-in
  network): checks a project's **declared** dependency names (`package.json`,
  `requirements*.txt`) against PyPI / npm and flags `hallucinated_dependency`
  (name returns 404 — nonexistent, the AI-"slopsquat" supply-chain risk; rated
  high) and `suspicious_dependency` (exists, first published within ~90 days, and
  one typo — including an adjacent swap — from a bundled popular-package name;
  rated medium). Both are CWE-1357, OWASP 2025 A03 (Software Supply Chain
  Failures) / 2021 A08. Only the bare normalized name leaves the host; scoped npm
  names, VCS/URL/file/workspace specs, and private-`--index-url` requirements are
  skipped, and lockfile-resolved names are not re-queried. A registry
  error/timeout is recorded as *unknown*, never reported as missing. Folded into
  the finding set like `--osv` so filters/baseline/diff and the exit gate treat
  it uniformly. The default (no-flag) scan is unchanged.
- Wheels now ship the runtime data files (`sbvf/sast/data/*.txt`,
  `sbvf/store/*.sql`) via `tool.setuptools.package-data`.
- **CSV and HTML export, plus OWASP Top 10 compliance mapping** (reviewer item
  7.9): `scan_code --csv FILE` writes one row per finding (with OWASP 2025/2021
  and CWE columns), and `--html FILE` writes a self-contained, offline HTML
  report (OWASP breakdown, findings ordered proven → likely → possible then by
  severity). The dashboard's scan page gains CSV and HTML download buttons next
  to the existing PDF export, served by
  `GET /api/scans/<id>/export?format=csv|html|json|sarif`. Every vulnerability
  class now carries an `owasp_2021` and `owasp_2025`
  category (assigned by CWE against the official Top 10 lists; 2025 is primary),
  surfaced in the exports and as SARIF `external/owasp/...` tags. The reports are
  built to be safe artifacts of a security tool: all scanned-code text is
  HTML-escaped under a strict CSP, no link is built from finding data, the
  dynamic-proof response excerpt is omitted, and CSV cells that could be read as
  spreadsheet formulas are neutralised. Presentation only — no severity, counts,
  exit-gate or default `--json`/DB output changes. New `sbvf/sast/report.py`.

## [1.4.0] - 2026-12-26

### Added

- **AI second-opinion detector** (opt-in `--ai-detect`; reviewer item 7.8): an LLM
  pass reads each source file and proposes vulnerabilities the per-file taint engine
  misses (unusual sinks, flows it doesn't model), then every candidate is
  **validated against the real file** — its verbatim line quote must match within ±3
  lines or it is dropped — so a hallucinated line never becomes a finding or reaches
  confirmation. New
  `sbvf/agents/detector.py` (hardened: source is wrapped in delimiters and declared
  *data, not instructions*) and `sbvf/aidetect.py` (anonymization, validation,
  engine-vs-AI merge keyed by `(file, class, line±2)`). Privacy: a detector sends
  whole files to the provider, so it is **off by default** (honours item 3.6's
  `SBVF_AI_SEND_CODE` promise) and runs only on the explicit opt-in. New
  `benchmarks/ai_detection.py` measures the AI delta on the labeled third-party apps
  (engine / AI-alone / union rows, precision scored via the apps' fixed files, scores
  reported with **and** without anonymization to expose training-data contamination,
  DVWA AI-only candidates oracle-confirmed); it refuses to emit a snapshot under the
  offline FakeProvider. CI tests the mechanism offline; the headline numbers come from
  a documented real-provider run.
- **OpenAPI / Postman import for the dynamic scan** (`python -m sbvf.apiscan`,
  reviewer item 7.7): point SBVF at an app's OpenAPI/Swagger or Postman spec and
  every importable injection point is confirmed against the *running* app with the
  strict oracle — no clone, no launch, so live confirmation now works on any stack,
  including ones where source-based route recovery is unsupported (Laravel, Yii, …).
  The spec's host is ignored (only paths are used, against `--base`); probing is
  tight and type-driven (string → XSS/SQLi, integer → SQLi, redirect-named params →
  open redirect, command-injection/SSTI on name hints or `--all-classes`); and
  not-yet-drivable inputs (JSON bodies, header/cookie params, booleans,
  PUT/PATCH/DELETE) are skipped with a reason, never silently dropped. New
  `sbvf/apispec.py` (stdlib-only parser) and `sbvf/apiscan.py` (CLI); the strict
  confirm path gained `confirm_endpoints()` for an explicit endpoint list.
- **Secret scanning in git history** (`--history[=N]`, opt-in; reviewer item 7.6):
  the ordinary scan only sees secrets in the files that exist now, but a secret that
  was committed and later deleted is still leaked — it stays recoverable from
  `git log` and every clone. `--history` walks the last N commits (default 200) and
  runs the **same** `A04-hardcoded-secret` detection over the lines each commit
  added, so the file/placeholder/comment vetoes and the value redaction apply
  identically (the raw credential is never stored). A secret still in the working
  tree annotates its existing finding with the introducing commit; a
  committed-then-deleted one becomes a new finding flagged **rotate this credential**.
  A shallow clone is detected and warned about loudly (otherwise it would silently
  report "no leaks"). Detection matches the working-tree scanner, so secrets in
  non-source files (`.env`/`.yml`/`.json`) are out of scope. New module
  `sbvf/sast/history_secrets.py`; pure log-parsing and reconciliation are
  unit-tested, with git-gated end-to-end tests.
- **In-browser live demo** on the marketing site (a dedicated `site/try/` page,
  linked from the landing page's "Open the live scanner" call-to-action): the
  real stdlib-only static scanner (`sbvf.sast.scan_path`) runs **client-side under
  WebAssembly (Pyodide)** — the same taint analysis the CLI runs, on the visitor's
  own machine, with the code never leaving the page. Curated Python/JS/PHP samples
  or pasted code are scanned in a Web Worker; findings render XSS-safely (the
  user's code is echoed back, so every scanner value is inserted as text, never
  HTML). A matching finding offers a **recorded** dynamic-confirmation replay
  captured from a real search-based exploit run against the testbed
  (`site/demo/prove.json`): the winning payload, the HTTP exchange and the
  evidence, clearly labelled as recorded. The runtime loads once per visit, then
  each sample or pasted snippet can be scanned freely; switching languages resets
  the output. The engine is bundled and a pinned, SHA256-verified Pyodide
  runtime is vendored at deploy time by `scripts/build-site.sh` — no CDN, no
  committed WebAssembly; the Pages workflow now also redeploys when `sbvf/**`
  changes so the in-browser engine never goes stale.

## [1.3.0] - 2026-12-22

### Added

- **Provenra marketing site** (`site/`): a self-contained public landing page
  (vanilla HTML/CSS/JS, self-hosted fonts, no build step, no external hosts),
  deployed to GitHub Pages via `.github/workflows/pages.yml`.
- **Third-party benchmark growth** (`sbvf/sast/thirdparty_benchmark.py`): added
  **DVWA** (PHP) and **OWASP Juice Shop** (TypeScript) to the independent benchmark
  of real vulnerable apps, both pinned to a commit. For apps that label their own
  code the harness now reports **true positives on the files the app marks
  vulnerable and false positives on the app's fixed version** (DVWA ships an
  `impossible.php` beside each vulnerable `low/medium/high.php`; Juice Shop annotates
  vulnerable lines with `vuln-code-snippet`) — the reviewer's "TP on the vulnerable
  version, FP on the fixed version" measure, on a third party. Each row records the
  PHP parser mode next to the commit sha, and a `pin_ok` flag guards against a silent
  pin failure. Latest run (lexer): aggregate 14/17 documented classes (0.82); DVWA
  2/5 (8/12 vulnerable files, 1 false positive on a fixed file — it misses PHP open
  redirect and two cross-file-taint cases, file inclusion and reflected XSS), Juice
  Shop 2/2 on its marked lines. The misses and the false positive are recorded as
  follow-ups in [`benchmarks/thirdparty-results.md`](benchmarks/thirdparty-results.md).
  Clones need network, so it stays a documented command, not a CI gate.
- **Semgrep OSS comparison** (`benchmarks/semgrep_compare.py`): a standalone,
  reproducible head-to-head that runs **Semgrep OSS over the same clone** of each
  benchmark app and scores it with the **same** `match()` and expected-class lists as
  SBVF. Semgrep findings are translated into SBVF's taxonomy by a single CWE→class map
  (unmapped CWEs are dropped and counted, never reclassified); Semgrep is given
  `--exclude` for every directory SBVF skips so it earns no free recall; the image is
  pinned by digest, telemetry is off, and the ruleset (`p/default`) and version are
  recorded. Latest run (Semgrep 1.189.0): **SBVF 14/17 (0.82) vs Semgrep 9/17 (0.53)**
  documented-class recall. DVWA is 2/5 for *both* tools — a useful negative result
  showing SBVF's DVWA gaps are not a unique weakness (each per-miss cause verified
  against Semgrep's raw output: some are no-rule-fired, some are the same sink tagged
  under a neighbouring CWE). The comparison, its honest-reading caveats (recall over SBVF's
  taxonomy only; ruleset-dependent; Semgrep parse-error counts surfaced) and the mapping
  table are in [`benchmarks/thirdparty-results.md`](benchmarks/thirdparty-results.md).
  Needs Docker + network, so it is a documented command, not a CI gate. Offline tests
  cover the CWE map and normalizer.

### Changed

- **Web dashboard restyled to the Provenra brand** (terminal/brutalist, signal-lime):
  reworked the `frontend/` Next.js design-system tokens (lime accent; teal=confirmed,
  red=critical, amber=medium — kept distinct from the brand lime), self-hosted brand
  fonts via `next/font/local`, and a `[P]` mark + "Provenra · dashboard" wordmark;
  recolored the legacy `ui/` dashboard to match. README screenshots recaptured.

## [1.2.0] - 2026-12-16

### Added

- **Opt-in known-CVE dependency scan** (`sbvf/sast/osv.py`, `scan_code --osv`):
  reads committed lockfiles (`package-lock.json`, `poetry.lock`, `composer.lock`,
  pinned `requirements*.txt`) and looks their exact versions up in the free, keyless
  [OSV.dev](https://osv.dev) database, reporting the advisory id, CVE alias, fixed
  version and severity (OWASP A03, CWE-1395). Off by default because it is the only
  SAST step that uses the network; the sole data sent is each dependency's public
  `{ecosystem, name, version}`. A lookup failure is reported, never shown as "0
  vulnerable", and each advisory carries a best-effort `reachable` (is the package
  imported?) annotation. The offline engine still never touches the network.

- **Two-identity IDOR confirmation** (`sbvf/idorscan.py`): given two authenticated
  accounts, SBVF confirms an insecure direct object reference by having the second
  account read the first account's object and checking — via a three-response token
  differential, not a naive body-similarity — that it was actually served the first
  account's data. GET-only (it never replays state-changing requests), with guards
  that reject identical accounts and that do not report a public endpoint (handled by
  the missing-authentication probe) as an IDOR. Opt-in through
  `confirm_findings(auth_b=...)`; a ready-made Juice Shop `GET /rest/basket/{id}`
  example ships in `integrations`. (Reviewer item 7.4.)

### Security

- Upgraded the dashboard frontend to **Next.js 15.5.29** (from 14.2.15, with React
  19), clearing all outstanding `npm audit` advisories — including unauthenticated
  RCE in the Image Optimization API and SSRF/response-forwarding issues that only
  have fixes in the 15.5.x line.

### Fixed

- The dashboard benchmark stream no longer ends silently when a run raises an
  unexpected error: the failure is surfaced to the page as a `run_error` event
  (previously only a disconnect was caught, so any other exception killed the
  stream with no message).

### Changed

- Internal refactor of the dashboard server (`ui/server.py`): request routing moved
  from long `if`/`elif` chains to a single regex route table, the repeated
  database-off guard is now a `@requires_db` decorator, and the Server-Sent-Events
  response headers are written through one `_start_sse()` helper. No change to the
  HTTP API.

## [1.1.0] - 2026-12-13

### Added

- **Time-based (blind) SQL injection** in strict live confirmation — a payload that
  makes the database pause (`SLEEP` / `pg_sleep` / `WAITFOR DELAY`) confirms injection
  on blind points that show no data or error, run as a fallback when the
  boolean/error check did not already confirm the endpoint. Uses a separate payload
  grammar, so the baseline experiments are unchanged.

## [1.0.0] - 2026-12-12

First tagged release. SBVF pairs a search-based dynamic vulnerability finder (the
core contribution) with a static analyzer, live exploit confirmation, a dashboard
and CI/CD integrations.

### Added

- **Search-based detection engine** — Random Search, Genetic Algorithm and Cuckoo
  Search over a per-vulnerability payload grammar, compared head-to-head against a
  fixed-payload static baseline under a shared evaluation budget.
- **Static analyzer (SAST)** — inter-procedural taint analysis for PHP, Python and
  JavaScript with class-aware sanitizers and flow-sensitive taint killing; route
  recovery for Django, Flask, Laravel, Express, NestJS and FastAPI; an optional
  tree-sitter PHP parser.
- **Vulnerability classes** — SQL injection, XSS, command and code injection, path
  traversal, file inclusion, open redirect, SSRF, IDOR, plus rule-based XXE, weak JWT
  verification, mass assignment, permissive CORS and server-side template injection.
- **Live confirmation** — connect to a running app and reproduce static findings with
  the search engine; a strict oracle mode adds cross-checks (benign-baseline diffing
  and reproduction) so a "proven" verdict means the payload itself caused the effect.
- **Proof-of-exploit pack** — each confirmed finding carries a copy-pasteable `curl`
  command, a response excerpt, a baseline and a timestamp, with secrets redacted.
- **Authenticated scanning** — declarative login recipes (form or JSON), CSRF scraping,
  bearer-token extraction and automatic re-login, opt-in per target.
- **Confidence labels** — proven / likely / possible, surfaced in the CLI, dashboard,
  reports and SARIF.
- **CI/CD integrations** — SARIF 2.1.0 output for GitHub code scanning, diff mode and
  baseline mode (report only new findings), a merge/pull-request review bot for GitHub
  and GitLab, and a composite GitHub Action.
- **Benchmarks** — a labelled precision/recall benchmark over the in-repo testbed with
  a CI recall gate, and a third-party benchmark against real vulnerable apps (DVNA and
  DSVW).
- **Dashboard** — a Next.js frontend for running scans, browsing findings and live
  confirmation, with multi-user accounts behind an opt-in flag.
- **Packaging** — `pyproject.toml` with a stdlib-only core and optional `[store]` and
  `[ai]` extras; `sbvf-scan`, `sbvf-scan-repo` and `sbvf-review` console scripts.
- **Security hardening** — Host/Origin guards and bounded parameters on the server,
  secret redaction in findings, git-credential scrubbing, and a clone size cap for
  remote-repository scans.

[Unreleased]: https://github.com/AliIbrahim996/sbvf/compare/1.23.0...HEAD
[1.23.0]: https://github.com/AliIbrahim996/sbvf/compare/1.22.0...1.23.0
[1.22.0]: https://github.com/AliIbrahim996/sbvf/compare/1.21.0...1.22.0
[1.21.0]: https://github.com/AliIbrahim996/sbvf/compare/1.20.0...1.21.0
[1.20.0]: https://github.com/AliIbrahim996/sbvf/compare/1.19.0...1.20.0
[1.19.0]: https://github.com/AliIbrahim996/sbvf/compare/1.18.0...1.19.0
[1.18.0]: https://github.com/AliIbrahim996/sbvf/compare/1.17.0...1.18.0
[1.17.0]: https://github.com/AliIbrahim996/sbvf/compare/1.16.0...1.17.0
[1.16.0]: https://github.com/AliIbrahim996/sbvf/compare/1.15.0...1.16.0
[1.15.0]: https://github.com/AliIbrahim996/sbvf/compare/1.14.0...1.15.0
[1.14.0]: https://github.com/AliIbrahim996/sbvf/compare/1.13.0...1.14.0
[1.13.0]: https://github.com/AliIbrahim996/sbvf/compare/1.12.0...1.13.0
[1.12.0]: https://github.com/AliIbrahim996/sbvf/compare/1.11.0...1.12.0
[1.11.0]: https://github.com/AliIbrahim996/sbvf/compare/1.10.0...1.11.0
[1.10.0]: https://github.com/AliIbrahim996/sbvf/compare/1.9.0...1.10.0
[1.9.0]: https://github.com/AliIbrahim996/sbvf/compare/1.8.0...1.9.0
[1.8.0]: https://github.com/AliIbrahim996/sbvf/compare/1.7.0...1.8.0
[1.7.0]: https://github.com/AliIbrahim996/sbvf/compare/1.6.0...1.7.0
[1.6.0]: https://github.com/AliIbrahim996/sbvf/compare/1.5.0...1.6.0
[1.5.0]: https://github.com/AliIbrahim996/sbvf/compare/1.4.0...1.5.0
[1.4.0]: https://github.com/AliIbrahim996/sbvf/compare/1.3.0...1.4.0
[1.3.0]: https://github.com/AliIbrahim996/sbvf/compare/1.2.0...1.3.0
[1.2.0]: https://github.com/AliIbrahim996/sbvf/compare/1.1.0...1.2.0
[1.1.0]: https://github.com/AliIbrahim996/sbvf/compare/1.0.0...1.1.0
[1.0.0]: https://github.com/AliIbrahim996/sbvf/releases/tag/1.0.0
