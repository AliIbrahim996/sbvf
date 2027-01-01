<!-- mcp-name: io.github.AliIbrahim996/provenra -->

# SBVF — Search-Based Vulnerability Framework

[![CI](https://github.com/AliIbrahim996/sbvf/actions/workflows/ci.yml/badge.svg)](https://github.com/AliIbrahim996/sbvf/actions/workflows/ci.yml)

[![Provenra (SBVF) MCP server](https://mcprush.com/badge/provenra-sbvf-mcp/card.svg)](https://mcprush.com/to/provenra-sbvf-mcp?ref=badge)

A **search-based** application-security framework that compares a Genetic
Algorithm (GA), Cuckoo Search (CS) and Random Search (RS) for detecting **XSS**,
**SQL Injection** and **Clickjacking** vulnerabilities in local web applications.

## Website

The public marketing page — branded **Provenra** ("don't just detect, prove it"),
powered by the SBVF engine — is a self-contained static site in [`site/`](site/)
(no build step, no dependencies). It deploys to GitHub Pages from
[`.github/workflows/pages.yml`](.github/workflows/pages.yml) on every push to `main`
that touches `site/` (and daily, to refresh advisories — see below). Enable Pages
once under **Settings → Pages → Source: GitHub Actions** for the first deploy to
publish.

The site also hosts a public **[security advisory board](site/advisories.html)**: a
browsable list of recent high/critical advisories for the ecosystems SBVF scans
— Python (PyPI), JavaScript (npm), PHP (Composer) and Java (Maven, incl. Spring
Boot) — with fix status, no scan required. Its data is a snapshot
fetched from the GitHub Advisory Database **at deploy time**
([`scripts/fetch_advisories.py`](scripts/fetch_advisories.py)), so the page itself
never calls an external host; a committed `site/data/advisories.json` is the
fallback when the fetch is unavailable.

## Web dashboard

A modern Next.js dashboard (in `frontend/`) talks to the Python SSE backend: a
landing page, a live scanner that streams every analysis step, finding cards that
explain *how it got in*, *business impact* and *how to close it*, and a one-click
PDF report. Light and dark themes.

Tick **Known-CVE dependency scan (OSV)** before scanning to also look the project's
pinned dependencies up against [OSV.dev](https://osv.dev) (opt-in; only
`{ecosystem, name, version}` leaves your machine). Matching advisories appear in a
**Dependency advisories** panel — grouped by package, ordered worst-severity first,
each with its GHSA/CVE ids, the version it is *fixed in*, and whether the package is
actually imported — and persist with the scan, so an opened history entry shows them
too. The lightweight checkout-run page at `ui/index.html` renders the same panel
(with its own OSV / slopsquat / Maven scan toggles), so it is also available without
the `frontend/` dashboard or `scan_code --osv`.

An **AI-risk profile** panel groups the scan's findings whose class is *AI-specific*
(hallucinated / typo-squatted dependencies) or one that peer-reviewed studies report
as *frequent in AI-generated code* — the dashboard counterpart of `scan_code
--ai-profile` (see below). It is a reporting lens over existing findings, adds no
detection, states that authorship cannot be attributed and shows no percentages. Its
study-cited tier populates from any scan; its AI-specific tier populates when you
tick **Dependency-hallucination check (slopsquat)** before scanning (opt-in; only the
package names leave your machine — the dashboard counterpart of `scan_code
--slopsquat`). The panel and the catalog it shares with the Python lens
(`frontend/lib/ai-risk-catalog.json`, kept in sync by a test) render in the
`frontend/` dashboard on both the scan and history pages. The `ui/index.html`
checkout page renders the same profile too (built server-side from the authoritative
Python catalog and sent with the scan result), so the two never drift.

| Landing | Live scanner | Finding detail |
| --- | --- | --- |
| ![Landing page](assets/screenshots/landing.jpg) | ![Live scanner](assets/screenshots/dashboard.jpg) | ![Finding detail](assets/screenshots/finding.jpg) |

Run it with Docker Compose (`docker compose up` → UI on `http://localhost:3000`,
API on `:8080`), or in dev with `python -m ui.server` and `npm run dev` in `frontend/`.

## Ethics & safety

All targets run on `127.0.0.1`. The framework **refuses non-local hosts** unless
`allow_remote=True` is passed explicitly for a target you are authorized to test.
The bundled apps are intentionally vulnerable and are for testing and training only.

## Requirements

- **Python 3.12 or newer** (standard library only for the core; **no pip install needed**).
  The framework refuses to start on older interpreters. On Windows, if `python`
  points to an older version, use the launcher: `py -3.12 -m ui.server`,
  `py -3.12 -m tests.test_sast`, etc.
- Optional: `selenium` for real-browser confirmation of XSS/Clickjacking.
- Optional: Docker, to run the dashboard and the DVWA practice lab.

## Installation (pip)

The core scanner needs no install — run it straight from a checkout with
`py -3.12 -m ...`. To install it as a package (and get the `sbvf-scan` /
`sbvf-scan-repo` commands on your `PATH`):

```bash
pip install .                 # core scanner, standard library only
pip install ".[store]"        # + PostgreSQL persistence (psycopg)
pip install ".[ai]"           # + AI-agents providers (Anthropic, OpenAI)
pip install ".[php]"          # + tree-sitter PHP grammar (more accurate PHP structure)
pip install ".[all]"          # everything
```

The optional extras match the opt-in layers: `store` is only needed when
`DATABASE_URL` is configured, and `ai` only when an LLM provider is enabled (the
local Ollama provider needs neither), and `php` only for the tree-sitter PHP
parser described under *PHP parsing* below. Once installed:

```bash
sbvf-scan path/to/app --json report.json     # static scan of a source tree
sbvf-scan-repo --help                         # full clone + dynamic-confirm run
```

The dashboard (`py -3.12 -m ui.server`) stays a checkout-run tool: it launches the
bundled benchmark apps and serves the built frontend, so it expects the repo layout.

## Quick start

Run the real-time dashboard (it starts the benchmark apps for you):

```bash
python -m ui.server
# open http://127.0.0.1:8080
```

Run the full experiment from the command line:

```bash
python -m sbvf.experiment --split test --runs 30 --budget 250 --out results
```

Run the test suite:

```bash
python -m tests.test_framework
```

## Scanning a real open-source app

Point the framework at a real, locally-run open-source application (authorized local
testing only). It clones/downloads the project, launches it with the start command you
provide, crawls and tests it, then removes the clone:

```bash
python -m sbvf.scan_repo \
  --repo https://github.com/stamparm/DSVW \
  --start "python dsvw.py" \
  --base http://127.0.0.1:65412 \
  --endpoints /:id:sqli /:v:xss \
  --runs 15 --budget 60
```

The framework only talks to a local base URL; `--allow-remote` is required for anything
else and is intended solely for a local lab instance you are authorized to test.

### Bundled real-app targets (DVWA, OWASP Juice Shop)

```bash
docker compose --profile labs up -d dvwa juice-shop   # DVWA :8081, Juice Shop :3002
python -m sbvf.integrations --app all --runs 15 --budget 60
```

`sbvf/integrations.py` logs into DVWA (resets its DB, selects the "low" security level)
and targets Juice Shop's SQL-injectable product-search API. Observed result: the search
methods find the flaws in ~2 evaluations versus ~9–10 for the fixed-list Static baseline.

### Authenticated scanning

Many real vulnerabilities live behind a login. An `AuthSession` logs in once, carries the
session cookie and/or a bearer token into every request the oracle sends, and — if the
app drops the session mid-scan — re-authenticates and retries the request automatically
(capped, so a truly broken login fails loudly instead of silently scanning logged-out).

A login is described declaratively with a `LoginRecipe`:

```python
from sbvf.authscan import AuthSession, LoginRecipe
from sbvf.external import run_external, ExternalEndpoint

# Form login that scrapes an anti-CSRF token, then carries the session cookie:
recipe = LoginRecipe(
    path="/login", kind="form",
    credentials={"username": "scanner", "password": "..."},
    csrf_field="user_token", csrf_regex=r"user_token'?\s*value='?([0-9a-f]{20,})",
    logged_out_body=r"name=['\"]username['\"]",   # this body == session lost -> re-login
)
auth = AuthSession("http://127.0.0.1:8081", recipe)
run_external("http://127.0.0.1:8081",
             [ExternalEndpoint("/account", "id", "idor")],
             runs=5, budget=60, auth=auth)
```

A JSON login that returns a bearer token is the same shape with `kind="json"` and
`token_json_path="authentication.token"` (the token is sent as `Authorization: Bearer …`).
Ready-made recipes for the labs: `integrations.dvwa_session()` (form + CSRF, resets the DB)
and `integrations.juice_login_recipe()` (JSON → bearer). Credentials are read from the
environment (`DVWA_USER`/`DVWA_PASS`, `JUICE_USER`/`JUICE_PASS`), never from the command
line, and never stored in scan parameters or results. The confirmation stage
(`confirm_findings(..., auth=…)`) accepts the same session, so proof-of-exploit runs behind
authentication too; credential headers and cookies are redacted from the proof pack.

## Static source-code analysis (SAST)

Besides the dynamic, black-box search, SBVF ships a **static** analyzer that reads
a project's *source code*, detects the language and web framework, taint-tracks
untrusted user input from sources to dangerous sinks, and reports findings with
`file:line` precision. It never runs or contacts the application.

Supported stacks: **PHP** (native, Yii, Laravel), **Python** (native, FastAPI,
Django, Flask) and **Node.js** (native `http`, Express, NestJS — `.js`/`.ts`). Detected
classes include SQL injection, XSS, command/code injection, file inclusion, path
traversal, open redirect, SSRF, **server-side template injection** and **IDOR /
broken object-level access control** (each mapped to a CWE).

SSTI (CWE-1336) is reported when request data becomes the template *source*:
- Flask `render_template_string(...)`, Jinja2/Mako/Tornado `Template(...)` and
  `Environment().from_string(...)` (`string.Template` excluded);
- `ejs`/`pug`/`Handlebars`/`lodash`/`doT` `render`/`compile`/`template`, and
  nunjucks `renderString`;
- Twig `createTemplate`, Laravel `Blade::render` and Smarty `string:`/`eval:`
  resources.

Passing user values to a fixed template as context
(`render_template_string("Hi {{n}}", n=...)`, `res.render(view, data)`,
`$twig->render('page.twig', [...])`) is not reported.

Live confirmation covers SSTI. The search sends an arithmetic expression
(`1337*7331`) wrapped in the delimiters of the common engines: `{{ }}`, `${ }`,
`<% %>`, `#{ }`, `{ }`, `@( )`, `*{ }` and a few more. A finding is proven when the
response contains the computed product (`9801547`) and the benign baseline response
did not. A page that only echoes the expression back is not counted. The payloads
are arithmetic only, with no object traversal or command execution. Engines that
cannot do arithmetic in an expression (Django templates, Handlebars) stay
static-only.

Configuration-style weaknesses are found by pattern rules, reported with
`possible` confidence:
- **XXE** (CWE-611): an explicit opt-in to entity expansion or external DTD
  loading, such as `LIBXML_NOENT`/`LIBXML_DTDLOAD`, `XML_PARSE_NOENT`,
  `resolve_entities=True`, or libxmljs `noent: true`.
- **JWT accepted without verification** (CWE-347): signature or expiry checks
  turned off, or the `none` algorithm allowed.
- **Mass assignment** (CWE-915): the whole request body bound onto a model
  (`User::create($request->all())`, `Model.create(req.body)`,
  `Model(**request.POST)`), an empty Laravel `$guarded`, or a serializer with
  `fields = "__all__"`. Binding an allow-list (`validated()`, `only([...])`,
  named fields) is not reported.
- **Permissive CORS** (CWE-942): a `*` origin, an origin header echoed back
  unchecked, or a CORS callback that approves every origin.

The dashboard hides `possible` findings by default; tick *Possible* in its
confidence filter to see these.

IDOR (OWASP **A01**) is found by a different rule from the taint classes: a
request-controlled id reaching a by-id data fetch (Django `.objects.get`,
SQLAlchemy `query().get`, Mongoose/Sequelize/TypeORM `findById`/`findOne`,
Laravel `Model::find`) inside a handler that performs **no ownership or
authorization check**. Handlers that scope the query to the current user, or
carry an auth guard/decorator (`@login_required`, `@UseGuards`, `auth()->…`),
are treated as safe. It is reported statically only — unlike the injection
classes, the search cannot auto-confirm it (that needs two identities to prove
cross-owner access).

```bash
# scan a bundled sample, a local folder, or clone-scan-remove a remote repo
python -m sbvf.scan_code testbed/sast_samples/php_laravel
python -m sbvf.scan_code path/to/project --json report.json
python -m sbvf.scan_code path/to/project --sarif results.sarif   # GitHub code scanning
python -m sbvf.scan_code https://github.com/user/project
```

#### Confidence levels (proven / likely / possible)

Every finding carries one of three labels, so a first scan is not buried in noise:

| Label | Meaning | Where it comes from |
|---|---|---|
| **Proven** | Reproduced against the running app | a live confirmation succeeded (the dashboard's "Confirm live" option) |
| **Likely** | A source-to-sink flow was traced in the code | a taint finding (SQLi, XSS, command injection, IDOR, ...) |
| **Possible** | A pattern or heuristic match; verify before acting | a rule finding (misconfiguration, crypto, hard-coded secrets, dependency manifests) |

The label is part of every finding (`confidence`), the scan counts (`by_confidence`),
the SARIF output (`properties.confidence`) and the CLI summary. It is **not** part of the
finding's fingerprint, so a finding that is later confirmed keeps its identity and just
upgrades (baselines and de-duplication are unaffected).

```bash
python -m sbvf.scan_code path/to/project                          # everything (default)
python -m sbvf.scan_code path/to/project --min-confidence likely  # proven + likely only
```

The dashboard shows a badge on each finding and filter chips with counts. It **defaults to
Proven + Likely**, and always says how many findings the filter is hiding ("Showing 32 of
57 - 25 hidden by the filter"), so nothing disappears silently. The CLI default stays
"show everything" so existing exit-code and CI behaviour does not change.

Judgement calls worth knowing: hard-coded secrets are *possible* (a pattern match, even
though the literal is certain), and IDOR is *likely* (a traced flow, though the missing
ownership check is a negative inference). A proven finding keeps its label and its evidence when the
scan is reloaded from history (see the proof-of-exploit pack below).

#### What live confirmation accepts as proof

Live confirmation runs the oracle in strict mode, which adds cross-checks so that
"proven" means the payload itself caused the effect:

- **XSS:** the executable markup must be missing from a benign response to the same
  endpoint. A page that always ships `<script>alert(1)</script>` is not proof.
- **SQL injection, error-based:** the database error must be missing from the benign
  response. Strict mode also recognises more drivers: MySQL/MariaDB, SQL Server, the
  PostgreSQL drivers, JDBC and SQLite exceptions.
- **SQL injection, boolean-based:** the changed response must reproduce on a second
  request, the benign response must be stable, and the difference must remain after
  every reflection of the payload is removed. A page that only echoes the input is
  not counted.
- **SQL injection, time-based (blind):** alongside the boolean/error checks, strict
  mode also tries a payload that asks the database to pause (`SLEEP` / `pg_sleep` /
  `WAITFOR DELAY`). A response that is seconds slower than a benign one — reproduced
  so a single slow response cannot be jitter — proves injection even on a blind point
  that shows no data or error. This probe runs only as a fallback, when the
  boolean/error check did not already confirm the same endpoint.
- **Command injection, timing-based:** the delay must reproduce while a fresh benign
  request stays fast. A single slow response can be network jitter.
- **Open redirect:** the redirect must point to the payload's own off-site host.
  Redirecting to the app's login page or to a look-alike host is not counted.

These cross-checks cost a few extra requests per confirmation. The research
experiments (`sbvf.experiment`) keep the original oracle, so the baseline numbers are
reproducible. The open-redirect and timing rules apply in both modes, since neither
class is part of the core benchmark. Time-based SQL injection uses a **separate**
payload grammar that strict confirmation alone drives, so the baseline `sqli` grammar —
and every seeded search trajectory built on it — is untouched.

#### Proof of exploit (live-confirmed findings)

When live confirmation reproduces a finding against the running app (the dashboard's
"Confirm live" option), SBVF keeps the exchange that proved it and attaches a **proof
pack** to that check:

- the exact request as a **copy-pasteable `curl` command** (POSIX shell syntax);
- the HTTP **status** and a **response excerpt** (at most 500 characters, centred on the
  payload), plus per class: the redirect `Location`, the timing against a benign
  **baseline** for command injection and time-based SQL injection, or the baseline
  status/length for boolean/error SQL injection;
- **why** that response proves the vulnerability, and a UTC **timestamp**.

It is shown in the finding card (with a "Copy curl" button), included in the PDF export,
summarised in SARIF (`properties.proof`: curl, status, reason, timestamp, without the
excerpt) and **stored with the scan**, so a proven finding stays proven in history.

Safety rules applied in one place ([`sbvf/proof.py`](sbvf/proof.py)):
- every curl argument is shell-quoted and the body uses `--data-raw`, so pasting the
  command runs curl, never the attack payload;
- cookie and `Authorization` values, and query/body fields named like credentials (token,
  session, key, secret, password), are shown as `<redacted>`: add your own session to
  replay. Response headers are not stored (except `Location`);
- the evidence is rendered as text everywhere, never as HTML.

The excerpt is the target's own response: for IDOR it is another user's record. Proof packs
are stored and exported like the findings themselves, so treat them with the same care. A
headless-browser screenshot for XSS is not included yet.

#### SARIF output (GitHub code scanning / GitLab SAST)

`--sarif FILE` writes a **SARIF 2.1.0** log so findings surface as inline
annotations on pull requests. Each vulnerability class becomes a SARIF rule with
its CWE `helpUri`, a `security-severity` score (which GitHub reads to rank the
alert) and the remediation steps as `help` text; each finding carries a
content-based `partialFingerprint`, so an alert stays stable across edits that
only shift line numbers. Wire it into CI with the official uploader:

```yaml
# .github/workflows/codeql-sbvf.yml
permissions:
  security-events: write
jobs:
  sbvf:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: python -m sbvf.scan_code . --sarif sbvf.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: sbvf.sarif }
```

The CLI still exits non-zero when any high-severity finding is present, so it can
also gate a build directly.

#### CSV / HTML export and OWASP Top 10 mapping

Besides JSON (`--json`) and SARIF, the scanner exports a spreadsheet-friendly
CSV and a self-contained HTML report:

```bash
python -m sbvf.scan_code . --csv findings.csv --html report.html
```

- **CSV** — one row per finding with stable columns, including each finding's
  **OWASP Top 10 2025 and 2021** category and its **CWE**, for management and
  compliance reporting. Cells that a spreadsheet might execute as a formula are
  neutralised.
- **HTML** — a single offline file (no external assets, no network) with an
  OWASP-category breakdown and the findings ordered **proven → likely →
  possible**, then by severity. The scanned code is shown escaped under a strict
  Content-Security-Policy, and the dynamic-proof response body is intentionally
  omitted, so the report is safe to pass around.

Every vulnerability class is mapped to its OWASP Top 10 category for **both**
editions (2025 is primary; the mapping is by CWE against the official lists).
The categories also appear as SARIF `external/owasp/2025/...` tags.

The dashboard serves all four formats for a stored scan, alongside the existing
PDF:

```
GET /api/scans/<id>/export?format=csv   # or html | json | sarif (default json)
```

#### AI-risk profile (`--ai-profile`, opt-in)

```bash
python -m sbvf.scan_code . --ai-profile            # text profile on stdout
python -m sbvf.scan_code . --ai-profile --html report.html   # also in the HTML
```

A **reporting lens over the findings already produced** — it adds no detection.
It selects the findings whose class is either **AI-specific** (hallucinated /
typo-squatted dependencies — "slopsquatting", which only an AI assistant tends to
introduce) or a class that peer-reviewed studies report as **frequent in
AI-generated code**, and groups them under those two headings.

The "frequent in AI-generated code" set is sourced, not guessed — from Fu et al.
(ACM TOSEM 2025, real-world Copilot study: CWE-330 insecure randomness, CWE-94
code injection, CWE-79 XSS, CWE-78 command injection, CWE-89 SQL injection) and
Pearce et al. (IEEE S&P 2022: CWE-78, CWE-22 path traversal, CWE-798 hard-coded
credentials, CWE-502 deserialization, and MD5 weak crypto). Classes with no such
source — TLS `verify=False`, permissive CORS, `DEBUG=True` — are deliberately
left out.

Two honest limits are stated in the output itself: SBVF **cannot know who wrote a
line**, so this reports *patterns commonly introduced by AI coding assistants*,
never authorship; and these classes are also common in human-written code, so a
finding here is not evidence the code was AI-written. No percentages are printed.
The profile honours `--diff` / `--baseline` / `--min-confidence` (it is computed
from the same filtered findings) and never changes the exit code or the default
report — the HTML section appears only with `--ai-profile`.

#### Diff mode (report only what a pull request changed)

`--diff BASE` scans the whole tree but reports only the findings on lines the
change **added or modified** relative to `BASE` (a git ref or SHA, compared as
`BASE...HEAD` — the same set GitHub's *Files changed* shows). This is the subset
you want as PR annotations, without the pre-existing backlog drowning them out.

```bash
python -m sbvf.scan_code . --diff origin/main                 # only new findings
python -m sbvf.scan_code . --diff origin/main --sarif pr.sarif  # + upload them
python -m sbvf.scan_code . --diff origin/main --diff-by file   # looser: changed files
```

`--diff-by line` (default) keeps a finding only when its sink line is in the
diff; `--diff-by file` keeps any finding in a changed file. Paths are matched
relative to the scanned directory (via `git --relative`), so scanning a
sub-project works too. Diff mode needs a local checkout — it is rejected for
remote repository URLs. Its one blind spot is a change that introduces a
vulnerability whose sink sits on an untouched line; comparing the whole finding
set by fingerprint (baseline mode) is the complementary approach for that.

#### Baseline mode (report only findings new since a snapshot)

`--write-baseline FILE` snapshots the current findings; `--baseline FILE` then
reports only findings **not** in that snapshot — the backlog is silenced and only
regressions surface. Unlike diff mode, the identity is a content fingerprint
(vuln + file + source + sink + code, independent of line number), so a known
finding stays suppressed even after edits move it, while a newly introduced
vulnerability is flagged wherever its sink lands.

```bash
# once, on a known-good commit
python -m sbvf.scan_code . --write-baseline .sbvf-baseline.json

# thereafter (commit the baseline file): only new findings are reported
python -m sbvf.scan_code . --baseline .sbvf-baseline.json --sarif pr.sarif
```

The fingerprint is the same one SARIF emits as `partialFingerprint`, so code
scanning and the baseline agree on what "the same finding" is. Baseline and diff
mode compose: `--baseline b.json --diff origin/main` reports findings that are
both new since the baseline and on changed lines. The exit code still reflects
the findings that remain after filtering, so CI gates on regressions only.

#### Known-CVE dependency scan (`--osv`, opt-in network)

Every other SAST step is fully offline and never claims a *specific* dependency
version is vulnerable. `--osv` is the deliberate exception: it reads committed
**lockfiles** — `package-lock.json`, `poetry.lock`, `composer.lock`,
`gradle.lockfile`, pinned `requirements*.txt` (`name==version`), and `pom.xml`
dependencies that carry a literal version — and asks the free, keyless
[OSV.dev](https://osv.dev) database whether any of those exact versions carry a
published advisory, reporting the advisory id, the CVE alias, the fixed version
and the severity (OWASP A03, CWE-1395). This covers npm, PyPI, Packagist (PHP)
and Maven (Java). For Maven, pinned `gradle.lockfile` entries and explicit
`pom.xml` versions are read; versions managed by a parent/BOM (common in Spring
Boot starters, where the pom omits the version) are resolved with the opt-in
`--maven-resolve` flag described below.

```bash
python -m sbvf.scan_code . --osv                    # offline scan + online CVE lookup
python -m sbvf.scan_code . --osv --sarif out.sarif
python -m sbvf.scan_code . --osv --maven-resolve     # + Spring-Boot-managed direct versions
python -m sbvf.scan_code . --osv --maven-transitive  # + the transitive dependency tree
```

**Maven managed-version resolution (`--maven-resolve`, opt-in, use with `--osv`).**
Spring-Boot-style projects declare their dependencies with **no** `<version>` — it
comes from a parent POM (`spring-boot-starter-parent`) or an imported BOM
(`spring-boot-dependencies`) that is not in the repo, so `--osv` alone cannot check
them. `--maven-resolve` fills in the versions for those **direct** dependencies by
resolving the parent chain and imported BOMs (child `<properties>` override the
parent; an imported BOM resolves in its own context; the first declaration wins).
Parents/BOMs already in the repo are used **without any fetch**; otherwise the POM
is fetched from Maven Central (`repo1.maven.org`) and only `{group, artifact,
version}` coordinates leave the machine. **No external fetch is made** when the
project configures a non-Central `<repositories>` or `~/.m2/settings.xml` defines a
mirror (a private coordinate must never leak to Central). Anything uncertain — a
leftover `${property}`, a version range, a failed fetch — is skipped and counted,
never guessed. On `spring-petclinic` this takes the known-CVE coverage from 4 pinned
dependencies to 23.

**Maven transitive resolution (`--maven-transitive`, opt-in, use with `--osv`).**
Many Spring Boot CVEs live in **transitive** dependencies — `tomcat-embed-core`,
`jackson-databind`, `snakeyaml`, `logback`, `hibernate-core` — pulled in by a starter,
not named in your `pom.xml`. `--maven-transitive` walks the Maven dependency **tree**
(fetching each node's POM) and reports the reachable transitive dependencies, applying
Maven's rules: scope propagation, `<optional>` suppression, and `<exclusions>`
(including the `*` wildcard). Each transitive finding names, via `osv.via`, the direct
dependency that pulls it in, and points at that dependency's line in `pom.xml`.

Versions are chosen in two tiers. **Root-pinned:** the version comes from the effective
**root** `dependencyManagement` (including imported BOMs) — exact regardless of the
tree's shape, so always trusted (the whole Spring-Boot-BOM case). **Mediated:** when a
transitive dependency is *not* root-pinned (a plain library with no BOM), its version is
chosen by Maven's **nearest-wins** dependency mediation — the declaration closest to the
root, first-declared breaking ties — so BOM-less projects get transitive coverage too.
Because mediation depends on the tree being fully walked, a mediated version is trusted
**only** when it can't have been beaten by a part of the tree we couldn't resolve (its
depth must not exceed the shallowest truncation depth), and never in the ambiguous
cross-scope case where a nearer test-scoped occurrence conflicts with a production one
(Maven's docs don't pin that case down); otherwise it is counted unresolved, never
guessed — so an incomplete tree can only under-report, never mis-version into a false
CVE. Whenever the tree could not be walked in full — a POM fetch failed, a reachable
node's version could not be determined, or a depth/budget cap was hit —
`report['maven']['truncated']` is set (common and expected on real projects; it only
ever means the transitive set may be under-reported). `report['maven']` breaks the
emitted transitives into `pinned` and `mediated` counts.

To avoid leaking internal coordinates, nothing under the project's own groupId is ever
fetched from Central (on top of the `--maven-resolve` private-registry guard). On
`spring-petclinic` (BOM-pinned) this takes coverage from 23 direct dependencies to
**123** (100 transitives, all root-BOM-pinned), versions spot-checked against the
published `spring-boot-dependencies` BOM; on a BOM-less graph (httpclient + commons-text)
the mediated transitive versions (httpcore, commons-codec, commons-logging, commons-lang3)
were verified exactly against the published POMs. (`mvn` was not available in the build
environment, so a full `mvn dependency:list` parity check was not run.)

Both flags are also exposed in the web dashboard's **Scan** page: *Resolve Maven
versions (BOM/parent)* and *…including transitive dependencies (tree walk)*. Either
turns on the OSV lookup it feeds, and the transitive option implies version
resolution; the scan step log reports how many versions were resolved and the
pinned/mediated transitive split.

It is **off by default** because it is the only SAST step that leaves the host.
The sole data sent to OSV.dev is the public coordinate of each pinned
dependency — `{ecosystem, name, version}` — never file paths, source, private
package names, or anything about you. A lookup failure is reported loudly
(`OSV: lookup FAILED …` and an `osv.error` in the JSON), never silently as "0
vulnerable". Each advisory also carries a best-effort `reachable` flag (is the
package actually imported by the code?); the flag only annotates — it never
hides a finding. Advisories are rated **high** as a class (a known-exploitable
component is in use); each one's own CVSS tier and fixed version ride in the
finding message and the report's `osv` section.

#### Slopsquat / hallucinated-dependency check (`--slopsquat`, opt-in network)

AI coding assistants routinely invent plausible-looking package names, and
attackers pre-register them to catch the hallucination (and ordinary typos) —
"slopsquatting". `--slopsquat` reads a project's **declared** dependency names
(`package.json`, `requirements*.txt`, `composer.json`, `pyproject.toml`) and checks
each public name against its registry (npm, PyPI, Packagist):

```bash
python -m sbvf.scan_code . --slopsquat
python -m sbvf.scan_code . --slopsquat --sarif out.sarif
```

- `hallucinated_dependency` (**high**, CWE-1357 / OWASP 2025 A03): the exact name
  returns **404** on PyPI / npm / Packagist — it does not exist, so the manifest
  points at an open supply-chain slot. Only a definitive 404 is reported; a timeout,
  5xx or connection error is counted as *unknown* and never reported as missing.
- `suspicious_dependency` (**medium**): the name exists, was **first published
  recently** (within ~90 days), and is **one typo away** (including an adjacent
  character swap) from a bundled popular-package name — the typosquat signature.
  (For Packagist the "first published" date is the earliest tagged-release date,
  not the Packagist registration date, so a fork that inherits old tags can evade
  this recency filter; the 404 check above does not depend on it.)

Only the bare, normalized package name leaves the host (sent to `pypi.org` /
`registry.npmjs.org` / `repo.packagist.org`). **Scoped npm names** (`@scope/pkg`),
Composer **platform requirements** (`php`, `ext-*`, …) and `*-implementation`
virtual packages, VCS/URL/file/workspace specs, and — for `pyproject.toml` — a
project's **own name**, its `[tool.uv.sources]` entries and any
`[tool.poetry.dependencies]` pinned to a `path` / `git` / `url` / `source` are
**skipped, never queried**, and so is a whole ecosystem when the project is
configured to install from a private registry — a `requirements` file with a
private `--index-url` / `--extra-index-url`, a `pyproject.toml` or `uv.toml` with a
custom uv (`[[tool.uv.index]]`, `index-url`, `extra-index-url`, `find-links`),
Poetry (`[[tool.poetry.source]]`) or PDM (`[[tool.pdm.source]]`) index, a project
`.npmrc` (`registry=`), `pip.conf` /
`pip.ini` (`index-url`), a `composer.json` with a custom `repositories` source (or
`packagist.org` disabled), or the `PIP_INDEX_URL`, `PIP_EXTRA_INDEX_URL`,
`UV_DEFAULT_INDEX` / `UV_INDEX` / `UV_INDEX_URL` / `UV_EXTRA_INDEX_URL` and
`npm_config_registry` environment variables. (A uv or Poetry index marked
`explicit` / `priority = "explicit"` does **not** make the ecosystem private — only
names pinned to it use it, and those are already skipped.) A name already pinned in
a committed lockfile (`package-lock.json`, `poetry.lock`, `composer.lock`,
`uv.lock`) resolved at install time, so it is not re-queried. The popular-name
reference lists under `sbvf/sast/data/` are a dated, curated snapshot of
widely-used packages, not a live download ranking.

For `pyproject.toml` the PyPI names are read from PEP 621 `[project].dependencies`
and `[project.optional-dependencies]`, `[build-system].requires`, and PEP 735
`[dependency-groups]` (skipping `{include-group = …}` entries). Legacy
`[tool.poetry.dependencies]` tables (Poetry's non-PEP-621 format) are not parsed.

#### Secret scanning in git history (`--history`, opt-in)

The ordinary scan finds hardcoded secrets in the files that exist **now**. But a
secret that was committed and later deleted is still leaked: it remains recoverable
from `git log` and lives on in every clone and fork. `--history[=N]` walks the last
`N` commits (default 200) and runs the **same** `A04-hardcoded-secret` detection
over the lines each commit *added*.

```bash
python -m sbvf.scan_code . --history           # scan the working tree + last 200 commits
python -m sbvf.scan_code . --history 1000      # deeper history window
python -m sbvf.scan_code . --history --json out.json
```

A secret that is **still in the working tree** annotates its existing finding with
the introducing commit (no duplicate). A secret that was **committed and later
deleted** becomes a new finding flagged *rotate this credential* — it is gone from
the files but not from history. Because detection is the shared rule, the
test-fixture/i18n vetoes, placeholder skipping, and the **value redaction** all
apply exactly as in the working-tree scan: the raw credential is never written to
the JSON or SARIF, only the commit SHA and date.

Two limits, stated honestly:

- A **shallow clone** has no history to walk. `--history` detects it
  (`git rev-parse --is-shallow-repository`) and warns loudly with the number of
  commits actually scanned, rather than silently reporting "no leaks". Run on a full
  clone (`git fetch --unshallow`) for complete coverage; `--history` is rejected for
  remote repo URLs because SBVF clones shallowly.
- Detection matches the working-tree scanner, which targets source languages
  (py/js/php). A secret committed only in a `.env` / `.yml` / `.json` file is **not**
  covered — widening the rule is deliberately out of scope here.

#### LLM application security (OWASP LLM Top 10)

For apps that call an LLM, the Python taint engine detects three OWASP-LLM risks
(the first two in Python and JS/TS; the third, output handling, in Python only).
This is part of the default static scan (no flag). It runs in **Python** files that
`import openai` / `anthropic` / `litellm`, and in **JavaScript / TypeScript** files
that import a known LLM SDK — `openai`, `@anthropic-ai/sdk`, or the Vercel AI SDK
(`ai`) — so an ordinary `.create()` call (e.g. Twilio `messages.create`) is never
mistaken for an LLM call. **litellm** (OpenAI-format) is matched only through its
actual imports — `litellm.completion` / `acompletion` / `text_completion`,
`import litellm as x`, `from litellm import completion` — so a local `completion()`
or an unrelated `.completion` is never mistaken for it; its `messages` positional
argument and OpenAI-shaped output (`resp.choices[0].message.content`) are handled.
**LangChain** (Python) is also recognised in a file that imports `langchain` or a
`langchain_*` package: a chat model is an allowlist of constructors (`ChatOpenAI`,
`ChatAnthropic`, `init_chat_model`, …) — **not** a `Chat*` prefix, so
`ChatPromptTemplate` is not treated as a model — and a model-bearing value propagates
through wrappers (`.bind_tools`, `.with_structured_output`, `.bind`, …) and a
`prompt | model | parser` pipe. A name (or `self.<attr>`) is tracked only when every
binding of it qualifies.

- **`llm_prompt_injection`** (CWE-1427, OWASP **LLM01:2025**): untrusted request
  input reaches an **instruction** slot of an LLM call — an Anthropic `system`, an
  OpenAI Responses `instructions`, a `role: system` / `developer` message, a
  role-less OpenAI legacy `prompt`, or a Vercel AI `system` / `instructions`. For
  LangChain the instruction slot is a `SystemMessage(...)`, a `("system", X)` tuple,
  or a `{"role": "system"}` dict in a `from_messages` / `.invoke` list. Putting user
  input in a normal `user`-role message — or passing a plain string to `.invoke()`,
  which LangChain sends as a *human* message — is the correct pattern and is **not**
  flagged; this also covers the Vercel AI `prompt` argument. If the role cannot be
  determined statically (a `messages` list built with `.append`, or passed as a
  variable), it is not flagged.
- **`llm_sensitive_info_in_prompt`** (CWE-201, OWASP **LLM02:2025**): a hard-coded
  secret literal (a provider key prefix such as `sk-…`/`ghp_…`, or a PEM key) flows
  into prompt content sent to the provider. The client-constructor `api_key=` is
  *not* flagged (that is where the key belongs; a literal key there is still caught
  by the existing `hardcoded_secret` rule).
- **`llm_improper_output_handling`** (CWE-1426, OWASP **LLM05:2025**, Python only):
  the text an LLM **returns** flows, unvalidated, into a dangerous sink — SQL, a
  shell / `os.system`, `eval` / `exec`, a template (SSTI), rendered HTML, an
  outbound URL (SSRF) or a file path. A second taint pass treats the model's output
  (`resp.choices[0].message.content`, `resp.content[0].text`, a LangChain model
  `.invoke()` / `.ainvoke()` result's `.content`, a helper that returns it, `await`
  forms) as an untrusted source and reuses the same sinks and
  sanitizers, so a constant-prompt flow is caught even with no request input. It is
  rated **possible** (model output is not a reproducibly attacker-controlled request
  parameter, so it is never dynamically confirmed). Response **metadata**
  (`usage`, `id`, `model`, `finish_reason`, token counts, LangChain
  `usage_metadata` / `response_metadata`, …) is not model text and
  does not taint; a parameterized query, `int(...)`, an escaping template or a
  re-prompt is clean; a flow already reported in pass 1 (request → prompt → output →
  sink) stays its native class (e.g. `sqli`) and is **not** duplicated.

All three are rated high (the output-handling finding at *possible* confidence) and
surfaced as SARIF `external/owasp-llm/llm01|llm02|llm05` tags; for the existing
exports they map to the nearest web Top 10 categories (Injection; Cryptographic
Failures). In JavaScript/TypeScript the request **sources** are the Express / NestJS
inputs the engine already tracks (`req.query` / `req.body` / `@Body` …); the JS
secret check matches an inline secret literal in a prompt slot (unlike Python, it
does not yet follow a secret assigned to a variable first). The output-handling pass
is **Python-only** and single-file (a model call and a sink in different modules —
as in many text-to-SQL apps — are not linked); JS/TS output handling, cross-file
flows and LangChain **JS** are a planned follow-up. A `.stream(...)` call site is not
yet recognised as a model-output source (only `completion` / `create` / LangChain
`.invoke` results are), and a LangChain constant system template filled at `.invoke`
time (`.invoke({"role": user_value})`) is not flagged. A LangChain model that reaches
a call only through a helper return (`llm = get_llm()`) or a function parameter is not
tracked (the model-bearing set is built from in-file assignments to a constructor,
wrapper or pipe).

#### Pull/merge request review bot (GitHub and GitLab)

`sbvf-review` comments on a pull or merge request with **only the new findings**: one
inline comment per finding on a changed line, plus a single summary comment that is
**edited in place** on every push. Re-running never duplicates a comment (each carries
a hidden fingerprint marker, so a finding that merely moved lines is still recognised).
It is the glue over diff mode, baseline mode and the finding fingerprint, with no new
dependency (stdlib HTTP only).

```bash
python -m sbvf.review_bot . --base origin/main --dry-run     # preview locally, post nothing
sbvf-review . --fail-on high                                 # in CI
```

It defaults to **comment-only**; `--fail-on high` (or `medium` / `low` / `critical`)
also fails the job while a new finding at or above that severity remains. Other flags:
`--baseline FILE` (also suppress known findings), `--max-inline N` (default 25; the
rest are listed in the summary), `--min-confidence likely` (comment inline only on
findings at or above that confidence and move the rest to the summary — they are
**not dropped**, and `--fail-on` still sees them, unlike `scan_code --min-confidence`
which hides them; the bot runs no live confirmation, so `proven` normally routes
everything to the summary — `likely` is the useful setting), `--diff-by file`,
`--require-post`. Every inline comment and the summary row show the finding's
confidence (`proven` / `likely` / `possible`).

**GitHub** — use the composite action (needs `fetch-depth: 0` and `pull-requests: write`):

```yaml
on: pull_request
permissions: { contents: read, pull-requests: write }
jobs:
  sbvf:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0, ref: "${{ github.event.pull_request.head.sha }}" }
      - uses: AliIbrahim996/sbvf@main        # pin a tag/commit in real use
        with: { fail-on: high }
```

**GitLab, including self-hosted** — include or copy [`templates/gitlab-ci.yml`](templates/gitlab-ci.yml).
The API base comes from `CI_API_V4_URL`, so no extra setup is needed for a self-managed
instance. Create a **project access token with the `api` scope** and store it as the
masked variable `SBVF_GITLAB_TOKEN` (the built-in job token usually cannot comment).
Merge-request pipelines must use `GIT_DEPTH: "0"`.

Behaviour worth knowing:
- An inline comment on a line the platform does not consider part of the diff is
  refused (GitHub 422, GitLab 400); that finding moves to the summary instead of
  failing the run. Findings beyond `--max-inline` go there too.
- On a fork pull request GitHub gives a read-only token, so posting fails: the bot warns
  and prints the findings in the job log, and the build is **not** failed unless you
  pass `--require-post`. A missing token is a configuration error (exit 2).
- Tokens are read from the environment only (`SBVF_GITHUB_TOKEN` / `GITHUB_TOKEN`,
  `SBVF_GITLAB_TOKEN`), sent only in a request header, and never printed; redirects are
  refused so a header cannot be forwarded to another host.
- Findings that were fixed are not auto-resolved yet, and two identical flows on
  different lines share one fingerprint, so only the first is annotated.
- Do not enable the bot on this repository's own CI: `testbed/` is deliberately
  vulnerable and any change touching it would be flooded with comments.

The target is **either a local folder or a remote repository URL**. Remote
repositories must be public and hosted on **GitHub, GitLab or Bitbucket**
(`https://` only; other hosts, SSH, credentials and ports are rejected). They
are shallow-cloned into a temp folder with prompts and symlinks disabled,
scanned, and deleted. The dashboard's SAST tab accepts the same input; any local
folder is allowed while the dashboard listens on localhost, and local scans are
limited to the project folder if it is exposed with `SBVF_UI_HOST`.

Besides Django/FastAPI/PHP, stdlib `http.server` apps are understood too
(`self.path`/`self.headers` as sources, `self.wfile.write` and `Location`
headers as sinks) — e.g. scanning `https://github.com/stamparm/DSVW` reports
SQLi, command/code injection, path traversal, XSS and an open redirect.

#### PHP parsing (lexer or tree-sitter)

PHP is analysed by a quote- and heredoc-aware lexer that needs nothing beyond
the standard library. With the optional `php` extra installed
(`pip install ".[php]"`), SBVF uses the tree-sitter PHP grammar for the parts a
lexer can only approximate: where each function and method starts and ends (a
`"}"` inside a string or comment no longer cuts a body short), its full
parameter list (typed, by-reference, variadic, and defaults such as
`$a = array()`), and the arguments of each call. Taint tracking and the reported
line, sink and code are the same in both modes, so baselines and PR-bot comments
are unaffected by switching. `SBVF_PHP_PARSER=auto|lexer|treesitter` picks the
mode (`auto` is the default and uses tree-sitter when installed; `treesitter`
fails loudly if it is missing). A file the grammar cannot parse cleanly falls
back to the lexer on its own, and Blade templates always use the lexer.

In both modes, multi-argument sinks are checked only at the argument that
carries the danger: the query of `mysqli_query($conn, $query)` or
`pg_query([$conn,] $query)`, the SQL of `DB::select($sql, $bindings)` /
`whereRaw($sql, $bindings)`, and the command of `exec($cmd, $output)`. A tainted
connection or a bound-parameter array is no longer reported as injection, and a
connection argument written with quotes (`$GLOBALS["___mysqli_ston"]`, as in
DVWA) no longer hides a tainted query.

For Node.js, `sbvf/sast/js.py` is a JS/TS lexer (template literals, regex
literals, ASI, decorators, block vs object-literal braces) plus a scoped taint
analysis: Express `req.query/params/body/files/cookies/headers`, NestJS
`@Query/@Param/@Body/@Headers/@Req` → `db.query`/`knex.raw`/`$queryRawUnsafe`,
`child_process.exec`, `eval`/`vm`/`mathjs.eval`/`node-serialize`, `fs.*`,
`axios`/`fetch`, `res.redirect`, `res.send`, strings returned by Nest handlers,
and server-side templates printing a tainted `res.render` value with an
unescaped construct — EJS `<%- %>`, Handlebars `{{{ }}}`, Pug `!=`/`!{}`.
Scanning `https://github.com/appsecco/dvna` reports its SQLi, command injection,
math.js and node-serialize RCEs, open redirect and EJS XSS — no false positives.

Every step streams into the dashboard's **Static analysis** tab
(`python -m ui.server`, then the 🧬 tab). Eight intentionally-vulnerable sample
projects live under `testbed/sast_samples/` (one per stack).

### Static-guided search (run the algorithm on a real codebase)

The static analyzer can **drive the search** instead of being a separate tool:
it taint-analyzes the source to discover injection points automatically, then
GA/CS/RS confirm which are actually exploitable against the running app — so you
never hand-write `--endpoints`.

```bash
python -m sbvf.scan_repo \
  --repo https://github.com/<user>/<php-app> \
  --start "php -S 127.0.0.1:8000" \
  --base http://127.0.0.1:8000 \
  --from-sast --web-root public \
  --runs 15 --budget 60
```

For a **Node.js** project the app can be launched automatically — no `--start`
needed. With `--node-install` it runs `npm install` first, then detects the start
command from `package.json` (`scripts.start`, `main`, or a conventional entry
file) and injects `PORT` from `--base`:

```bash
python -m sbvf.scan_repo \
  --repo https://github.com/<user>/<express-app> \
  --base http://127.0.0.1:3000 \
  --from-sast --node-install \
  --runs 15 --budget 60
```

Pipeline: **static taint analysis → candidate endpoints → GA/CS/RS confirmation.**
The static pass recovers the request parameter, input method and handler function
behind each finding; `sbvf/sast/bridge.py` turns confirmable findings into search
targets — **XSS, SQL injection, command injection and open redirect**, injected
through a **GET query parameter, a POST body, or a URL path segment**:

| Stack | How the URL is recovered |
|---|---|
| PHP (native) | file-routed: `shop/item.php` + `$_GET['id']` → `/shop/item.php?id=` |
| Django | `urls.py` `path()` patterns, incl. nested `include()` prefixes (`sbvf/sast/routes.py`) |
| FastAPI | `@app.get/...` decorators, `APIRouter(prefix=)`, `include_router(prefix=)` |
| Express | `app.get/post(...)`, `router.route()`, named handlers across `require`/`import`, `app.use('/prefix', router)` mounts |
| NestJS | `@Controller('x')` + `@Get(':id')`/`@Post()`…, `app.setGlobalPrefix()` |
| Laravel, Yii, native Python, native Node | not recovered → reported as *static-only* |

Findings the search cannot yet drive (code injection, path traversal, SSRF, file
inclusion, cookie/header inputs, or an unrecoverable route) are listed as
*static-only* with the reason, never silently dropped. This gives a precision
figure — how many statically-reported points the search proves exploitable — and
runs the algorithm
on real open-source code, not just the benchmark apps.

### Spec-driven dynamic scan (`sbvf.apiscan`)

When route recovery is unsupported (Laravel, Yii, Rails, …) or you simply have the
contract already, point SBVF at the app's **OpenAPI/Swagger or Postman** spec. It
launches and clones nothing — you run the app yourself, SBVF imports its endpoints,
parameters and types from the spec and confirms each importable injection point
against the running app with the strict oracle:

```bash
python -m sbvf.apiscan \
  --base http://127.0.0.1:8000 \
  --spec openapi.json            # or --openapi / --postman; autodetected
```

- **Any stack.** The spec supplies the surface, so this works where source-based
  route recovery does not.
- **The spec's host is ignored** — only request *paths* are used, against `--base`.
  A spec that points at a production URL never becomes a remote scan;
  `--allow-remote` stays the only way off localhost (local lab instances only).
  Pass `--base` as the origin only (`scheme://host:port`, no path) — the spec's own
  base path (`servers[0].url` / `basePath`) is applied on top.
- **Tight, type-driven probing.** A string param is tried for XSS and SQLi, an
  integer for SQLi; redirect-looking names (`url`, `redirect_uri`, `next`, …) add
  open redirect; command-injection and SSTI run only on name hints (`cmd`, `host`,
  `template`, …) or with `--all-classes`. Identity/page classes (IDOR, RBAC, …) are
  not imported — they need context a spec does not carry.
- **Not-yet-drivable inputs are skipped with a reason, never silently dropped:**
  JSON request bodies (the oracle form-encodes), header/cookie params, booleans,
  and state-changing methods (PUT/PATCH/DELETE). A count is printed up front and
  `--max-endpoints` caps the probe volume. YAML specs aren't read (the core is
  dependency-free) — convert to JSON first. The command exits non-zero when a
  vulnerability is confirmed (`--exit-zero` to override), so it gates CI.

### AI second-opinion detection (`--ai-detect`, opt-in)

The taint engine is precise but pattern-bound: it misses vulnerabilities that use an
unusual sink, a framework idiom it has no rule for, or a flow it doesn't model. An
optional AI pass reads each file and proposes the vulnerabilities it would otherwise
miss — but it is held to the same evidence bar as everything else in SBVF:

- **Every candidate is validated against the real file.** The model must return a
  verbatim quote of the offending line; if that quote doesn't match the file within
  ±3 lines, the candidate is dropped. A hallucinated line never becomes a finding and
  never reaches the oracle. Validated candidates the engine missed are the *AI-only*
  delta; where they are dynamically confirmable they go through the **same** live
  confirmation as any other finding, so the strongest claim is "an AI-only vuln the
  oracle *proved* exploitable."
- **Prompt-injection hardened.** The source is wrapped in delimiters and the model is
  told it is data, not instructions; the model's output can only ever be a list of
  candidate findings — it triggers no action on its own.
- **Off by default (privacy).** A detector sends whole files to the LLM provider,
  which the `SBVF_AI_SEND_CODE` default (off) forbids silently, so it runs only on an
  explicit opt-in and only when a provider is configured.

`benchmarks/ai_detection.py` quantifies the uplift on the labeled third-party apps —
**engine / AI-alone / union** recall, precision scored via the apps' own fixed-code
versions (so "flag everything" cannot win), reported **with and without** input
anonymization (a large gap flags training-data contamination, since these apps are
likely memorised), and with a coverage report so a file the cap never sent is counted
as *not-scanned*, not as an AI miss. It needs a real provider and the network, so it
is a manual tool, not a CI gate; CI tests the mechanism offline.

The detector is **per-file**, so it does not bridge cross-file flows (e.g. DVWA's
file-inclusion / reflected-XSS modules, where the sink and the tainted assignment sit
in different files); any hit there is inference or memorisation, which is exactly why
the benchmark reports the anonymized-vs-raw gap. Bundling each file with its local
includes, and routing AI-only candidates through the dynamic oracle for a "proved
exploitable" claim, are the named follow-ups.

## Next.js frontend (optional)

A modern React/Next.js client lives in `frontend/`. It reuses the Python SSE API
(`ui/server.py`) as its backend — the stdlib core is unchanged — and renders the
live scan stream, the finding cards (how it got in / business impact / how to
close it) and the PDF export as a React app.

```bash
python -m ui.server                 # backend API on 127.0.0.1:8080
cd frontend && npm install && npm run dev   # frontend on http://localhost:3000
```

`frontend/app/api/[...path]/route.ts` proxies `/api/*` to the Python backend as a
streaming route handler (so Server-Sent Events are forwarded live); point it at a
different backend with `SBVF_API_ORIGIN`. The original single-file dashboard at
`http://127.0.0.1:8080` remains available and needs no build step.

## Use it from Claude (MCP server & plugin)

Provenra ships an **MCP server** so an MCP client (Claude Code, Claude Desktop,
Cursor, the MCP Inspector) can scan code on request, and a **Claude Code plugin**
that bundles the server plus a `provenra:scan` skill. The server is hand-rolled
JSON-RPC with **no third-party dependencies** (the core stays standard-library only),
and speaks the 2025 MCP protocol line (`initialize` → `tools/list` → `tools/call`).

Three tools: `scan_path` (a file or folder on disk), `scan_snippet` (a pasted
fragment, no mount needed) and `check_dependencies` (known-CVE + slopsquat lookup,
opt-in network). Findings are **static** — `likely` (a traced taint flow) or
`possible` (a pattern match), never "confirmed"; only the dynamic replay path proves
exploitability.

### As a Claude Code plugin

```bash
# add this repo as a marketplace, then install the plugin
/plugin marketplace add AliIbrahim996/sbvf
/plugin install provenra@provenra
```

The plugin registers the MCP server (`python -m sbvf.mcp_server`) and the
`provenra:scan` skill. It needs **Python 3.12+** with `sbvf` importable
(`pipx install sbvf`), or use the Docker route below, which needs no local Python.

### Over HTTP with Docker (no local Python)

```bash
# serve the MCP endpoint on http://127.0.0.1:8765, with your project mounted read-only
PROVENRA_WORKSPACE_HOST="/abs/path/to/your/project" docker compose up mcp
```

Then add it to Claude Code as an HTTP MCP server at `http://127.0.0.1:8765/`. Paths
you send are translated into the mounted `/workspace` and confined to it. The server
binds to loopback and validates `Origin`/`Host` against DNS-rebinding; it is
unauthenticated, so keep it on localhost.

### Standalone

```bash
python -m sbvf.mcp_server          # stdio (for a local client / the plugin)
python -m sbvf.mcp_server --http   # HTTP on 127.0.0.1:8765
```

## Docker

```bash
docker compose up sbvf                 # dashboard at http://localhost:8080
docker compose up mcp                  # MCP endpoint at http://127.0.0.1:8765
docker compose --profile labs up       # also starts DVWA at http://localhost:8081
```

## Multi-user (optional)

By default the dashboard is **single-user** and open (hardened for localhost). To
share a self-hosted instance across a small team, enable accounts and per-user
scan isolation by setting **`SBVF_AUTH=1`** with a configured database
(`DATABASE_URL`). With the flag unset, nothing changes — no login, scans unscoped.

When enabled:
- the API gains `POST /api/auth/register`, `POST /api/auth/login`,
  `POST /api/auth/logout` and `GET /api/auth/me`; login sets an `HttpOnly`,
  `SameSite=Lax` session cookie (add `SBVF_COOKIE_SECURE=1` behind HTTPS);
- the **first** registered user becomes an **admin**; everyone else is a regular
  user;
- every scan is owned by its creator, and the protected endpoints (history, a
  scan, its AI analysis, Q&A) are **scoped to the owner** — a user sees only their
  own scans, while an admin sees all. Scans created before auth was enabled are
  *unowned* and visible to admins only;
- all protected endpoints require a session (401 otherwise); the audit log is
  admin-only.

Passwords are hashed with `scrypt` and session tokens are stored hashed
(`sbvf/store/auth.py`) — no third-party dependency. This is the backend; the
dashboard **login page is the next step**, so for now drive auth from an API
client:

```bash
C=cookies.txt
curl -sc $C -X POST localhost:8080/api/auth/register \
  -H 'Content-Type: application/json' -d '{"username":"alice","password":"password123"}'
curl -sb $C localhost:8080/api/scans        # only alice's scans
```

## Releasing

Every release ships with a changelog. [`CHANGELOG.md`](CHANGELOG.md) is the single
source of truth (format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning: [SemVer](https://semver.org/spec/v2.0.0.html)). Each feature PR adds its
line under **`## [Unreleased]`**, so the next release's notes accrue as work merges.

**Cutting a release is one PR.** The `/release` skill automates it, or by hand:

1. Move the **`## [Unreleased]`** entries into a new **`## [X.Y.Z] - YYYY-MM-DD`**
   section (leave a fresh empty `Unreleased`) and update the links at the bottom.
2. Bump the version to `X.Y.Z` everywhere it is pinned (a sync test enforces this):
   `__version__` in [`sbvf/__init__.py`](sbvf/__init__.py) (`pyproject.toml` reads it),
   `version` in [`.claude-plugin/plugin.json`](.claude-plugin/plugin.json), and both
   `version` and `packages[0].version` in [`server.json`](server.json).
3. Open a `Release X.Y.Z` PR into `main` from a `release/X.Y.Z` branch and merge it.

On merge, `.github/workflows/release-on-merge.yml` sees the new `__version__` has no
tag yet and then, for that commit: builds and smoke-tests the sdist/wheel, generates
the [CycloneDX](https://cyclonedx.org/) SBOMs (`scripts/make_sbom.py`; the same script
runs in CI on every PR, so a broken SBOM is caught before a tag exists), **creates
the `X.Y.Z` tag and publishes the GitHub Release** (notes = that version's
`CHANGELOG.md` section) with the attested sdist/wheel **and the two SBOMs** attached,
**publishes to PyPI
via Trusted Publishing** (OIDC, no token) with [PEP 740](https://peps.python.org/pep-0740/)
attestations, and finally **publishes `server.json` to the official MCP Registry**
(`.github/workflows/publish-mcp.yml` — it waits for the new version to go live on PyPI,
then authenticates with GitHub Actions OIDC, no secret). A pre-tag guard
(`tests/test_release_manifests.py`) fails the release if the manifest versions disagree
or the README's `mcp-name:` marker is missing. An ordinary merge does not bump
`__version__`, so the workflow is a no-op. It fails loudly if `CHANGELOG.md` has no
matching section, so a release never goes out with empty notes. If a run fails *after*
the tag is created, use **Re-run failed jobs** (not "Re-run all jobs", which would find
the tag and skip publishing); a registry-only failure can instead be retried on its own
via **Actions → Publish to MCP Registry → Run workflow**.

**Manual fallback.** `.github/workflows/release.yml` writes the Release notes for a
hand-pushed tag (`git tag X.Y.Z && git push origin X.Y.Z`) but does **not** publish to
PyPI or the MCP Registry, nor attach the sdist/wheel or SBOMs — upload by hand with
`py -3.12 -m build && py -3.12 -m twine upload dist/*`, then dispatch `publish-mcp.yml`
(or run `mcp-publisher publish`).

**Verifying a release.** Since 1.23.0 each released wheel and sdist carries a GitHub
build-provenance attestation (separate from the PyPI PEP 740 one); verify it with
`gh attestation verify provenra-X.Y.Z-py3-none-any.whl --repo AliIbrahim996/sbvf`.
See [`SECURITY.md`](SECURITY.md) for the disclosure policy and scope.

Automated PyPI publishing requires a one-time Trusted Publisher setup on PyPI — see
[`PUBLISHING.md`](PUBLISHING.md). The MCP Registry publish needs no setup (OIDC, and the
`io.github.AliIbrahim996/*` namespace is granted to this repo's workflows).

## Layout

```
sbvf/        framework: individual, fitness, oracles, algorithms, stats, datasets, experiment
sbvf/sast/   static analyzer: model, detect, php, python_analyzer, js, routes, bridge, repo, engine
testbed/     intentionally-vulnerable apps (bank, blog, shop, wafapp, authapp) + launcher
testbed/sast_samples/  vulnerable source projects for the static analyzer (8 stacks)
ui/          real-time dashboard (SSE server + HTML; dynamic + static tabs)
tests/       unit + integration tests (dynamic + static)
docs/        design documents (kept locally, not tracked)
results/     generated CSV/JSON results
```

## Datasets

The benchmark endpoints are split (stratified) into `TRAIN` (parameter tuning) and
`TEST` (held-out, reported results) in `sbvf/datasets.py`, spanning an easy→hard
difficulty tier so the search's advantage (or lack of it) can be observed honestly.

## Metrics

- **Recall** on vulnerable endpoints and **false-positive rate** on safe endpoints.
- **Evals-to-first-detection** (efficiency), compared pairwise with the non-parametric
  **Mann-Whitney U** test and the **Vargha-Delaney Â12** effect size.

### Static-analysis precision/recall benchmark

The static analyzer is measured against the inline `VULN:` ground-truth markers in
the labelled sample apps under `testbed/sast_samples/` (and the absence of markers
on their safe counterparts). Reproduce it with:

```bash
py -3.12 -m sbvf.sast.benchmark --json results/sast_benchmark.json
```

Current result over the labelled corpus (12 samples, 67 marked lines across PHP
native/Yii/Laravel, Python native/Django/FastAPI/Flask, Node Express/NestJS, a
Django IDOR case, `rules_46` for XXE, JWT, mass assignment and CORS, and `ssti`
for template injection, the last two in PHP, Python and JS):

| metric | value |
|---|---|
| precision | 1.00 |
| recall | 1.00 |
| F1 | 1.00 |

Matching is class-aware with a ±2-line tolerance for marker/sink placement. These
numbers are on a small, curated corpus the analyzer is developed against, so they
measure "no regressions on known cases", not generalisation — the harness is meant
to be re-run on larger external corpora. Rule-based samples (crypto, deserialization,
misconfiguration, error handling, supply chain) use section headers rather than
per-line markers and are reported separately by the tool.

#### CI recall gate

A pull request that makes detection worse should fail the build. The
[`recall-gate` workflow](.github/workflows/recall-gate.yml) runs two offline checks (no
clone, no network) on every PR and on `main`:

1. the **detection probe**, [`tests/test_probe.py`](tests/test_probe.py): five end-to-end
   cases a buyer demo would try (a wrong-class sanitizer, injection through a helper, a
   PHP helper with the connection first, a Flask query parameter, a Laravel
   `$request->input()`), plus safe-twin controls so "found everything" cannot be bought by
   flagging everything;
2. the **labelled benchmark** against the floors in [`benchmarks/gate.json`](benchmarks/gate.json)
   (recall 1.00, precision 0.95): `python -m sbvf.sast.benchmark --gate benchmarks/gate.json`.
   On a miss it exits 1 and names each missed or spurious finding. It also fails if nothing
   was scored, so a wrong samples directory cannot pass vacuously.

The measured numbers go to the job summary and a downloadable report. Changing a floor is
a deliberate, reviewed edit to `gate.json`. The third-party benchmark below needs a network
clone, so it is run by hand rather than gated.

### Third-party benchmark (independent apps)

Because the corpus above is self-labelled, a second harness scans **real,
third-party vulnerable apps** at a pinned commit and reports how many of each app's
*documented* vulnerability classes SBVF recovers:

```bash
py -3.12 -m sbvf.sast.thirdparty_benchmark            # clones + scans each app
py -3.12 -m sbvf.sast.thirdparty_benchmark --only dsvw --json out.json
```

Latest run (see [`benchmarks/thirdparty-results.md`](benchmarks/thirdparty-results.md)):

| App | Stack | Classes | Found | Recall |
|---|---|---|---|---|
| [DVNA](https://github.com/appsecco/dvna) | Node / Express + EJS | 5 | 5 | 1.00 |
| [DSVW](https://github.com/stamparm/DSVW) | Python | 6 | 6 | 1.00 |
| [DVWA](https://github.com/digininja/DVWA) | PHP | 5 | 3 | 0.60 |
| [Juice Shop](https://github.com/juice-shop/juice-shop) | Node / TypeScript | 1 | 1 | 1.00 |
| **Aggregate** | | **17** | **15** | **0.88** |

Recall is over each app's **documented** classes; a class SBVF cannot find is a miss
whatever the cause. DVWA scores 0.60 because SBVF misses two of its five classes —
file inclusion + reflected XSS (both routed through a module `index.php` wrapper that
SBVF's per-file taint does not bridge). PHP open redirect, a former miss, is now
detected after an earlier run of this benchmark surfaced the gap and a PHP
open-redirect sink was added (so the gain is against a known gap, not unseen code).
**DVWA** and **Juice Shop** label their own code, so for the modules that
can be scored that way the harness also counts **true positives on the files the app
marks vulnerable and false positives on the app's fixed version** — the "TP on the
vulnerable version, FP on the fixed version" measure on a third party (DVWA: 11/12
vulnerable files, 1/4 fixed files; Juice Shop: both marked lines,
`routes/login.ts:34` and `routes/search.ts:23`). Those misses and the one false
positive (a validation guard not read as a sanitizer) are recorded with follow-ups in
[`benchmarks/thirdparty-results.md`](benchmarks/thirdparty-results.md). **Precision is
not claimed** on the unlabelled apps (DVNA/DSVW): an unlabelled finding may be a real
undocumented bug, not a false positive. The harness clones each app, so it needs
network and is not run in CI.

#### Head-to-head with Semgrep OSS

`benchmarks/semgrep_compare.py` runs **Semgrep OSS over the same clone** of each app
and scores it with the **same** `match()` and expected-class lists (Semgrep findings
mapped into SBVF's taxonomy by CWE; SBVF's skipped directories excluded from Semgrep
too; image digest-pinned, telemetry off, ruleset `p/default`):

| Tool | Documented-class recall | Labeled TP | Labeled FP |
|---|---|---|---|
| **SBVF** | **15/17 (0.88)** | 13/14 | 1/4 |
| Semgrep OSS 1.189.0 | 10/17 (0.59) | 9/14 | 1/4 |

On **DVWA SBVF scores 3/5 to Semgrep's 2/5** — but that one-class lead is the PHP
open-redirect sink this benchmark prompted (SBVF tied Semgrep at 2/5 before it), and
SBVF's two remaining DVWA gaps are cross-file misses Semgrep also fails to credit, so
it is not a broad PHP-recall edge. This is
recall over the classes **SBVF's taxonomy targets**, not an overall verdict on Semgrep
(which also reported CSRF, cleartext-transmission and other findings outside that
taxonomy, not credited here); it is ruleset-dependent, and Semgrep's parse-error counts
are surfaced. Verified against Semgrep's raw output, one of its "misses" is the
same sink detected under a neighbouring CWE (DVWA's file inclusion, where Semgrep
fires at `fi/source/high.php:7` but tags it CWE-918/SSRF, which the shared map does
not credit as CWE-98), not a true blind spot — the full table, per-miss notes, caveats and CWE map
are in [`benchmarks/thirdparty-results.md`](benchmarks/thirdparty-results.md). Needs
Docker + network.
