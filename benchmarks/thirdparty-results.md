# SBVF — Third-party benchmark results

Measured by scanning **real, third-party vulnerable applications** (not SBVF's own
testbed) and checking how many of each app's *documented* vulnerability classes
SBVF reports. This is the independent counterpart to the self-graded in-repo
benchmark (`sbvf/sast/benchmark.py`).

**Reproduce:**

```bash
py -3.12 -m sbvf.sast.thirdparty_benchmark                       # all apps
py -3.12 -m sbvf.sast.thirdparty_benchmark --only dvwa --json out.json
```

The harness shallow-clones each app at a pinned commit, scans it with the normal
engine, and deletes the clone. It needs network access, so it is not part of CI.

## Results

**Run date:** 2027-01-02 · SBVF 1.24.0 · PHP parser: `lexer` (the stdlib default;
the optional `sbvf[php]` tree-sitter extra finds additional PHP sinks)

| App | Commit | Stack | Classes | Found | Recall | Findings |
|---|---|---|---|---|---|---|
| [DVNA](https://github.com/appsecco/dvna) | `9ba473add536` | Node / Express + EJS | 5 | 5 | **1.00** | 11 |
| [DSVW](https://github.com/stamparm/DSVW) | `9ca3c9acf3de` | Python (single file) | 6 | 6 | **1.00** | 16 |
| [DVWA](https://github.com/digininja/DVWA) | `5c41a21910ff` | PHP | 5 | 3 | **0.60** | 86 |
| [Juice Shop](https://github.com/juice-shop/juice-shop) | `9fdb1f8f09d1` | Node / TypeScript | 1 | 1 | **1.00** | 43 |
| **Aggregate** | | | **17** | **15** | **0.88** | 156 |

All of each app's documented classes that fall in SBVF's taxonomy are scored; a
class SBVF cannot find is counted as a miss whatever the cause. DVWA's recall is
0.60 because SBVF misses two of its five classes, both to a cross-file-taint
limitation (detailed below). A third class, PHP open redirect, was missed in the
earlier snapshot (recall 0.40) and is now found after a PHP open-redirect sink was
added — a fix this benchmark itself surfaced, so it is improvement against a known
gap, not a result on an unseen app (see the follow-ups).

### Labeled true/false positives (self-labeling apps)

DVWA and Juice Shop mark their own vulnerable code, so for them we also count true
positives on the files the app marks vulnerable and false positives on the app's own
fixed version of the same sink — the reviewer's "TP on the vulnerable version, FP on
the fixed version" measure, applied to a third party. (Only DVWA's three modules
whose sink is in the leveled source file can be scored this way; its other two and
all of Juice Shop's are scored as class recall.)

| App | True positives | False positives | How the app labels itself |
|---|---|---|---|
| DVWA | 11 / 12 vulnerable files | 1 / 4 fixed files | `source/{low,medium,high}.php` are vulnerable; `impossible.php` is the fixed version |
| Juice Shop | 2 / 2 marked lines | — (no fixed counterpart to scan) | `// vuln-code-snippet vuln-line` on vulnerable runtime lines |

## What each app contributes

- **DVNA** — SQL injection, command injection, code injection (math.js `eval` /
  `node-serialize` RCE), open redirect, XSS (EJS `<%- %>`). All five recalled.
- **DSVW** — SQL injection, command injection, code injection, path traversal, XSS,
  open redirect. All six recalled.
- **DVWA** — five documented classes, three found (11/12 marked-vulnerable files,
  1/4 fixed files):
  - **command injection** (`vulnerabilities/exec/source/*`) — **found**, 3/3
    vulnerable levels.
  - **SQL injection** (`vulnerabilities/sqli` + `vulnerabilities/sqli_blind`) —
    **found**, 5/6 vulnerable levels; the miss is `sqli/source/high.php` (the
    `mysqli_stmt`-prepared variant, where SBVF reports only an info leak, not SQLi).
  - **open redirect** (`vulnerabilities/open_redirect/source/*`) — **found**, 3/3
    vulnerable levels. The sink `header("location: " . $_GET['redirect'])` is in the
    leveled file; SBVF now has a PHP open-redirect sink (added after the earlier
    snapshot flagged the gap — follow-up #1, now resolved). It previously detected
    open redirect only in JavaScript (see DVNA).
  - **file inclusion** (`vulnerabilities/fi/`) — **missed**. `include($file)` is in
    the module's `index.php`, while `$file = $_GET['page']` is in the leveled
    fragment it `require`s; SBVF's per-file taint does not bridge the two. Follow-up
    #3.
  - **reflected XSS** (`vulnerabilities/xss_r/`) — **missed**, for the same cross-file
    reason: the fragment assigns `$html .= … $_GET['name']` and the module's
    `index.php` echoes it through `dvwaHtmlEcho()`. Follow-up #3.
  - **1 false positive** on a fixed file: `exec/source/impossible.php` still flags
    command injection because SBVF does not recognise DVWA's
    `is_numeric`-on-exploded-octets validation as a sanitizer (a shape the digit-guard
    recogniser added in follow-up #2 does not yet cover).
- **Juice Shop** — SQL injection at the two runtime lines Juice Shop marks itself,
  `routes/login.ts:34` and `routes/search.ts:23` (string-interpolated
  `sequelize.query`); SBVF's findings land on exactly those lines. Juice Shop's
  NoSQL, prompt-injection and client-side challenges fall outside SBVF's static taint
  classes and are not scored. The deliberately-vulnerable training snippets under
  `data/static/codefixes` sit in an asset directory the engine skips, so they can
  neither satisfy recall nor inflate the finding count.

## What this measures (and what it does not)

- **Recall** is over each app's *documented* vulnerability classes that are in SBVF's
  taxonomy: of those classes, how many SBVF reports at least one finding for.
- **True/false positives** (DVWA, Juice Shop) come from the apps' own
  vulnerable-vs-fixed labels — the closest thing to ground truth without manual
  triage.
- **Precision is not claimed on the unlabelled apps (DVNA/DSVW).** Their code is not
  exhaustively labelled, so a finding with no matching documented class may be a real,
  undocumented bug rather than a false positive.
- **"Findings" is a rough noise signal, not a false-positive count.** DVWA's 86 is
  high because the repo ships every vulnerability at four difficulty levels across
  ~20 modules and includes a "View Source" feature that echoes module source (which
  itself trips the XSS rule) — none of that is a precision measurement.

## Known gaps surfaced by this benchmark (follow-ups)

These gaps were surfaced by earlier runs of this same benchmark; one has since been
fixed and one partly fixed. The recall gain (0.40 → 0.60) is the open-redirect sink
alone — the digit-guard work only removed false positives. Because the fix was chosen
from a gap the benchmark exposed, the DVWA gain is improvement against a known gap on
these apps, not a result measured on previously unseen code — read it that way when
comparing with other tools.

1. **PHP open-redirect detection** — **resolved.** SBVF now detects
   `header("Location: " . <tainted>)` in PHP (it previously found open redirect only
   in JS); DVWA's open-redirect class is recalled as a result.
2. **Validation guards read as sanitizers** — **partially resolved.** `is_numeric` /
   anchored digit-only `preg_match` if-guards are now treated as sanitizers (this
   cleared the DVWA `bac/medium` false positive). `exec/source/impossible.php` still
   false-positives on DVWA's `is_numeric`-on-exploded-octets validation, a shape the
   guard recogniser does not yet cover.
3. **Cross-file taint** — **open.** DVWA routes file inclusion and reflected XSS
   through a module `index.php` wrapper, so the source (`$_GET[...]` in the leveled
   fragment) and the sink (`include` / `dvwaHtmlEcho`) are in different files. SBVF's
   per-file taint misses both. A cross-file/call-graph pass would close this.

## Comparison against free scanners (Semgrep OSS, Bandit, njsscan)

To answer the fair follow-up — *how does this compare to established free scanners?* —
`benchmarks/semgrep_compare.py` runs each comparator over the **same clone** of each app,
translates its findings into SBVF's class taxonomy by CWE, and scores them with the
**same** `match()` function and the **same** expected-class lists. The comparators:

- **Semgrep OSS** — multi-language; runs on all four apps.
- **Bandit** (PyCQA) — Python only; runs on DSVW.
- **njsscan** (OpenSecurity) — JavaScript only; runs on DVNA. It does not scan `.ts`
  (verified against the image), so Juice Shop — whose marked sink is TypeScript — is
  *n/a* for njsscan, not a miss.

No tool is given an advantage another lacks:

- **Same checkout, same scorer.** Each app is cloned once (every app pinned to a full
  SHA); `scan_path` (SBVF) and every applicable comparator run over that directory and
  are scored identically. SBVF is re-run in this pass, not copied from the table above.
- **One CWE → class map, for every tool.** Built by inverting `VULN_INFO`, plus two
  hierarchy synonyms fixed before the run (CWE-77 → command injection, the parent of
  CWE-78; CWE-95 → code injection, eval injection under CWE-94). A CWE with no entry is
  **dropped and counted**, never reclassified to flatter a tool. The one declared
  per-tool exception: Bandit tags its `exec` (B102) and `eval` (B307) rules CWE-78,
  though both are code injection in the interpreter, not OS-command injection, so those
  two test-ids are mapped to `code_injection` — fixed up front, not after seeing results.
- **Same file scope.** Every tool's findings — SBVF's included — pass through one shared
  post-filter that mirrors SBVF's own file selection (`SKIP_DIRS` for every language;
  JS-asset dirs and minified/typing suffixes for JS/TS only). So no comparator earns free
  recall from asset/test directories SBVF never scans (e.g. Juice Shop's
  `data/static/codefixes` training snippets), and for SBVF the filter is a no-op.
- **Language applicability.** A single-language tool is scored only on apps in its
  language; elsewhere it is *n/a*, never a miss. Each tool is compared with SBVF on the
  **same subset** of apps it could scan, so the two recalls share a denominator.
- **One ground-truth alias, declared up front.** DVNA's documented `code_injection` is
  its "math.js eval / node-serialize RCE". A tool that flags the `node-serialize` sink
  tags it **CWE-502** (insecure deserialization) — a real SBVF class, but not DVNA's
  documented one — so it would earn no credit for a bug it genuinely found. So **on DVNA
  only**, an `insecure_deserialization` finding also satisfies `code_injection`, applied
  to every tool including SBVF. CWE-502 is **not** remapped globally. This was fixed
  before the run; it is the reason Semgrep's DVNA recall and aggregate here (4/5, 10/17)
  are one class higher than an earlier Semgrep-only snapshot (3/5, 9/17), which left the
  node-serialize sink uncredited.
- **Pinned tools, recorded run date.** Each image is pinned by digest and run with
  telemetry off. Bandit and njsscan carry their rules in the image; Semgrep fetches
  `p/default` from the registry at run time, and registry packs drift, so the run date is
  recorded. (A spot-check on DSVW compared `p/default`, `p/security-audit` and `p/python`;
  `p/default` gave Semgrep its highest recall there, so it is not a handicapped choice.
  `--config auto` is not used — it requires telemetry.)

**Run date:** 2027-01-02 · **Semgrep** 1.189.0
(`semgrep/semgrep@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40`) ·
**Bandit** 1.9.4 (`ghcr.io/pycqa/bandit/bandit@sha256:c2462cf6…`; its JSON omits its own
version, so this is the image's) · **njsscan** v1.0.2
(`opensecurity/njsscan@sha256:a8059d8d…`).

Recall columns count each app's documented classes. Finding counts are **not** directly
comparable across tools: SBVF's column is *all* its findings; each comparator's is
`mapped / raw`, where *mapped* is how many of its results carried a CWE in SBVF's
taxonomy and *raw* is its total (the rest are classes SBVF has no slot for). `n/a` = the
tool's language does not apply to that app.

| App | Classes | SBVF | Semgrep | Bandit | njsscan | SBVF finds | Semgrep m/r | Bandit m/r | njsscan m/r |
|---|---|---|---|---|---|---|---|---|---|
| DVNA | 5 | **5/5** | 4/5 | n/a | 3/5 | 11 | 12 / 22 | n/a | 10 / 18 |
| DSVW | 6 | **6/6** | 3/6 | 4/6 | n/a | 16 | 12 / 13 | 14 / 23 | n/a |
| DVWA | 5 | **3/5** | 2/5 | n/a | n/a | 86 | 69 / 84 | n/a | n/a |
| Juice Shop | 1 | **1/1** | 1/1 | n/a | n/a | 43 | 27 / 49 | n/a | n/a |

Because the single-language tools cover different apps, the tools are **not** ranked
against one another. Each is compared with SBVF only on the apps it could scan, so the
denominators match:

| Comparator | Apps it covers | Classes | Comparator recall | SBVF on the same apps |
|---|---|---|---|---|
| Semgrep OSS | DVNA, DSVW, DVWA, Juice Shop | 17 | 10/17 (0.59) | **15/17 (0.88)** |
| Bandit | DSVW | 6 | 4/6 (0.67) | **6/6 (1.00)** |
| njsscan | DVNA | 5 | 3/5 (0.60) | **5/5 (1.00)** |

A caveat that keeps this honest: the two apps where a *new* tool applies (DSVW for
Bandit, DVNA for njsscan) are exactly the two where SBVF already scores 1.00, so those
rows flatter the gap. On **DVWA** — still SBVF's weakest app (3/5) — SBVF now leads
Semgrep 3/5 vs 2/5, and neither Bandit nor njsscan applies (PHP). That one-class lead
comes entirely from the PHP open-redirect sink added after an earlier run of this
benchmark showed DVWA missing it (SBVF was 2/5, tied with Semgrep, in the previous
snapshot); it is a gain against a gap this benchmark surfaced, not on unseen code, so
it should not be read as a general recall edge over Semgrep on PHP.

Precision (true/false positives) is only meaningful on the self-labeling apps (DVWA +
Juice Shop), and both are PHP/TypeScript, where Bandit and njsscan are *n/a* — so the
precision table stays SBVF vs Semgrep, and **no precision claim is made on DVNA or DSVW**
(those repos carry no per-file vulnerable/fixed labels):

| Tool | True positives | False positives |
|---|---|---|
| SBVF | 13 / 14 marked-vulnerable files | 1 / 4 fixed files |
| Semgrep OSS | 9 / 14 marked-vulnerable files | 1 / 4 fixed files |

SBVF's row is from this run (DVWA 11/12 + Juice Shop 2/2). Semgrep's row is carried
unchanged from the prior run: at the same pinned image digest Semgrep produced
byte-identical findings, so its labeled precision is unchanged.

What the per-app breakdown shows — checked against each tool's raw output at the missed
sinks, not inferred:

- **DVNA** (SBVF 5/5) — both Semgrep and njsscan flag the `node-serialize` RCE sink
  (`core/appHandler.js:218`); both tag it **CWE-502**, which the declared DVNA alias
  credits as the documented `code_injection`. With that, **Semgrep recalls 4/5** (SQLi,
  open redirect, XSS, code injection) and **njsscan 3/5** (open redirect, XSS, code
  injection). Both still miss **command injection** — genuinely not flagged: no rule
  fired on the shell sink in `core/appHandler.js`. njsscan additionally misses **SQLi**
  (no firing rule) where Semgrep catches it. (DVNA's single Semgrep error is on the
  `Dockerfile`, not a JS sink; njsscan reports 0 errors.)
- **DSVW** (SBVF 6/6) — **Semgrep 3/6** recalls SQLi, command and code injection but
  fires no rule for **path traversal, XSS or open redirect** in the single `dsvw.py`
  (0 errors). **Bandit 4/6** recalls SQLi, command injection, code injection (via the
  declared `eval`/`exec`→code-injection override) and **path traversal** — the last from
  rule **B310** (`urllib.urlopen` with a user-controlled URL, `dsvw.py:7`), a native
  CWE-22 tag; the credit is kept but it is a URL-scheme check, not a filesystem-traversal
  detection. Bandit, a pattern linter, has no rule for DSVW's reflected **XSS** or **open
  redirect**. SBVF gets all six.
- **DVWA** (PHP; Bandit and njsscan *n/a*) — **SBVF 3/5, Semgrep 2/5**; the one-class
  difference and the two shared misses each have their own story:
  - **open redirect** — **SBVF flags it, Semgrep does not.** Semgrep fires no rule in
    the `open_redirect/source` files; SBVF now has a PHP open-redirect sink, added
    after an earlier run of this benchmark showed the gap (follow-up #1). The sink is
    in the leveled file itself, so this was "no detector," not a cross-file problem —
    and open redirect is the one class that separates the two tools here.
  - **file inclusion** — **both are credited as a miss, but Semgrep did detect the
    sink.** SBVF misses it to cross-file taint (follow-up #3). Semgrep *did* fire at
    `vulnerabilities/fi/source/high.php:7`, tagging it **CWE-918** (SSRF), so the
    shared CWE map does not credit it as `file_inclusion` (CWE-98). Were that CWE-918
    hit credited, Semgrep would reach 3/5 and DVWA would be a **tie** (3/5 each, on
    different classes) — so SBVF's lead here rests entirely on the open-redirect sink,
    not on file inclusion.
  - **reflected XSS** — neither tool flags it (Semgrep fired no rule in `xss_r/`; SBVF
    misses it to the same cross-file limitation as file inclusion).
  - DVWA's 4 Semgrep errors are all on non-source files (`Dockerfile`, a GitHub
    workflow, `docs/pdf.html`), so they cost no documented class.
  The honest takeaway: SBVF's 3/5-vs-2/5 edge on DVWA is one class — the open-redirect
  sink this benchmark prompted — and it would vanish if Semgrep's CWE-918 file-inclusion
  hit were credited. SBVF's two remaining gaps (file inclusion, reflected XSS) are both
  cross-file, not a unique weakness; for reflected XSS Semgrep also has no firing rule.
- **Juice Shop** (njsscan *n/a* — no `.ts` support) — SBVF and Semgrep both find the
  SQLi at the marked lines. Semgrep reported **46 errors** on Juice Shop's TypeScript
  (`PartialParsing` and similar); parse failures lower a scanner's recall on the affected
  files, and the harness records every error's type and path (in the `--json` report) so
  the count is not read as a clean pass.

### Honest reading of this comparison

- **This is recall over the classes SBVF's taxonomy targets, not an overall verdict on
  these tools.** Semgrep reported many findings *outside* that taxonomy — CSRF (CWE-352),
  cleartext transmission (CWE-319), weak credential storage (CWE-522), permissions
  (CWE-732) and more (about 48 of its 168 raw results across the four apps) — which this
  comparison does **not** credit because SBVF has no matching class. Bandit likewise
  reports input-validation (CWE-20), weak-random (CWE-330) and error-handling (CWE-703)
  classes SBVF does not model. A buyer who needs those should weigh them separately;
  Semgrep's "0.59" means "of the 17 documented classes in SBVF's taxonomy, `p/default`
  reported 10", not "Semgrep is 0.59 as good".
- **Scoring is by class presence, not location, and by CWE — which can undercount a tool
  that detects the sink but labels it a neighbour.** The DVNA alias above handles one such
  case (node-serialize, CWE-502). One remains: DVWA file inclusion, where Semgrep *did*
  fire at `vulnerabilities/fi/source/high.php:7` (`tainted-filename`) but tagged it
  **CWE-918** (SSRF), adjacent to the documented `file_inclusion` (CWE-98); the shared map
  does not credit it, and no alias is added for it. Bandit's DSVW path-traversal credit is
  the opposite caution — it is a real CWE-22 tag, but from the `urlopen` URL-scheme rule,
  not filesystem traversal. The per-app notes say where each happened, so the headline is
  not mistaken for "the tool didn't see it".
- **Results are ruleset- and version-dependent.** A different Semgrep pack (or the
  metrics-gated `auto` config, or its paid cross-file engine), or a newer Bandit/njsscan
  rule set, would give different numbers. Every image digest, tool version and the run
  date are recorded so the run is reproducible.
- **Reproduce:** `py -3.12 benchmarks/semgrep_compare.py --json out.json` (needs Docker +
  network; images are digest-pinned as defaults). `--only <app>` and `--tools <keys>`
  narrow the run.

## Deferred

SonarQube Community is deferred — it needs a running server and a user-created token.
