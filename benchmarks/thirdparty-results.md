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

**Run date:** 2026-12-16 · PHP parser: `lexer` (the stdlib default; the optional
`sbvf[php]` tree-sitter extra finds additional PHP sinks)

| App | Commit | Stack | Classes | Found | Recall | Findings |
|---|---|---|---|---|---|---|
| [DVNA](https://github.com/appsecco/dvna) | `9ba473add536` | Node / Express + EJS | 5 | 5 | **1.00** | 11 |
| [DSVW](https://github.com/stamparm/DSVW) | `9ca3c9acf3de` | Python (single file) | 6 | 6 | **1.00** | 16 |
| [DVWA](https://github.com/digininja/DVWA) | `5c41a21910ff` | PHP | 5 | 2 | **0.40** | 84 |
| [Juice Shop](https://github.com/juice-shop/juice-shop) | `9fdb1f8f09d1` | Node / TypeScript | 1 | 1 | **1.00** | 43 |
| **Aggregate** | | | **17** | **14** | **0.82** | 154 |

All of each app's documented classes that fall in SBVF's taxonomy are scored; a
class SBVF cannot find is counted as a miss whatever the cause. DVWA's recall is
0.40 because SBVF misses three of its five classes — two to a cross-file-taint
limitation and one to a missing PHP sink (both detailed below). That is a real
number on real code, not a tuned one.

### Labeled true/false positives (self-labeling apps)

DVWA and Juice Shop mark their own vulnerable code, so for them we also count true
positives on the files the app marks vulnerable and false positives on the app's own
fixed version of the same sink — the reviewer's "TP on the vulnerable version, FP on
the fixed version" measure, applied to a third party. (Only DVWA's three modules
whose sink is in the leveled source file can be scored this way; its other two and
all of Juice Shop's are scored as class recall.)

| App | True positives | False positives | How the app labels itself |
|---|---|---|---|
| DVWA | 8 / 12 vulnerable files | 1 / 4 fixed files | `source/{low,medium,high}.php` are vulnerable; `impossible.php` is the fixed version |
| Juice Shop | 2 / 2 marked lines | — (no fixed counterpart to scan) | `// vuln-code-snippet vuln-line` on vulnerable runtime lines |

## What each app contributes

- **DVNA** — SQL injection, command injection, code injection (math.js `eval` /
  `node-serialize` RCE), open redirect, XSS (EJS `<%- %>`). All five recalled.
- **DSVW** — SQL injection, command injection, code injection, path traversal, XSS,
  open redirect. All six recalled.
- **DVWA** — five documented classes:
  - **command injection** (`vulnerabilities/exec/source/*`) — **found**, 3/3
    vulnerable levels.
  - **SQL injection** (`vulnerabilities/sqli` + `vulnerabilities/sqli_blind`) —
    **found**, 5/6 vulnerable levels; the miss is `sqli/source/high.php` (the
    `mysqli_stmt`-prepared variant, where SBVF reports only an info leak, not SQLi).
  - **open redirect** (`vulnerabilities/open_redirect/source/*`) — **missed**. The
    sink `header("location: " . $_GET['redirect'])` is right there in the leveled
    file, but SBVF has no PHP open-redirect sink (it detects open redirect in
    JavaScript — see DVNA — not PHP). Follow-up #1.
  - **file inclusion** (`vulnerabilities/fi/`) — **missed**. `include($file)` is in
    the module's `index.php`, while `$file = $_GET['page']` is in the leveled
    fragment it `require`s; SBVF's per-file taint does not bridge the two. Follow-up
    #3.
  - **reflected XSS** (`vulnerabilities/xss_r/`) — **missed**, for the same cross-file
    reason: the fragment assigns `$html .= … $_GET['name']` and the module's
    `index.php` echoes it through `dvwaHtmlEcho()`. Follow-up #3.
  - **1 false positive** on a fixed file: `exec/source/impossible.php` still flags
    command injection because SBVF does not recognise DVWA's
    `is_numeric`-on-exploded-octets validation as a sanitizer (sibling of the known
    `preg_match` if-guard gap). Follow-up #2.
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
- **"Findings" is a rough noise signal, not a false-positive count.** DVWA's 84 is
  high because the repo ships every vulnerability at four difficulty levels across
  ~20 modules and includes a "View Source" feature that echoes module source (which
  itself trips the XSS rule) — none of that is a precision measurement.

## Known gaps surfaced by this benchmark (follow-ups)

1. **PHP open-redirect detection** — SBVF detects open redirect in JS but not PHP;
   add a `header("Location: " . <tainted>)` sink to the PHP analyzer.
2. **Validation guards read as sanitizers** — `exec/source/impossible.php` (and DVWA
   `bac/medium`) false-positive because `is_numeric` / `preg_match` guards are not
   treated as sanitizing. Already on the backlog.
3. **Cross-file taint** — DVWA routes file inclusion and reflected XSS through a
   module `index.php` wrapper, so the source (`$_GET[...]` in the leveled fragment)
   and the sink (`include` / `dvwaHtmlEcho`) are in different files. SBVF's per-file
   taint misses both. A cross-file/call-graph pass would close this.

## Comparison against Semgrep OSS

To answer the fair follow-up — *how does this compare to an established free scanner?*
— `benchmarks/semgrep_compare.py` runs **Semgrep OSS** over the **same clone** of each
app, translates its findings into SBVF's class taxonomy by CWE, and scores them with
the **same** `match()` function and the **same** expected-class lists. Neither tool is
given an advantage the other lacks:

- **Same checkout, same scorer.** Each app is cloned once; both `scan_path` (SBVF) and
  Semgrep run over that directory, and both are scored identically. SBVF is re-run in
  this pass, not copied from the table above.
- **One CWE → class map, for both tools.** Built by inverting `VULN_INFO`, plus two
  hierarchy synonyms fixed before the run (CWE-77 → command injection, the parent of
  CWE-78; CWE-95 → code injection, eval injection under CWE-94). A Semgrep CWE with no
  entry is **dropped and counted**, never reclassified to flatter either tool.
- **Same file scope.** Semgrep is given `--exclude` for every directory SBVF's engine
  skips, so it earns no free recall from asset/test directories SBVF never scans (e.g.
  Juice Shop's `data/static/codefixes` training snippets).
- **Pinned and offline.** Semgrep ran from a digest-pinned image with telemetry off
  (`--metrics=off`, never `--config auto`) and a named ruleset.

**Run date:** 2026-12-20 · **Semgrep:** 1.189.0 ·
**image:** `semgrep/semgrep@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40` ·
**ruleset:** `p/default` (a spot-check on DSVW compared `p/default`, `p/security-audit`
and `p/python`; `p/default` gave Semgrep its highest recall of the three there, so it is
not a handicapped choice. `--config auto` is not used — it requires telemetry.)

Recall columns count each app's documented classes. The two finding-count columns are
not directly comparable — SBVF's is *all* its findings; Semgrep's is written
`mapped / raw`, where *mapped* is how many Semgrep results carried a CWE in SBVF's
taxonomy and *raw* is Semgrep's total (the rest are classes SBVF has no slot for).

| App | Classes | SBVF recall | Semgrep recall | SBVF findings | Semgrep (mapped/raw) |
|---|---|---|---|---|---|
| DVNA | 5 | **5/5 (1.00)** | 3/5 (0.60) | 11 | 12 / 22 |
| DSVW | 6 | **6/6 (1.00)** | 3/6 (0.50) | 16 | 8 / 13 |
| DVWA | 5 | 2/5 (0.40) | 2/5 (0.40) | 84 | 56 / 84 |
| Juice Shop | 1 | **1/1 (1.00)** | 1/1 (1.00) | 43 | 20 / 49 |
| **Aggregate** | **17** | **14/17 (0.82)** | **9/17 (0.53)** | 154 | 96 / 168 |

On the self-labeling files (DVWA + Juice Shop), scored the same way:

| Tool | True positives | False positives |
|---|---|---|
| SBVF | 10 / 14 marked-vulnerable files | 1 / 4 fixed files |
| Semgrep OSS | 9 / 14 marked-vulnerable files | 1 / 4 fixed files |

What the per-app breakdown shows — checked against Semgrep's raw output at each missed
sink, not inferred:

- **DVNA** — Semgrep (`p/default`) recalls SQLi, open redirect and XSS. Its two
  "missed" classes are more precisely:
  - **command injection** — genuinely not flagged: no Semgrep rule fired on the shell
    sink in `core/appHandler.js`.
  - **code injection** — Semgrep *did* flag DVNA's `node-serialize` RCE sink
    (`appHandler.js:218`), but its rule tags it **CWE-502** (insecure deserialization),
    which maps to a class outside DVNA's documented `code_injection` (CWE-94) list, so
    under the shared CWE map it is not credited. The sink was detected; the CWE differs.
    (DVNA's single Semgrep error is on the `Dockerfile`, not a JS sink.)
- **DSVW** — Semgrep recalls SQLi, command and code injection but genuinely fires no
  rule for **path traversal, XSS or open redirect** anywhere in the single `dsvw.py`
  (0 Semgrep errors); SBVF gets all six.
- **DVWA** — **both tools score 2/5**, but the three misses are not all the same story:
  - **open redirect** — neither tool flags it. Semgrep fired no rule in the
    `open_redirect/source` files, and SBVF has no PHP open-redirect sink (follow-up #1).
    The sink is in the leveled file itself, so this is "no detector," not a cross-file
    problem, for either tool.
  - **file inclusion** — SBVF misses it to cross-file taint (follow-up #3). Semgrep
    *did* fire at `vulnerabilities/fi/source/high.php:7` (`tainted-filename`) but tags it
    **CWE-918** (SSRF), so under the shared CWE map it is not credited as
    `file_inclusion` (CWE-98). Again the sink was detected; the CWE differs.
  - **reflected XSS** — neither tool flags it (Semgrep fired no rule in `xss_r/`).
  - DVWA's 4 Semgrep errors are all on non-source files (`Dockerfile`, a GitHub
    workflow, `docs/pdf.html`), so they cost no documented class.
  The honest takeaway: SBVF's DVWA gaps are **not a unique SBVF weakness** — Semgrep OSS
  `p/default` scores the same 2/5 — but for open redirect and reflected XSS both tools
  simply lack a firing rule, while for file inclusion each tool detects *something* at
  the sink and the difference is how the finding is classified.
- **Juice Shop** — both find the SQLi at the marked lines. Semgrep reported **46 errors**
  on Juice Shop's TypeScript (`PartialParsing` and similar); parse failures lower a
  scanner's recall on the affected files, and the harness records every error's type and
  path (in the `--json` report) so the count is not read as a clean pass.

### Honest reading of this comparison

- **This is recall over the classes SBVF's taxonomy targets, not an overall verdict on
  Semgrep.** Semgrep reported many findings *outside* that taxonomy — CSRF (CWE-352),
  cleartext transmission (CWE-319), weak credential storage (CWE-522), permissions
  (CWE-732) and more (72 of its 168 raw results across the four apps) — which this
  comparison does **not** credit because SBVF has no matching class. A buyer who needs
  those classes should weigh them separately; "0.53" means "of the 17 documented classes
  in SBVF's taxonomy, Semgrep's `p/default` reported 9", not "Semgrep is half as good".
- **Scoring by CWE can undercount a tool that detects the sink but labels it a
  neighbour.** At least two of Semgrep's eight misses (DVNA's `node-serialize` RCE,
  tagged CWE-502 instead of CWE-94; DVWA file inclusion, tagged CWE-918 instead of
  CWE-98) are cases where Semgrep *did* flag the vulnerable sink but under a CWE adjacent
  to the documented class. A same-map comparison cannot credit those without
  reclassifying, which would defeat the point — but the per-app notes above say where it
  happened, so the headline is not mistaken for "Semgrep didn't see it".
- **Results are ruleset-dependent.** A different Semgrep pack (or the metrics-gated
  `auto` config, or Semgrep's paid cross-file engine) would give different numbers. The
  pack, version, image digest and run date are recorded so the run is reproducible.
- **Reproduce:** `py -3.12 benchmarks/semgrep_compare.py --image <digest> --json out.json`
  (needs Docker + network).

## Deferred

SonarQube Community is deferred — it needs a running server and a user-created token.
