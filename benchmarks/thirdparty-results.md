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

## Planned additions (separate PR)

A published comparison against **Semgrep OSS** on the same apps (map Semgrep's
`metadata.cwe` to SBVF classes, pin the ruleset and record its version). SonarQube
Community is deferred — it needs a running server and a user-created token.
