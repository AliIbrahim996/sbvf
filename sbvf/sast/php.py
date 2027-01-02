"""Static taint analysis for PHP source (native, Yii, Laravel).

PHP has no parser in the Python standard library, so this module implements a
pragmatic, quote-aware lexer; when the optional ``php`` extra is installed,
:mod:`sbvf.sast.php_ast` supplies function boundaries, parameters and call
arguments from the tree-sitter grammar instead (improvement 4.3). The lexer
strips comments (preserving line numbers),
splits the source into statements while respecting string literals and heredocs,
and tracks tainted variables across assignments. A statement that pushes an
unsanitized tainted value into a dangerous sink (SQL query, echo, shell command,
include, eval) produces a :class:`Finding` at the statement's line.

Taint propagation is flow-insensitive (pass 1 over-approximates every variable
that is ever tainted), but the sink pass is flow-sensitive for *killing* taint:
a variable reassigned an unconditional clean value loses its taint for the
statements that follow (improvement 4.4). The analysis remains intra-file; these
limitations are documented as threats to validity.
"""
from __future__ import annotations

import re
from typing import Callable, List, Optional, Tuple

from . import php_ast
from .model import INJECTION_CLASSES, Finding


# --- Sources (user input), scoped per framework -----------------------------

# Native PHP superglobals and raw input, always considered sources.
NATIVE_SOURCES = [
    (re.compile(r"\$_(GET|POST|REQUEST|COOKIE|FILES)\b"), "$_%s"),
    (re.compile(r"\$_SERVER\[\s*['\"](HTTP_[A-Z_]+|QUERY_STRING|REQUEST_URI|PHP_SELF|PATH_INFO)"),
     "$_SERVER"),
    (re.compile(r"php://input"), "php://input"),
]
# Yii 2 request helpers.
YII_SOURCES = [
    (re.compile(r"Yii::\$app->request->(get|post|getQueryParam|getBodyParam)"), "Yii request"),
    (re.compile(r"\$this->request->(get|post|getQueryParam|getBodyParam)"), "Yii request"),
    (re.compile(r"->getQueryParam\b|->getBodyParam\b"), "Yii request param"),
]
# Yii 1 request helpers: Yii::app()->request->getParam('id') / getQuery / getPost,
# and the same through ->getRequest(). A bare ``->getParam(`` is deliberately NOT a
# source (too generic — many unrelated APIs have a getParam): it must follow the Yii
# request object.
_YII1_REQ = r"Yii::app\(\)\s*->\s*(?:request|getRequest\(\))\s*->\s*(getParam|getQuery|getPost)"
YII1_SOURCES = [
    (re.compile(_YII1_REQ), "Yii 1 request"),
]
# Laravel request helpers.
LARAVEL_SOURCES = [
    (re.compile(r"\$request->(input|get|query|all|post|json|only|except|string|integer|boolean)\b"),
     "Laravel request"),
    (re.compile(r"request\(\)->(input|get|query|all|post|json)\b"), "Laravel request()"),
    (re.compile(r"Input::(get|all|only|post)\b"), "Laravel Input"),
    (re.compile(r"\$request\[\s*['\"]"), "Laravel request array"),
]

# Sanitizers, tied to the vulnerability class(es) each one actually neutralises
# (improvement 4.1). A sanitizer wrapping the tainted token makes the value safe
# *only* for its classes: htmlspecialchars stops XSS but not SQL injection, so
# ``mysqli_query("... " . htmlspecialchars($_GET['x']))`` is still reported.
# Function-style sanitizers wrap their argument in parentheses; the capture group
# names the function so its class set can be looked up.
SANITIZER_FUNCS = re.compile(
    r"\b(htmlspecialchars|htmlentities|intval|floatval|mysqli_real_escape_string|"
    r"real_escape_string|escapeshellarg|escapeshellcmd|basename|filter_var|"
    r"Html::encode|CHtml::encode|CHtml::hiddenField|CActiveForm::validate|"
    r"urlencode|ctype_digit|preg_quote|md5|sha1|e)\s*\(")
# ... while a cast neutralises the value without parentheses: (int) $x
CAST_SAN = re.compile(r"\((?:int|integer|float|double|bool|boolean)\)")

# Which vulnerability classes each sanitizer neutralises. A value that is cast to
# a number or percent-encoded is safe across every injection sink (the full
# INJECTION_CLASSES set); an output/context encoder is safe only for its context.
# Access-control classes (IDOR) are never in a sanitizer set — see model.py.
SANITIZER_CLASSES = {
    "htmlspecialchars": frozenset({"xss"}),
    "htmlentities": frozenset({"xss"}),
    "html::encode": frozenset({"xss"}),
    # Yii 1 (CHtml): encode() is htmlspecialchars; hiddenField() HTML-encodes its
    # value attribute. CActiveForm::validate() returns a JSON string (safe to echo).
    "chtml::encode": frozenset({"xss"}),
    "chtml::hiddenfield": frozenset({"xss"}),
    "cactiveform::validate": frozenset({"xss"}),
    "e": frozenset({"xss"}),                       # Blade/Laravel e() escaper
    "mysqli_real_escape_string": frozenset({"sqli"}),
    "real_escape_string": frozenset({"sqli"}),
    "escapeshellarg": frozenset({"command_injection"}),
    "escapeshellcmd": frozenset({"command_injection"}),
    # basename() strips directories (safe for path/include) and leaves only a file
    # name, which cannot be a full URL or //host, so it also neutralises open redirect.
    "basename": frozenset({"file_inclusion", "path_traversal", "open_redirect"}),
    # A hash of the input is hex with no path separators.
    "md5": frozenset({"file_inclusion", "path_traversal"}),
    "sha1": frozenset({"file_inclusion", "path_traversal"}),
    "urlencode": INJECTION_CLASSES,                # percent-encoding: no raw metachars
    "intval": INJECTION_CLASSES,
    "floatval": INJECTION_CLASSES,
    "ctype_digit": INJECTION_CLASSES,              # numeric validation
    "filter_var": INJECTION_CLASSES,               # validating filter / FILTER_SANITIZE_*
    "preg_quote": frozenset(),                     # regex escaping: not a web-sink sanitizer
}
# A numeric/boolean cast neutralises every injection class.
_CAST_CLASSES = INJECTION_CLASSES

# --- Sinks ------------------------------------------------------------------
# Each entry: (vuln, compiled-regex that matches the sink keyword/call head).
SQLI_SINKS = re.compile(
    r"\b(mysqli_query|mysql_query|pg_query)\s*\(|->(query|exec|prepare)\s*\(|"
    r"->createCommand\s*\(|DB::(select|statement|insert|update|raw)\s*\(|"
    r"->(whereRaw|selectRaw|orderByRaw|havingRaw)\s*\("
)
CMD_SINKS = re.compile(
    r"\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\(")
# include/require only in statement position: not as part of a longer identifier
# ($included), a method/static call (->include, ::include), or (via _blank_strings)
# the bare word inside a string literal (a log message that contains "include").
INCLUDE_SINKS = re.compile(r"(?<![\w$>:])(include|require)(_once)?\b")
CODE_SINKS = re.compile(r"\b(eval|assert|create_function)\s*\(")
# Filesystem-path sinks (path traversal, 1.3 B): a tainted, request-controlled path
# into a file read/write/delete/move operation. Statement-position call heads only
# (the lookbehind rejects ``$obj->file(`` and ``Foo::copy(``).
FILE_SINKS = re.compile(
    r"(?<![\w$>:])(file_get_contents|file_put_contents|readfile|fopen|unlink|"
    r"move_uploaded_file|copy|rename|highlight_file|show_source|parse_ini_file)\s*\(",
    re.I)
# Which argument(s) hold the path. Default is arg 0; move_uploaded_file's attacker-
# influenced argument is the DESTINATION (arg 1) — its source is always the trusted
# upload temp path; copy()/rename() take two paths, either of which may be tainted.
FILE_PATH_ARGS = {"move_uploaded_file": (1,), "copy": (0, 1), "rename": (0, 1)}
# realpath()/str_starts_with-style confinement: resolving a path and then checking it
# stays under a fixed base directory is the documented path-traversal fix, so a
# function that does both suppresses the finding.
_REALPATH = re.compile(r"\brealpath\s*\(")
_PREFIX_CHECK = re.compile(
    r"strpos\s*\([^;]*?\)\s*[!=]==?\s*0|\bstr_starts_with\s*\(|\bstrncmp\s*\(")
# Open redirect (1.3 B): header('Location: ' . $input). Other headers are out of
# scope. Matched in statement position; the "Location:" test runs on the raw arg.
REDIRECT_SINK = re.compile(r"(?<![\w$>:])header\s*\(", re.I)
_LOCATION = re.compile(r"location\s*:", re.I)
# A literal between "Location:" and the first tainted token that still leaves the
# target attacker-controlled (``/`` and ``//`` because ``/``+``/evil`` is off-site,
# a scheme because the host follows). A fixed path like "view.php?id=" is safe.
_REDIR_OPEN_PREFIX = frozenset({"", "/", "//", "http://", "https://"})
# A URL-scheme literal at the head of a file path means a network fetch (SSRF), not
# a filesystem traversal, so it is not flagged by the file sinks. Only real network
# schemes — not php:// / file:// wrappers, which ARE a local-file concern.
_URL_SCHEME_HEAD = re.compile(r"^\s*(?:https?|ftp)://", re.I)
# Per-class source exclusions: an input that does not create this vulnerability by
# itself. $_FILES feeds upload handling (its own CWE-434 class, deferred), not path
# traversal; $_SERVER (PHP_SELF / HTTP_REFERER) is the "go back" / self-link pattern,
# not an open redirect. Skipped and the search continues, so a GET/POST source in the
# same expression still fires.
_SOURCE_EXCLUDE = {
    # $_FILES feeds upload handling (its own CWE-434 class, deferred), not a path;
    # $_SERVER (PHP_SELF / HTTP_REFERER) is the "go back" / self-link pattern, not an
    # open redirect. A mixed expression ('up/'.$_FILES['name'].$_GET['d']) still fires
    # on the $_GET part — the exclusion drops only the excluded source.
    "path_traversal": re.compile(r"\$_FILES\b"),
    "open_redirect": re.compile(r"\$_SERVER\b"),
}
# ``file_get_contents('php://input')`` etc. read the request BODY: a fixed wrapper
# literal with no traversable path. Skipped only when it is the WHOLE path argument;
# body text that then flows into a file path ($d=json_decode(body); readfile($d[f]))
# is still a traversal.
_PHP_INPUT_LITERAL = re.compile(r"""^\s*['"]php://input['"]\s*$""")
# Private markers used while symbolically evaluating a string expression: a tainted
# and an untainted dynamic operand (so the fixed literal prefix can be read off).
_DYN_TAINTED, _DYN_CLEAN = "\x00T", "\x00U"
# Cap on the number of symbolic variants kept while expanding one expression, so a
# value built from several multi-form operands cannot blow up combinatorially.
_VARIANT_CAP = 64
# Classes whose safety is a property of the WHOLE assignment value (a fixed prefix
# position or an excluded-only source), not of one variable in it: decided from the
# full RHS in _taint_rhs, and intersected (not unioned) across a block's two paths.
_WHOLE_RHS_CLASSES = frozenset({"path_traversal", "open_redirect"})
# Server-side template injection (4.6): calls that compile their argument as
# template SOURCE. A generic ->render('view', $data) is not here on purpose: its
# first argument names a template file and the user data is only context.
SSTI_SINKS = re.compile(
    r"->\s*(createTemplate)\s*\(|"                        # Twig Environment::createTemplate
    r"\b(Blade\s*::\s*render)\s*\(|"                      # Laravel 9+ inline Blade
    r"->\s*(fetch|display)\s*\(\s*['\"](?:string|eval):")  # Smarty string:/eval: resource
ECHO_SINKS = re.compile(r"\b(echo|print|printf|print_r|vprintf)\b")
# IDOR (OWASP A01): an Eloquent fetch-by-id on tainted input. Static Model::find
# is Eloquent; of the arrow forms only the Eloquent-specific names are used, so a
# Laravel Collection's in-memory ->find() is not mistaken for a DB object fetch.
IDOR_SINKS = re.compile(r"::\s*(findOrFail|find)\s*\(|->\s*(findOrFail|firstWhere)\s*\(")
# A real ownership/authorization signal that suppresses IDOR, scoped to the
# enclosing function (see _guard_ranges) rather than the whole file.
_PHP_IDOR_GUARD = re.compile(
    r"auth\(\)\s*->|Auth::|\$request->user\(|->where\(\s*['\"](?:user_id|owner_id|owner|user)['\"]|"
    r"\bpolicy\b|->authorize\(|Gate::|->can\(|->middleware\(|->user_id\b")

# Which argument of a call-style sink carries the dangerous value (4.3). Only that
# argument is checked, so a tainted connection handle or a bound-parameter array
# (``DB::select("... ?", [$_GET['id']])``) is not mistaken for an injected query.
# A callable picks the index from the argument count; a sink not listed here is
# checked across its whole argument list, as before.
def _pg_query_arg(n: int) -> int:
    return 1 if n >= 2 else 0          # pg_query([$conn,] $query)


SINK_ARG = {
    "mysqli_query": 1, "mysql_query": 0, "pg_query": _pg_query_arg,
    "query": 0, "exec": 0, "prepare": 0, "createcommand": 0,
    "select": 0, "statement": 0, "insert": 0, "update": 0, "raw": 0,
    "whereraw": 0, "selectraw": 0, "orderbyraw": 0, "havingraw": 0,
    "system": 0, "shell_exec": 0, "passthru": 0, "popen": 0, "proc_open": 0,
    "eval": 0, "assert": 0,
    "createtemplate": 0, "render": 0, "fetch": 0, "display": 0,   # SSTI sinks only
    # Yii 1 ActiveRecord finders: the raw condition/SQL is the first argument.
    "find": 0, "findall": 0, "findbysql": 0, "findallbysql": 0,
    "count": 0, "countbysql": 0, "deleteall": 0, "exists": 0,
    "updateall": 1,                                  # updateAll($attrs, $condition, ..)
    "addcondition": 0,                               # CDbCriteria->addCondition(cond)
}


# A concrete superglobal access, used to recover the request parameter + method
# (e.g. $_GET['id'] -> param "id", method "GET") so the dynamic search can target it.
SUPERGLOBAL_KEY = re.compile(
    r"\$_(GET|POST|REQUEST|COOKIE)\s*\[\s*['\"]([A-Za-z0-9_\-]+)['\"]")
# Laravel request accessors naming a parameter, so framework findings also carry a
# recoverable (param, method) and become dynamically confirmable (improvement 4.5):
#   $request->input('name') / ->query('q') / ->post('x') / request('y') / $request['z']
LARAVEL_METHOD_KEY = re.compile(
    r"(?:\$request|\$this->request|request\(\))\s*->\s*"
    r"(input|get|query|post|json|string|integer|boolean)\s*\(\s*['\"]([\w\-]+)['\"]")
LARAVEL_FACADE_KEY = re.compile(
    r"Input::\s*(get|input|post|query)\s*\(\s*['\"]([\w\-]+)['\"]")
LARAVEL_ARRAY_KEY = re.compile(r"\$request\s*\[\s*['\"]([\w\-]+)['\"]")
# Yii 1 request accessor naming a parameter, for the same (param, method) recovery:
#   Yii::app()->request->getQuery('id') -> ("id", "GET")
YII1_METHOD_KEY = re.compile(_YII1_REQ + r"\s*\(\s*['\"]([\w\-]+)['\"]")

# --- Yii 1 ActiveRecord / CDbCriteria SQL sinks (status check 1.3 A) ----------
# A variable assigned ``new CDbCriteria`` whose raw-SQL property or addCondition()
# receives a tainted, dynamically-built string is a SQL injection. Parameterised
# use ($c->condition = "n=:n"; $c->params = ...) stays safe (not dynamic).
# Raw-SQL CDbCriteria property/key names (the ones that take literal SQL). The
# ``params`` key is NOT here — it is the safe, bound side.
CRITERIA_SQL_KEYS = "condition|order|group|having|join|select"
CRITERIA_NEW = re.compile(r"(\$\w+)\s*=\s*new\s+CDbCriteria\b")
CRITERIA_PROP = re.compile(
    r"(\$\w+)\s*->\s*(" + CRITERIA_SQL_KEYS + r")\s*\.?=(?!=)")
CRITERIA_ADD = re.compile(r"(\$\w+)\s*->\s*addCondition\s*\(")
# A raw-SQL key inside an array/criteria literal: 'condition' => <value>. Its value
# (up to the next top-level key or the end) is the injectable part; 'params' is not.
CRITERIA_ARRAY_KEY = re.compile(r"['\"](" + CRITERIA_SQL_KEYS + r")['\"]\s*=>")
# A variable assigned an ActiveRecord class instance via ``X::model()``.
MODEL_VAR = re.compile(r"(\$\w+)\s*=\s*\w+::\s*model\s*\(\s*\)")
# Yii 1 ActiveRecord finders that take a raw string condition (or raw SQL). They are
# only treated as SQL sinks when the receiver is an AR model (``X::model()->`` or a
# variable assigned from ``X::model()``), so an in-memory ``collect($x)->find()`` or
# a repository ``$repo->find()`` in other code is not mistaken for a query.
YII_AR_SINK = re.compile(
    r"->\s*(find|findAll|findBySql|findAllBySql|count|countBySql|deleteAll|updateAll|exists)\s*\(")
_AR_MODEL_RECEIVER = re.compile(r"(?:::\s*model\s*\(\s*\)|(\$\w+))\s*$")

# foreach ($expr as [$k =>] $v): the loop variables inherit the taint of $expr, so
# ``foreach ($_POST['ids'] as $i) { ... $i ... }`` taints $i (never a taint kill).
FOREACH_HEAD = re.compile(
    r"foreach\s*\(\s*(.+?)\s+as\s+(?:(\$\w+)\s*=>\s*)?(\$\w+)\s*\)")
# foreach over a numeric/escaping map of the array yields sanitized values, e.g.
# ``foreach (array_map('intval', $_POST['ids']) as $i)``.
FOREACH_SANITIZED = re.compile(
    r"^\s*array_map\s*\(\s*['\"](intval|floatval|abs|htmlspecialchars|urlencode)['\"]")


class PhpAnalyzer:
    def __init__(self, framework: str = "php-native"):
        self.framework = framework
        self.sources = list(NATIVE_SOURCES)
        if framework == "yii":
            self.sources += YII_SOURCES + YII1_SOURCES
        elif framework == "laravel":
            self.sources += LARAVEL_SOURCES
        else:  # native: still allow Yii/Laravel helpers to be recognised if present
            self.sources += YII_SOURCES + YII1_SOURCES + LARAVEL_SOURCES

    # --- public -------------------------------------------------------------

    def analyze(self, rel_path: str, source: str,
                on_source: Optional[Callable] = None,
                seed_params: Optional[List[str]] = None) -> List[Finding]:
        self._rel = rel_path
        self._lines = source.splitlines()
        self._on_source = on_source
        # Structural facts from tree-sitter when available (4.3); None -> lexer.
        self._tree = None if rel_path.endswith(".blade.php") else php_ast.parse(source)
        self.parser_used = "treesitter" if self._tree is not None else "lexer"
        self._sanitized = {}    # "$var" -> frozenset of classes it is already safe for
        self._origin = {}       # "$var" -> (param, method) of its originating input
        self._var_rhs = {}      # "$var" -> last assigned RHS text (one-hop prefix check)
        self._sourced = set()   # (var, line) already reported to on_source (dedupe)
        self._active_guard_subjects = set()   # digit-validated subjects at the current stmt
        self._guard_only = {}                 # var -> desc: clean ONLY via a digit guard (IDOR still fires)
        findings: List[Finding] = []
        if not hasattr(self, "_summaries"):
            self._summaries = {}

        statements = list(self._statements(source))

        if seed_params is None:
            # Top-level file analysis: learn inter-procedural summaries first
            # (improvement 4.2) so call sites below can use them.
            self._summaries = {}
            self._build_summaries(source)

        # Per-function taint scoping. A local variable tainted inside one function
        # must not leak into a sibling function (that produced cross-method false
        # positives — e.g. a ``$id`` tainted in one controller action flagged a
        # clean ``$id`` in another). Statements are split into the file scope and
        # one scope per NAMED function body; closures / ``fn`` stay with the
        # enclosing scope so ``use``/arrow capture keep working. Each scope carries
        # its own taint/sanitized/origin, and only variables declared ``global``
        # cross between a function and the file scope.
        scopes = self._split_scopes(statements)        # [(sid, [stmts], [globals])]
        all_globals = set()
        for _sid, _st, gns in scopes:
            all_globals |= set(gns)
        # Summary sub-analysis seeds every parameter as a symbolic source so we can
        # see which ones reach a sink / flow to the return value; seeds go into the
        # file scope (sid 0 = the analysed body's top level).
        param_seed = {p: (f"parameter '{p}'", frozenset(), (p, "PARAM"))
                      for p in (seed_params or [])}

        self._guard_ranges = self._compute_guard_ranges(source)
        self._file_guarded = bool(_PHP_IDOR_GUARD.search(source))
        # Path-traversal confinement (realpath + a prefix/base check), per function.
        self._realpath_ranges = self._compute_realpath_ranges(source)
        self._file_realpath = bool(_REALPATH.search(source) and _PREFIX_CHECK.search(source))
        # Enclosing function/method name per line, so a finding can be tied to the
        # controller method that holds it (needed for Laravel route recovery, 4.5).
        self._func_ranges = self._compute_func_ranges(source)
        # Variables assigned ``new CDbCriteria`` (a raw-SQL property/addCondition on
        # one is a Yii 1 SQL sink) and variables assigned ``X::model()`` (an AR
        # finder on one is a query). Built per statement — the lexer has already
        # stripped comments, so an apostrophe in a comment cannot blank across lines.
        self._criteria_vars = set()
        self._model_vars = set()
        for _line, _depth, stmt in statements:
            b = self._blank_strings(stmt)
            self._criteria_vars.update(CRITERIA_NEW.findall(b))
            self._model_vars.update(MODEL_VAR.findall(b))

        # Phase 1 (discovery): per-scope flow-insensitive taint, iterated so values
        # a function declares ``global`` propagate to and from the file scope.
        state = {}                 # sid -> (tainted, sanitized, origin, var_rhs)
        file_globals = {}          # global-declared var -> (src, sanitized, origin)
        for _ in range(6):
            grew = False
            for sid, stmts, gnames in scopes:
                scope_seed = dict(param_seed) if sid == 0 else {}
                imports = all_globals if sid == 0 else set(gnames)
                for g in imports:
                    if g in file_globals:
                        scope_seed[g] = file_globals[g]
                t, s, o, vr = self._discover_scope(stmts, scope_seed)
                state[sid] = (t, s, o, vr)
                exports = all_globals if sid == 0 else set(gnames)
                for g in exports:
                    if g in t and g not in file_globals:
                        file_globals[g] = (t[g], s.get(g, frozenset()),
                                           o.get(g, (g, "GET")))
                        grew = True
            if not grew:
                break

        # Phase 2 (sink check): flow-sensitive (improvement 4.4), per scope, each
        # with its own live taint seeded from phase 1. A clean reassignment kills
        # taint for the statements that follow; a block is entered with a copy and
        # unioned back on exit, so a kill buried in a conditional does not leak out.
        for sid, stmts, _g in scopes:
            tainted, self._sanitized, self._origin, self._var_rhs = state[sid]
            self._flow_check(stmts, tainted, findings)

        # Restore the file scope for the two file-wide passes below.
        _file_tainted, self._sanitized, self._origin, self._var_rhs = state[0]

        # For a summary sub-analysis, record whether the function returns a value
        # tainted by a real input source (not merely one of its parameters). Read
        # only the file scope (its own body statements and taint).
        if seed_params is not None:
            file_stmts = next(st for sid, st, _g in scopes if sid == 0)
            self._returns_source = self._compute_returns_source(
                file_stmts, _file_tainted)

        # Blade raw-echo ({!! $x !!}) for Laravel template files (file scope).
        if rel_path.endswith(".blade.php"):
            self._check_blade(source, _file_tainted, findings)

        findings.sort(key=lambda f: (f.line, f.vuln, f.sink))
        return findings

    def _split_scopes(self, statements):
        """Split the statement stream into the file scope (sid 0) and one scope per
        NAMED function/method body, using the ``(line, depth, stmt)`` structure
        rather than a source-line regex (which would mis-scope inline ``<script>``
        in a view, a ``}`` inside a string, or two scopes sharing a line). A named
        function header at depth d opens a scope whose body is every statement at
        depth > d, until depth returns to <= d. Anonymous ``function``/``fn``
        closures do not open a scope, so their ``use``/arrow captures stay in the
        enclosing scope. Returns ``[(sid, [stmts], [global_var_names])]``, file
        scope first, each function's ``global $x`` declarations collected."""
        header = re.compile(
            r"^\s*(?:(?:public|private|protected|static|final|abstract)\s+)*"
            r"function\s*&?\s*\w+\s*\(")
        gdecl = re.compile(r"\bglobal\s+(\$\w+(?:\s*,\s*\$\w+)*)")
        scopes = {0: []}
        gnames = {0: []}
        stack = []                 # (sid, open_depth)
        counter = 0
        for line, depth, stmt in statements:
            while stack and depth <= stack[-1][1]:
                stack.pop()
            cur = stack[-1][0] if stack else 0
            scopes[cur].append((line, depth, stmt))
            blanked = self._blank_strings(stmt)
            gm = gdecl.search(blanked)
            if gm:
                for v in re.findall(r"\$\w+", gm.group(1)):
                    if v not in gnames[cur]:
                        gnames[cur].append(v)
            if header.match(blanked):
                counter += 1
                scopes[counter] = []
                gnames[counter] = []
                stack.append((counter, depth))
        return [(sid, scopes[sid], gnames[sid]) for sid in sorted(scopes)]

    def _discover_scope(self, stmts, seed):
        """Phase-1 flow-insensitive taint for one scope. ``seed`` maps a variable to
        ``(src, sanitized_classes, origin)`` for parameters (summary analysis) and
        imported globals. Returns ``(tainted, sanitized, origin)`` for the scope;
        emits no findings."""
        tainted, sanitized, origin, var_rhs = {}, {}, {}, {}
        for v, (src, san, org) in seed.items():
            tainted[v], sanitized[v], origin[v] = src, san, org
        self._sanitized = sanitized      # _taint_rhs reads self._sanitized
        self._origin = origin            # _remember_origin writes self._origin
        self._var_rhs = var_rhs          # per-scope: $var -> [plain-= RHS texts]
        changed, guard = True, 0
        while changed and guard < 20:
            changed, guard = False, guard + 1
            for line, _depth, stmt in stmts:
                if self._foreach_taint(stmt, tainted, sanitized, record_origin=True):
                    changed = True
                    continue
                # A real assignment ($var = ... or $var .= ...), not a comparison:
                # the (?!=) lookahead rejects == / === so `$x == $_GET['y'];` is
                # not mistaken for `$x = ...`.
                m = re.match(r"\s*(\$\w+)\s*(\.)?=(?!=)\s*(.+)", stmt)
                if not m:
                    continue
                var, append, rhs = m.group(1), m.group(2), m.group(3)
                if not append:              # plain '=' sets the value's start prefix
                    rhs_c = rhs.rstrip("; ")
                    if rhs_c not in var_rhs.setdefault(var, []):
                        var_rhs[var].append(rhs_c)
                src, san = self._taint_rhs(rhs, tainted)
                if src and var not in tainted:
                    tainted[var] = src
                    sanitized[var] = san
                    self._remember_origin(var, rhs)
                    changed = True
                    key = (var, line)
                    if self._on_source and key not in self._sourced:
                        self._sourced.add(key)
                        self._on_source(src, line)
        return tainted, sanitized, origin, var_rhs

    # --- inter-procedural summaries (improvement 4.2) -----------------------

    def _extract_functions(self, source: str):
        """{name: (params, body_text)} for each user-defined PHP function."""
        if getattr(self, "_tree", None) is not None:
            return {f.name: (f.params, f.body) for f in self._tree.functions()}
        funcs = {}
        for m in re.finditer(r"function\s+(\w+)\s*\(([^)]*)\)[^{;]*\{", source):
            params = [pm.group(1) for pm in re.finditer(r"(\$\w+)", m.group(2))]
            depth, i, n = 1, m.end(), len(source)      # m.end() is just past '{'
            while i < n and depth:
                c = source[i]
                if c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                i += 1
            body = source[m.end():i - 1] if depth == 0 else source[m.end():i]
            funcs[m.group(1)] = (params, body)
        return funcs

    def _build_summaries(self, source: str):
        """Fixpoint over every function: record returns_source (hands back user
        input) and sink_params (a parameter reaches a sink). Iterated so one
        helper calling another converges."""
        funcs = self._extract_functions(source)
        for name, (params, _body) in funcs.items():
            self._summaries[name] = {"params": params, "returns_source": False,
                                     "sink_params": set()}
        for _ in range(8):
            changed = False
            for name, (params, body) in funcs.items():
                rs, sp = self._summarize_func(params, body)
                cur = self._summaries[name]
                if rs != cur["returns_source"] or sp != cur["sink_params"]:
                    cur["returns_source"], cur["sink_params"] = rs, sp
                    changed = True
            if not changed:
                break

    def _summarize_func(self, params, body):
        """Summarize a function body, using the shared summaries for any helper it
        calls. Returns ``(returns_source, sink_params)``.

        Each parameter is seeded as taint *independently* rather than all at once,
        so a sink's dangerous argument is attributed to the right parameter. With
        all parameters tainted together, a call like ``mysqli_query($c, "…".$v)``
        would attribute the SQLi to whichever tainted name appears first in the
        call region — the connection ``$c`` — and miss ``$v``. Seeding one at a
        time isolates the parameter actually responsible for each sink, which is
        what the call-site position mapping in ``_check_helper_sinks`` needs.
        """
        sink_params = set()
        for p in params:
            sub = PhpAnalyzer(self.framework)
            sub._summaries = self._summaries           # share for transitive calls
            found = sub.analyze("<summary>", "<?php\n" + body, seed_params=[p])
            for f in found:
                if f.method == "PARAM" and f.param == p:
                    sink_params.add((p, f.vuln))
        # returns_source is about returning a real input source, independent of the
        # parameters, so one empty-seed pass is enough (and cheaper than per-param).
        sub = PhpAnalyzer(self.framework)
        sub._summaries = self._summaries
        sub.analyze("<summary>", "<?php\n" + body, seed_params=[])
        return getattr(sub, "_returns_source", False), sink_params

    def _compute_returns_source(self, statements, tainted) -> bool:
        for _line, _depth, stmt in statements:
            rm = re.match(r"return\b\s*(.+)", stmt)
            if not rm:
                continue
            expr = rm.group(1)
            if self._taint_in(expr, tainted, None) and self._endpoint_for(expr)[1] != "PARAM":
                return True
        return False

    def _call_returns_source(self, text: str) -> Optional[str]:
        """Source description if *text* calls a local helper that returns user
        input (improvement 4.2)."""
        for m in re.finditer(r"(?<![\w>$:])(\w+)\s*\(", text):
            s = getattr(self, "_summaries", {}).get(m.group(1))
            if s and s["returns_source"]:
                return f"user input (returned by {m.group(1)}())"
        for m in self._METHOD_WRAP.finditer(text):
            s = getattr(self, "_summaries", {}).get(m.group(1))
            if s and s["returns_source"]:
                return f"user input (returned by {m.group(1)}())"
        return None

    @staticmethod
    def _scan_code(s: str, start: int = 0):
        """Yield ``(i, s[i])`` for each character of *s* at or after *start* that is
        part of the CODE — outside the CONTENTS of ``'...'`` / ``"..."`` string
        literals. Both quote delimiters of a literal ARE yielded (they bound code);
        the characters inside it, and each backslash-escape pair, are skipped, so an
        escaped quote does not end the literal early. Scanning begins at *start* with
        no string open, so a caller that resumes mid-statement sees exactly the quote
        state the old per-walker loops did when they started at an offset.

        This is the one low-level scan the quote/bracket walkers below share; each
        keeps its own bracket set, depth and stop rule. It is NOT a PHP lexer: it
        runs on statement text the lexer (`_statements`) has already produced —
        comments stripped — and treats a heredoc body that text may still contain as
        ordinary code, exactly as the escape-aware walkers already did."""
        i, n = start, len(s)
        while i < n:
            ch = s[i]
            if ch == "'" or ch == '"':
                yield i, ch                        # opening quote (code)
                q = ch
                i += 1
                while i < n and s[i] != q:
                    i += 2 if s[i] == "\\" else 1   # skip an escape pair as a unit
                if i < n:
                    yield i, q                     # closing quote (code)
                    i += 1
                continue
            yield i, ch
            i += 1

    @staticmethod
    def _split_args(s: str):
        """Split a call's argument list on top-level commas (quote/paren aware,
        backslash escapes honoured — see ``_scan_code``). An escaped quote inside a
        string argument does not end it early, so a comma inside that string cannot
        split the call."""
        args, depth, last = [], 0, 0
        for i, ch in PhpAnalyzer._scan_code(s):
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            elif ch == "," and depth == 0:
                args.append(s[last:i].strip())
                last = i + 1
        tail = s[last:].strip()
        if tail:
            args.append(tail)
        return args

    def _call_args(self, region: str):
        """Argument texts of a ``(...)`` region: the real grammar when tree-sitter
        is on, else the quote/paren-aware splitter."""
        if getattr(self, "_tree", None) is not None:
            args = php_ast.split_args(region)
            if args is not None:
                return args
        inner = region[1:-1] if region.endswith(")") else region[1:]
        return self._split_args(inner)

    def _sink_arg(self, region: str, sink: str) -> str:
        """Narrow a call sink's argument region to the dangerous argument (4.3).
        Falls back to the whole region for an unlisted sink, a non-call form, or
        too few arguments."""
        pick = SINK_ARG.get(re.sub(r"^.*(?:->|::)", "", sink).strip().lower())
        if pick is None or not region.startswith("("):
            return region
        args = self._call_args(region)
        idx = pick(len(args)) if callable(pick) else pick
        return args[idx] if idx < len(args) else region

    def _criteria_sql_part(self, region: str):
        """The injectable (raw-SQL) portion of a criteria/finder argument:

        - a plain string or variable condition -> the region itself;
        - an ``array(...)`` / ``[...]`` literal -> the concatenated values of its
          raw-SQL keys (condition/order/..., never ``params``), or ``None`` when it
          has none (a bound-only array is safe)."""
        r = region.strip()
        if r.startswith("(") and r.endswith(")"):
            r = r[1:-1].strip()
        if r.startswith("array(") or r.startswith("["):
            # Match keys on the original text: the keys are themselves string
            # literals, so blanking would erase them.
            parts = [self._array_value_after(r, km.end())
                     for km in CRITERIA_ARRAY_KEY.finditer(r)]
            return " ".join(parts) if parts else None
        return region

    @staticmethod
    def _array_value_after(s: str, start: int) -> str:
        """The value expression beginning at *start*, up to the next top-level comma
        or closing bracket (quote/escape-aware via ``_scan_code``), so
        ``'condition' => "n=" . $x`` yields ``"n=" . $x``."""
        depth, end = 0, len(s)
        for i, ch in PhpAnalyzer._scan_code(s, start):
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                if depth == 0:
                    end = i
                    break
                depth -= 1
            elif ch == "," and depth == 0:
                end = i
                break
        return s[start:end]

    def _str_tokens(self, expr: str):
        """Ordered ``('lit', text)`` / ``('dyn', expr)`` parts of a PHP string
        expression: top-level ``.`` concatenation plus the ``$var`` / ``{$expr}``
        interpolations inside a double-quoted string. ``'a: ' . $x`` ->
        ``[('lit','a: '), ('dyn','$x')]``; ``"a: $u?z"`` -> ``[('lit','a: '),
        ('dyn','$u'), ('lit','?z')]``."""
        out, i, n, depth, buf = [], 0, len(expr), 0, []

        def flush():
            t = "".join(buf).strip()
            if t:
                out.append(("dyn", t))
            buf.clear()

        while i < n:
            c = expr[i]
            if c in "'\"" and depth == 0:
                flush()
                q = c
                i += 1
                lit = []
                while i < n:
                    d = expr[i]
                    if d == "\\" and q == '"':
                        lit.append(expr[i:i + 2])
                        i += 2
                        continue
                    if d == q:
                        i += 1
                        break
                    if q == '"' and expr[i:i + 2] == "${":
                        # ``${name}`` curly interpolation -> the variable $name.
                        out.append(("lit", "".join(lit)))
                        lit = []
                        j = expr.find("}", i)
                        j = j if j != -1 else n - 1
                        out.append(("dyn", "$" + expr[i + 2:j]))
                        i = j + 1
                        continue
                    if q == '"' and d == "$":
                        vm = re.match(r"\$\w+(?:\s*\[[^\]]*\])*", expr[i:])
                        if not vm:
                            lit.append(d)         # a lone ``$`` (e.g. ``"...$"``)
                            i += 1
                            continue
                        out.append(("lit", "".join(lit)))
                        lit = []
                        out.append(("dyn", vm.group(0)))
                        i += len(vm.group(0))
                        continue
                    if q == '"' and expr[i:i + 2] == "{$":
                        out.append(("lit", "".join(lit)))
                        lit = []
                        j = expr.find("}", i)
                        j = j if j != -1 else n - 1
                        out.append(("dyn", expr[i + 1:j]))
                        i = j + 1
                        continue
                    lit.append(d)
                    i += 1
                out.append(("lit", "".join(lit)))
                continue
            if c in "([{":
                depth += 1
                buf.append(c)
            elif c in ")]}":
                depth -= 1
                buf.append(c)
            elif c == "." and depth == 0:
                flush()
            else:
                buf.append(c)
            i += 1
        flush()
        return out

    def _symbolic_variants(self, expr, tainted, vuln, depth=0):
        """Every possible symbolic form of *expr*: its literal text with each dynamic
        operand replaced by a marker (``_DYN_TAINTED`` / ``_DYN_CLEAN``). A lone
        ``$var`` is resolved one hop into ALL of its live assignments, and a ternary
        into both of its branches, so a value that is safe on one path and unsafe on
        another yields one variant per path. Returns a de-duplicated list of strings,
        so a caller can fire if ANY variant is unsafe."""
        br = self._ternary_branches(expr)
        if br:
            out = (self._symbolic_variants(br[0], tainted, vuln, depth)
                   + self._symbolic_variants(br[1], tainted, vuln, depth))
            return list(dict.fromkeys(out))
        results = [""]
        for kind, val in self._str_tokens(expr):
            if kind == "lit":
                results = [r + val for r in results]
                continue
            subs = self._operand_variants(val, tainted, vuln, depth)
            results = [r + s for r in results for s in subs]
            if len(results) > _VARIANT_CAP:
                results = self._cap_variants(results)
        return list(dict.fromkeys(results))

    @staticmethod
    def _cap_variants(results):
        """Bound the symbolic cross-product without dropping the only unsafe witness.
        Callers look at the text up to and including the first marker and whether the
        variant carries any taint, so the variants are deduped on exactly that key and
        the tainted ones are ordered first before the slice — a plain ``[:cap]`` keeps
        only the first prefixes and could discard every open/tainted variant."""
        def key(s):
            i = s.find("\x00")
            through = s if i < 0 else s[:i + 2]     # marker is two chars (\x00T/\x00U)
            return (through, _DYN_TAINTED in s)
        seen = {}
        for s in results:
            seen.setdefault(key(s), s)
        uniq = sorted(seen.values(), key=lambda s: 0 if _DYN_TAINTED in s else 1)
        return uniq[:_VARIANT_CAP]

    def _operand_variants(self, val, tainted, vuln, depth):
        """Marker variants for one dynamic operand. A fully parenthesised operand —
        an inline ``(cond ? a : b)`` in a concatenation — is unwrapped and evaluated
        at the same depth so the ternary is split. A bare ``$var`` that has recorded
        (flow-live) assignments expands into each assignment's variants; a variable
        with NO recorded assignment (a parameter, a foreach/merge source) is taken as
        its live-taint marker, i.e. 'whatever value reached here'."""
        inner = self._strip_enclosing_parens(val)
        if inner is not None:
            return self._symbolic_variants(inner, tainted, vuln, depth)
        if depth < 1 and re.fullmatch(r"\$\w+", val) and val in self._var_rhs:
            variants = []
            for rhs in self._var_rhs[val]:
                variants += self._symbolic_variants(rhs, tainted, vuln, depth + 1)
            variants = list(dict.fromkeys(variants))
            return variants or [_DYN_CLEAN]
        return [_DYN_TAINTED if self._taint_in(val, tainted, vuln) else _DYN_CLEAN]

    @staticmethod
    def _strip_enclosing_parens(val: str):
        """The inside of *val* when it is exactly one parenthesised group, else None.
        ``(a ? b : c)`` -> ``a ? b : c``; a cast ``(int)$x`` returns None because its
        opening paren closes before the end, and so does ``(a).(b)``. Quote/escape
        handling comes from ``_scan_code``."""
        s = val.strip()
        if len(s) < 2 or s[0] != "(" or s[-1] != ")":
            return None
        depth = 0
        for i, c in PhpAnalyzer._scan_code(s):
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    return s[1:-1] if i == len(s) - 1 else None
        return None

    def _ternary_branches(self, expr: str):
        """(then, else) of a top-level ternary in *expr*, or None. ``a ? b : c`` ->
        ``(b, c)``; the Elvis form ``a ?: c`` -> ``(a, c)``. Nested ``?:`` and ``??``
        and any ``?``/``:`` inside brackets or strings are skipped, so only the
        outermost conditional is split."""
        q = self._top_level_index(expr, "?")
        if q is None:
            return None
        colon = self._top_level_index(expr, ":", start=q + 1, skip_qmarks=True)
        if colon is None:
            return None
        then = expr[q + 1:colon].strip()
        els = expr[colon + 1:].strip()
        if not then:                       # Elvis: ``a ?: c`` keeps the condition
            then = expr[:q].strip()
        return then, els

    @staticmethod
    def _top_level_index(expr, ch, start=0, skip_qmarks=False):
        """Index of the first *ch* at bracket/quote depth 0 at or after *start*, or
        None. ``?`` and ``??`` are not matched when looking for ``?``; with
        skip_qmarks, each intervening top-level ``?`` consumes one later ``:`` (so a
        nested ternary's colon is skipped). String contents and backslash escapes are
        skipped by ``_scan_code``; a ``??``/``::`` pair is stepped over via the
        previous-character look-back."""
        depth, pending = 0, 0
        for i, c in PhpAnalyzer._scan_code(expr, start):
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
            elif depth == 0:
                if ch == "?" and c == "?":
                    if expr[i:i + 2] == "??" or (i > start and expr[i - 1] == "?"):
                        continue
                    return i
                if ch == ":" and c == ":":
                    # ``::`` is a scope-resolution operator (Foo::bar), not a ternary
                    # colon — step over both characters.
                    if expr[i:i + 2] == "::" or (i > start and expr[i - 1] == ":"):
                        continue
                if skip_qmarks and c == "?" and expr[i:i + 2] != "??":
                    pending += 1
                elif c == ch:
                    if pending:
                        pending -= 1
                    else:
                        return i
        return None

    @staticmethod
    def _variant_open_tainted(sym: str, after: int = 0) -> bool:
        """True when, from offset *after*, the fixed literal up to the first dynamic
        marker is an open redirect prefix AND that marker is the tainted one."""
        rest = sym[after:]
        cut = rest.find("\x00")
        if cut == -1:
            return False
        return (rest[:cut].strip().lower() in _REDIR_OPEN_PREFIX
                and rest[cut:cut + 2] == _DYN_TAINTED)

    def _path_is_url_fetch(self, region: str, tainted: dict) -> bool:
        """True when the tainted path is a network fetch (SSRF), not a filesystem
        traversal: EVERY variant that carries taint begins with a real network scheme
        (``http(s)://`` / ``ftp://``). php:// and file:// wrappers are a local-file
        concern and do not count. If one tainted variant is a local path, it fires."""
        tainted_variants = [s for s in self._symbolic_variants(region, tainted, "path_traversal")
                            if _DYN_TAINTED in s]
        if not tainted_variants:
            return False
        return all(_URL_SCHEME_HEAD.match(s.split("\x00", 1)[0]) for s in tainted_variants)

    def _redirect_controls_target(self, arg: str, tainted: dict) -> bool:
        """For a ``header('Location: ...')`` argument, True when the attacker-tainted
        part controls the START of the redirect target in ANY variant: the fixed
        literal between ``Location:`` and the first dynamic operand is open (empty /
        ``/`` / ``//`` / a scheme) and that operand is tainted. A fixed on-site prefix
        (``view.php?id=``) or a constant (``BASE_URL``) before the taint is safe."""
        for sym in self._symbolic_variants(arg, tainted, "open_redirect"):
            loc = _LOCATION.search(sym)
            if loc and self._variant_open_tainted(sym, loc.end()):
                return True
        return False

    def _redirect_target_open(self, arg: str, tainted: dict) -> bool:
        """Like ``_redirect_controls_target`` but for a value that is already the
        redirect target (a helper argument, with no ``Location:`` prefix)."""
        return any(self._variant_open_tainted(sym)
                   for sym in self._symbolic_variants(arg, tainted, "open_redirect"))

    def _expr_has_location(self, arg: str, tainted: dict) -> bool:
        """Whether any variant of *arg* contains a ``Location:`` header literal (so a
        variable holding the whole header string, ``$h='Location: '.$u``, is seen)."""
        return any(_LOCATION.search(sym)
                   for sym in self._symbolic_variants(arg, tainted, "open_redirect"))

    def _redirect_src(self, arg: str, tainted: dict) -> str:
        """A source label for an open-redirect finding whose live value was sanitized
        by a flow-sensitive fallback: the first request source among the argument's
        operands or their one-hop assignments."""
        for kind, val in self._str_tokens(arg):
            if kind != "dyn":
                continue
            if re.fullmatch(r"\$\w+", val):
                for rhs in self._var_rhs.get(val, []):
                    d = self._source_desc(rhs)
                    if d:
                        return d
            d = self._source_desc(val)
            if d:
                return d
        return "user input"

    def _check_criteria_sink(self, line, stmt, blanked, tainted, findings) -> bool:
        """Yii 1 CDbCriteria SQL injection: a tainted, dynamically-built string into a
        raw-SQL property (condition/order/group/having/join/select) or addCondition()
        of a ``new CDbCriteria`` variable, or a raw-SQL key in its constructor array.
        Parameterised use (static condition + a ``params`` array) is not dynamic, so
        it is not flagged. Returns True when a finding is emitted."""
        pm = CRITERIA_PROP.search(blanked)
        if pm and pm.group(1) in self._criteria_vars:
            value = stmt[pm.end():]                  # RHS after '=', from the original
            src = self._taint_in(value, tainted, "sqli")
            if src and self._is_dynamic(value):
                self._emit(findings, "sqli", line,
                           "CDbCriteria->" + pm.group(2), src, value)
                return True
        am = CRITERIA_ADD.search(blanked)
        if am and am.group(1) in self._criteria_vars:
            region = self._sink_arg(self._region_after(stmt, am), "addcondition")
            src = self._taint_in(region, tainted, "sqli")
            if src and self._is_dynamic(region):
                self._emit(findings, "sqli", line,
                           "CDbCriteria->addCondition", src, region)
                return True
        nm = re.search(r"new\s+CDbCriteria\s*\(", blanked)
        if nm:
            oi = stmt.find("(", nm.start())
            if oi != -1:
                cond = self._criteria_sql_part(self._arg_region(stmt, oi))
                src = self._taint_in(cond, tainted, "sqli") if cond else None
                if src and self._is_dynamic(cond):
                    self._emit(findings, "sqli", line, "new CDbCriteria", src, cond)
                    return True
        return False

    def _check_helper_sinks(self, line, stmt, live, findings):
        """4.2: a call to a local helper that funnels a parameter into a sink. Bare
        calls ``f(...)`` and same-file method wrappers ``$this->f(...)`` /
        ``self::f(...)`` / ``static::f(...)`` both resolve to the summary keyed by
        the bare name (a method wrapper would otherwise only be caught through the
        old cross-function taint leak, so per-function scoping must resolve it)."""
        if stmt.lstrip().startswith("function"):
            return
        for name, open_idx in self._helper_calls(stmt):
            s = getattr(self, "_summaries", {}).get(name)
            if not s or not s["sink_params"] or open_idx == -1:
                continue
            args = self._call_args(self._arg_region(stmt, open_idx))
            for pname, vuln in s["sink_params"]:
                try:
                    idx = s["params"].index(pname)
                except ValueError:
                    continue
                if idx >= len(args):
                    continue
                arg = args[idx]
                # The precision checks that guard the direct sinks apply to the value
                # passed to a wrapper too. For open redirect the variant check is the
                # gate (so a flow-sanitised live value cannot hide an open path), with
                # a class-agnostic source label; for path traversal a URL or a bare
                # php://input body read is not a finding.
                if vuln == "open_redirect":
                    if not self._redirect_target_open(arg, live):
                        continue
                    src = self._taint_in(arg, live, None) or self._redirect_src(arg, live)
                else:
                    src = self._taint_in(arg, live, vuln)
                    if not src:
                        continue
                    if vuln == "path_traversal" and (self._path_is_url_fetch(arg, live)
                                                     or _PHP_INPUT_LITERAL.match(arg)):
                        continue
                self._emit(findings, vuln, line, f"{name}() -> {vuln} sink", src, arg)
                return

    # A same-file method wrapper on $this/self/static resolves to its bare-name
    # summary; arbitrary ``$obj->`` and ``Class::`` calls are deferred (PR for 1.3 A).
    _METHOD_WRAP = re.compile(r"(?:\$this\s*->|self\s*::|static\s*::)\s*(\w+)\s*\(")

    def _helper_calls(self, stmt):
        """(name, '('-index) for each resolvable helper call in *stmt*: bare
        ``f(`` calls and ``$this->``/``self::``/``static::`` method wrappers."""
        calls = []
        for m in re.finditer(r"(?<![\w>$:])(\w+)\s*\(", stmt):
            calls.append((m.group(1), stmt.find("(", m.start())))
        for m in self._METHOD_WRAP.finditer(stmt):
            calls.append((m.group(1), stmt.find("(", m.start())))
        return calls

    # --- input-validation if-guards (preg_match/is_numeric/ctype_digit) ------
    #
    # A strict *digit* validation guard proves a value is purely numeric on the
    # dominated path, so it carries no injection metacharacter (and can be neither
    # a URL nor a ``../`` path) — it is safe for every content class. Unlike the
    # wrapping sanitizers above, the check is a *condition*, so it sanitizes only
    # where it dominates the sink: the then-branch of ``if (G)``, the else-branch
    # of ``if (!G)``, or the rest of the block after ``if (!G) { ...exit; }``. This
    # removes false positives like DVWA bac/medium
    # (``if (!preg_match('/^\d+$/',$_GET['user_id'])) {...} else { $id = ...; query($id); }``)
    # without hiding a sink on the failing or pre-guard path.

    def _top_ops(self, expr: str):
        """Indices of top-level ``&&`` / ``||`` in *expr* (depth 0, outside string
        literals; quote/escape handling from ``_scan_code``)."""
        depth, skip_to = 0, -1
        for i, ch in PhpAnalyzer._scan_code(expr):
            if i < skip_to:
                continue
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            elif depth == 0 and expr[i:i + 2] in ("&&", "||"):
                yield i, expr[i:i + 2]
                skip_to = i + 2

    def _norm_subject(self, s: str) -> Optional[str]:
        """Normalise a guard subject to a bare ``$var`` or a superglobal element,
        or None if it is anything else (``substr($x,..)`` proves nothing about x)."""
        s = s.strip()
        if (re.fullmatch(r"\$_(GET|POST|REQUEST|COOKIE)\s*\[\s*['\"][\w\-]+['\"]\s*\]", s)
                or re.fullmatch(r"\$\w+", s)):
            return re.sub(r"\s+", "", s)
        return None

    @staticmethod
    def _is_digit_anchor(pat: str) -> bool:
        """True for a ``/``-delimited regex that matches digits only, anchored at
        both ends, with no ``m`` flag and no alternation: ``/^\\d+$/``, ``/^[0-9]{1,3}$/``."""
        m = re.fullmatch(r"/(.*)/([a-zA-Z]*)", pat, re.S)
        if not m:
            return False
        body, flags = m.group(1), m.group(2)
        if "m" in flags or "|" in body:
            return False
        if not (body.startswith("^") and body.endswith("$")):
            return False
        inner = body[1:-1]
        return re.fullmatch(r"(\\d|\[0-9\])(\+|\*|\{\d+(,\d*)?\})?", inner) is not None

    def _guard_predicate_subject(self, expr: str) -> Optional[str]:
        """Subject of a single digit-validation predicate, or None."""
        c = expr.strip()
        m = re.fullmatch(r"(is_numeric|ctype_digit)\s*\(\s*(.+?)\s*\)", c, re.S)
        if m:
            return self._norm_subject(m.group(2))
        m = re.fullmatch(r"preg_match\s*\(\s*(['\"])(.+?)\1\s*,\s*(.+?)\s*\)", c, re.S)
        if m and self._is_digit_anchor(m.group(2)):
            return self._norm_subject(m.group(3))
        return None

    def _split_ops(self, expr: str):
        """Split *expr* on its top-level ``&&`` / ``||`` operators (parens/strings
        respected), returning the operand substrings."""
        parts, last = [], 0
        for i, _op in self._top_ops(expr):
            parts.append(expr[last:i])
            last = i + 2
        parts.append(expr[last:])
        return parts

    def _parse_san_guard(self, stmt: str):
        """``(subject, negated)`` for a recognised digit-validation ``if`` guard,
        else None. Only a standalone ``if`` (not ``elseif`` / ``else if``) whose body
        is a brace block — the condition must be the whole statement (the trailing
        ``{`` is split off upstream), so a single-statement or alt-syntax ``if`` that
        the brace-depth body detection cannot scope is rejected."""
        m = re.match(r"\s*if\s*\(", stmt)
        if not m:
            return None
        open_idx = stmt.index("(", m.start())
        region = self._arg_region(stmt, open_idx)   # includes the outer parens
        if not region:
            return None
        if stmt[open_idx + len(region):].strip():    # anything after `)` -> not a block guard
            return None
        cond = region[1:-1].strip()                 # drop the outer parens
        ops = list(self._top_ops(cond))
        has_and = any(op == "&&" for _, op in ops)
        has_or = any(op == "||" for _, op in ops)
        operands = self._split_ops(cond)
        # Positive form ``if (G)``: the if-body has G. A pure ``&&`` chain keeps G on
        # every operand's truth, so G may sit anywhere in it (``isset($x) && is_numeric($x)``).
        if not has_or:
            for operand in operands:
                core = re.sub(r"\s*={2,3}\s*1\s*$", "", operand.strip())   # allow === 1 / == 1
                subj = self._guard_predicate_subject(core)
                if subj:
                    return (subj, False)
        # Negated form ``if (!G ...)``: the fall-through (else / after an exiting body)
        # has G. A pure ``||`` chain is not taken only when every operand is false, so
        # a ``!<predicate>`` operand anywhere proves G there (``!is_numeric($x) || $admin``).
        if not has_and:
            for operand in operands:
                o = operand.strip()
                if o.startswith("!"):
                    subj = self._guard_predicate_subject(o[1:].strip())
                    if subj:
                        return (subj, True)
        return None

    @staticmethod
    def _ends_block_exit(text: str) -> bool:
        """True if a statement is a flow-terminator (exit/die/return/throw/…)."""
        return bool(re.match(r"\s*(exit|die|return|throw|continue|break)\b", text)
                    or re.match(r"\s*(exit|die)\s*\(", text))

    def _compute_san_guards(self, statements):
        """``[(subject, start_idx, end_idx)]`` (inclusive statement-index ranges)
        over *statements* where a digit guard validates *subject*. A bare-``$var``
        subject's range is cut short if it is reassigned inside the range."""
        ranges = []
        n = len(statements)
        for i, (_line, depth, stmt) in enumerate(statements):
            parsed = self._parse_san_guard(stmt)
            if not parsed:
                continue
            subject, negated = parsed
            # if-body = the run of statements at a deeper brace depth right after i
            j = i + 1
            while j < n and statements[j][1] > depth:
                j += 1
            body = (i + 1, j - 1) if j > i + 1 else None
            if not negated:
                if body:
                    ranges.append((subject, body[0], body[1]))
                continue
            # Negated guard: else-branch, or rest of the block after an exiting body.
            if j < n and statements[j][1] == depth and re.fullmatch(r"else", statements[j][2].strip()):
                k = j + 1
                while k < n and statements[k][1] > depth:
                    k += 1
                if k > j + 1:
                    ranges.append((subject, j + 1, k - 1))
            elif body:
                # last top-level (depth+1) statement of the body must terminate flow
                last = None
                for idx in range(body[0], body[1] + 1):
                    if statements[idx][1] == depth + 1:
                        last = idx
                if last is not None and self._ends_block_exit(statements[last][2]):
                    e = j
                    while e < n and statements[e][1] >= depth:
                        # A same-depth switch label or alt-syntax block end starts a new
                        # region the exiting guard does not dominate.
                        if statements[e][1] == depth and re.match(
                                r"(case\b|default\b|else\b|elseif\b|end(if|for|foreach|while|switch)\b)",
                                statements[e][2].strip()):
                            break
                        e += 1
                    if e > j:
                        ranges.append((subject, j, e - 1))
        # Cut a bare-$var range at the first reassignment of that variable: a plain
        # ``=`` anywhere in a statement (not ``==`` / ``=>``) or a ``foreach`` that
        # binds it. A superglobal-element subject is never reassigned, so it is not cut.
        cut = []
        for subject, s, e in ranges:
            if re.fullmatch(r"\$\w+", subject):
                assign = re.compile(re.escape(subject) + r"\b\s*(\.)?=(?![=>])")
                fbind = re.compile(r"\bas\b.*" + re.escape(subject) + r"\b")
                sref = re.compile(re.escape(subject) + r"\b")
                for idx in range(s, e + 1):
                    st = statements[idx][2]
                    destructure = (re.match(r"\s*(list\s*\(|\[)", st)
                                   and sref.search(st) and "=" in st)
                    if (assign.search(st) or destructure
                            or (re.match(r"\s*foreach\b", st) and fbind.search(st))):
                        e = idx - 1
                        break
            if e >= s:
                cut.append((subject, s, e))
        return cut

    def _elem_at(self, text: str, m) -> str:
        """The full source element at match *m*: its text plus an optional
        ``['key']`` subscript, spaces removed (the source regex matches only the
        bare ``$_GET``, so the subscript is recovered here to tell elements apart)."""
        end = m.end()
        sub = re.match(r"\s*\[\s*['\"][\w\-]+['\"]\s*\]", text[end:])
        return re.sub(r"\s+", "", text[m.start():end] + (sub.group(0) if sub else ""))

    def _elem_guarded(self, text: str, m) -> bool:
        """True if the source element at *m* is a currently guard-validated subject."""
        subs = getattr(self, "_active_guard_subjects", None)
        return bool(subs) and self._elem_at(text, m) in subs

    def _rhs_sources_all_guarded(self, rhs: str) -> bool:
        """True if *rhs* has at least one input source and every one is a currently
        guard-validated element — so the assigned value is clean. A mixed RHS with
        one unguarded source (``$_GET['ok'] . $_GET['evil']``) stays tainted."""
        if not getattr(self, "_active_guard_subjects", None):
            return False
        found = False
        for rx, _ in self.sources:
            for m in rx.finditer(rhs):
                found = True
                if not self._elem_guarded(rhs, m):
                    return False
        return found

    def _flow_check(self, statements, tainted, findings):
        """Ordered, block-scoped sink pass that kills taint on clean reassignment.
        Also tracks each variable's live assignment expressions (live_rhs) so the
        symbolic redirect/path check sees the value AS OF the sink line, not every
        assignment anywhere in the scope."""
        live = dict(tainted)
        live_san = dict(self._sanitized)
        live_rhs = {}                       # flow-sensitive: $var -> [rhs exprs]; a
        saved_san = self._sanitized         # missing entry means "unchanged" (-> itself)
        saved_rhs = self._var_rhs
        self._sanitized = live_san          # _taint_in / _taint_rhs read live now
        self._var_rhs = live_rhs            # _symbolic_variants reads live now
        # Digit-validation guard ranges: subject -> set of statement indices it is
        # validated across. _active_guard_subjects is refreshed per statement so the
        # source/assignment hooks treat a validated element as clean only where the
        # guard dominates.
        guard_ranges = self._compute_san_guards(statements)
        saved_guard = getattr(self, "_active_guard_subjects", set())
        self._active_guard_subjects = set()
        saved_guard_only = getattr(self, "_guard_only", {})
        self._guard_only = {}
        stack = []                          # snapshots of (live, live_san, live_rhs, guard_only)
        cur_depth = 0
        try:
            for idx, (line, depth, stmt) in enumerate(statements):
                while depth > cur_depth:    # entering a block: snapshot, keep working copy
                    stack.append((dict(live), dict(live_san), dict(live_rhs),
                                  dict(self._guard_only)))
                    cur_depth += 1
                while depth < cur_depth and stack:   # leaving: union gens back, drop kills
                    parent, parent_san, parent_rhs, parent_go = stack.pop()
                    self._merge_san(parent_san, live_san, parent)   # before parent.update
                    parent.update(live)
                    self._merge_rhs(parent_rhs, live_rhs)
                    parent_go.update(self._guard_only)   # gen-back like live
                    live, live_san, live_rhs = parent, parent_san, parent_rhs
                    self._guard_only = parent_go
                    self._sanitized, self._var_rhs = live_san, live_rhs
                    cur_depth -= 1
                self._active_guard_subjects = {subj for subj, s, e in guard_ranges
                                               if s <= idx <= e}
                # sinks see the live state BEFORE this statement's own reassignment
                self._check_stmt(line, stmt, live, findings)
                self._apply_assign_live(stmt, live, live_san, live_rhs)
            while stack:                    # close any unbalanced blocks
                parent, parent_san, parent_rhs, parent_go = stack.pop()
                self._merge_san(parent_san, live_san, parent)       # before parent.update
                parent.update(live)
                self._merge_rhs(parent_rhs, live_rhs)
                parent_go.update(self._guard_only)
                live, live_san, live_rhs = parent, parent_san, parent_rhs
                self._guard_only = parent_go
        finally:
            self._sanitized = saved_san
            self._var_rhs = saved_rhs
            self._active_guard_subjects = saved_guard
            self._guard_only = saved_guard_only

    @staticmethod
    def _merge_san(parent_san: dict, live_san: dict, parent_taint: dict) -> None:
        """Block exit for the sanitized sets. Non-whole-RHS classes keep the existing
        gen-back (the branch's set wins). For the two whole-RHS classes: a variable
        that was ALREADY tainted before the block exists on both paths, so its path/
        redirect safety survives only where BOTH sets have it (``$u=$_GET;
        if(!$u){$u=$_SERVER;}`` stays an open redirect). A variable first assigned
        INSIDE the block was clean on the other path (trivially safe there), so its
        in-block safety is kept as-is — otherwise the common default-then-override
        pattern (``$p='home'; if(..){$p=basename($_GET['p']);}``) would lose it."""
        for var, s in live_san.items():
            if var not in parent_taint:
                parent_san[var] = s
                continue
            p = parent_san.get(var, frozenset())
            parent_san[var] = (s - _WHOLE_RHS_CLASSES) | (p & s & _WHOLE_RHS_CLASSES)

    # A variable's recorded assignment forms are capped: sequential ``.=`` inside
    # ``if`` blocks doubles the union at every block exit (the normal way PHP builds
    # HTML/SQL), so an uncapped list is exponential in the number of blocks. 32 forms
    # are far more than any real open-redirect/path decision needs; on overflow the
    # first and last 16 are kept (the seed forms and the most recent appends).
    _RHS_CAP = 32

    @classmethod
    def _cap_rhs(cls, forms: list) -> list:
        if len(forms) <= cls._RHS_CAP:
            return forms
        half = cls._RHS_CAP // 2
        return forms[:half] + forms[-half:]

    @classmethod
    def _merge_rhs(cls, parent_rhs: dict, live_rhs: dict) -> None:
        """Block exit: a variable's value is whatever it was on EITHER path, so union
        the pre-block assignment list with the in-block one (a side that never set it
        counts as the variable itself — 'unchanged'). Kept in parent_rhs in place."""
        for var, exprs in live_rhs.items():
            base = parent_rhs.get(var, [var])
            merged = list(base)
            for e in exprs:
                if e not in merged:
                    merged.append(e)
            parent_rhs[var] = cls._cap_rhs(merged)

    def _foreach_source(self, itexpr, tainted):
        """(src, sanitized) for a foreach iterated expression, or (None, None) when it
        carries no taint — including a sanitizing map such as array_map('intval',..)."""
        if FOREACH_SANITIZED.match(itexpr.strip()):
            return None, None
        return self._taint_rhs(itexpr, tainted)

    def _foreach_taint(self, stmt, tainted, san, record_origin):
        """Discovery pass (phase 1): ``foreach ($expr as [$k =>] $v)`` taints the loop
        variable(s) when ``$expr`` is tainted — gen only, never a kill (phase 2 does
        the kill). Returns True when it newly taints a loop variable. Matched on the
        original statement so the request parameter in ``$expr`` stays recoverable."""
        fm = FOREACH_HEAD.search(stmt)
        if not fm:
            return False
        itexpr, kvar, vvar = fm.group(1), fm.group(2), fm.group(3)
        src, s = self._foreach_source(itexpr, tainted)
        if not src:
            return False
        changed = False
        for lv in (kvar, vvar):
            if not lv:
                continue
            if tainted.get(lv) != src:
                tainted[lv] = src
                san[lv] = s
                if record_origin:
                    self._remember_origin(lv, itexpr)
                changed = True
            else:
                san.setdefault(lv, s)
        return changed

    def _apply_assign_live(self, stmt, live, live_san, live_rhs):
        """Update the live taint set for an assignment statement: (re)taint the
        target from a tainted RHS, or kill it on a clean plain assignment. Also record
        the target's new assignment expression(s) in live_rhs."""
        fm = FOREACH_HEAD.search(stmt)
        if fm:
            # Flow-sensitive foreach: gen the loop variables when iterating a tainted
            # expression, KILL them when iterating a clean one — otherwise a loop
            # variable reused by a later ``foreach ($rows as $v)`` would stay tainted
            # (``live`` is seeded with every variable ever tainted).
            itexpr, kvar, vvar = fm.group(1), fm.group(2), fm.group(3)
            src, s = self._foreach_source(itexpr, live)
            for lv in (kvar, vvar):
                if not lv:
                    continue
                live_rhs.pop(lv, None)          # loop var: no literal-prefix meaning
                self._guard_only.pop(lv, None)
                if src:
                    live[lv], live_san[lv] = src, s
                else:
                    live.pop(lv, None)
                    live_san.pop(lv, None)
            return
        m = re.match(r"\s*(\$\w+)\s*(\.)?=(?!=)\s*(.+)", stmt)
        if not m:
            return
        var, concat, rhs = m.group(1), m.group(2), m.group(3)
        rhs_c = rhs.rstrip("; ")
        if concat:                  # $x .= rhs  -> append to each live assignment
            live_rhs[var] = self._cap_rhs(
                [e + " . " + rhs_c for e in live_rhs.get(var, [var])])
        else:                       # $x = rhs   -> replace
            live_rhs[var] = [rhs_c]
        src, san = self._taint_rhs(rhs, live)
        if src:
            live[var] = src
            live_san[var] = san
            self._guard_only.pop(var, None)
        elif not concat:            # $x = <clean>  -> taint-kill; $x .= <clean> appends, keep
            live.pop(var, None)
            live_san.pop(var, None)
            # Was it clean ONLY because a digit guard dominates here (incl. a copy of a
            # guard-only var)? Then the value is numeric (content sinks stay quiet,
            # since it is gone from ``live``), but it is still attacker-chosen, so IDOR
            # must still fire: validating a value's FORMAT is not an access-control
            # check. Re-run with the guard OFF, treating guard-only vars as tainted; a
            # source with an EMPTY sanitized set means the guard was the only thing
            # cleaning it (an ``(int)`` cast etc. would carry a non-empty set).
            gsrc = gsan = None
            if self._active_guard_subjects or self._guard_only:
                saved = self._active_guard_subjects
                self._active_guard_subjects = set()
                gsrc, gsan = self._taint_rhs(rhs, {**live, **self._guard_only})
                self._active_guard_subjects = saved
            if gsrc and not gsan:
                self._guard_only[var] = gsrc
            else:
                self._guard_only.pop(var, None)

    # --- IDOR guard scoping -------------------------------------------------

    def _compute_guard_ranges(self, source: str):
        """[(start_line, end_line, guarded_bool)] for each PHP function body, so an
        ownership/authz check in one method does not suppress IDOR in another."""
        if getattr(self, "_tree", None) is not None:
            return [(f.start_line, f.end_line, bool(_PHP_IDOR_GUARD.search(f.span)))
                    for f in self._tree.functions()]
        ranges = []
        for m in re.finditer(r"function\s+\w+\s*\([^)]*\)[^{;]*\{", source):
            depth, i, n = 0, m.end() - 1, len(source)
            while i < n:
                c = source[i]
                if c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0:
                        break
                i += 1
            body = source[m.start():i + 1]
            start = source.count("\n", 0, m.start()) + 1
            end = source.count("\n", 0, min(i, n - 1)) + 1
            ranges.append((start, end, bool(_PHP_IDOR_GUARD.search(body))))
        return ranges

    def _compute_realpath_ranges(self, source: str):
        """[(start_line, end_line, confined_bool)] per function body, where confined
        means it both resolves a path (realpath) and checks it against a base."""
        if getattr(self, "_tree", None) is not None:
            return [(f.start_line, f.end_line,
                     bool(_REALPATH.search(f.span) and _PREFIX_CHECK.search(f.span)))
                    for f in self._tree.functions()]
        ranges = []
        for m in re.finditer(r"function\s+\w+\s*\([^)]*\)[^{;]*\{", source):
            depth, i, n = 0, m.end() - 1, len(source)
            while i < n:
                c = source[i]
                if c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0:
                        break
                i += 1
            body = source[m.start():i + 1]
            start = source.count("\n", 0, m.start()) + 1
            end = source.count("\n", 0, min(i, n - 1)) + 1
            ranges.append((start, end,
                           bool(_REALPATH.search(body) and _PREFIX_CHECK.search(body))))
        return ranges

    def _realpath_confined(self, line: int) -> bool:
        """Whether *line* sits in a function that resolves and base-checks its path
        (top-level code falls back to a file-wide signal)."""
        inner = None
        for start, end, confined in getattr(self, "_realpath_ranges", []):
            if start <= line <= end and (inner is None or start > inner[0]):
                inner = (start, confined)
        if inner is not None:
            return inner[1]
        return getattr(self, "_file_realpath", False)

    def _compute_func_ranges(self, source: str):
        """[(name, start_line, end_line)] for each PHP function/method body."""
        if getattr(self, "_tree", None) is not None:
            return [(f.name, f.start_line, f.end_line) for f in self._tree.functions()]
        ranges = []
        for m in re.finditer(r"function\s+(\w+)\s*\([^)]*\)[^{;]*\{", source):
            depth, i, n = 0, m.end() - 1, len(source)
            while i < n:
                c = source[i]
                if c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0:
                        break
                i += 1
            start = source.count("\n", 0, m.start()) + 1
            end = source.count("\n", 0, min(i, n - 1)) + 1
            ranges.append((m.group(1), start, end))
        return ranges

    def _line_function(self, line: int) -> str:
        """Name of the innermost function/method enclosing *line* ("" at top level)."""
        best = None
        for name, start, end in getattr(self, "_func_ranges", []):
            if start <= line <= end and (best is None or start > best[1]):
                best = (name, start)
        return best[0] if best else ""

    def _line_guarded(self, line: int) -> bool:
        """Whether *line* sits in a guarded function; top-level code falls back to
        a file-wide signal."""
        inner = None
        for start, end, guarded in getattr(self, "_guard_ranges", []):
            if start <= line <= end and (inner is None or start > inner[0]):
                inner = (start, guarded)
        if inner is not None:
            return inner[1]
        return getattr(self, "_file_guarded", False)

    # --- request-parameter recovery (for the SAST-guided dynamic search) ----

    def _remember_origin(self, var: str, rhs: str) -> None:
        """Record which request parameter/method a tainted var ultimately came from."""
        if var in self._origin:
            return
        ep = self._superglobal_in(rhs)
        if ep:
            self._origin[var] = ep
            return
        for v2, ep2 in self._origin.items():      # inherit through $a = $b . '...'
            if re.search(re.escape(v2) + r"\b", rhs):
                self._origin[var] = ep2
                return

    def _superglobal_in(self, text: str):
        """(param, method) for the first concrete request access in *text*, else None.

        Recognises native superglobals ($_GET['id']) and Laravel request accessors
        ($request->input('name'), request('q'), Input::get('x'), $request['z'])."""
        m = SUPERGLOBAL_KEY.search(text)
        if m:
            return (m.group(2), m.group(1))
        m = LARAVEL_METHOD_KEY.search(text)
        if m:
            return (m.group(2), "POST" if m.group(1) == "post" else "GET")
        m = LARAVEL_FACADE_KEY.search(text)
        if m:
            return (m.group(2), "POST" if m.group(1) == "post" else "GET")
        m = LARAVEL_ARRAY_KEY.search(text)
        if m:
            return (m.group(1), "REQUEST")
        m = YII1_METHOD_KEY.search(text)
        if m:
            return (m.group(2),
                    {"getQuery": "GET", "getPost": "POST"}.get(m.group(1), "REQUEST"))
        return None

    def _endpoint_for(self, region: str):
        """Best-effort (param, method) for a tainted sink region: a direct
        superglobal access, or the recorded origin of a tainted variable."""
        ep = self._superglobal_in(region)
        if ep:
            return ep
        for var, ep2 in self._origin.items():
            if re.search(re.escape(var) + r"\b", region):
                return ep2
        return ("", "GET")

    # --- taint helpers ------------------------------------------------------

    @staticmethod
    def _format_source(label: str, m) -> str:
        """Render a source label, filling a ``%s`` from the match (e.g. ``$_%s`` ->
        ``$_GET``)."""
        if "%s" in label and m.groups():
            try:
                return label % m.group(1)
            except Exception:
                return label.replace("%s", "")
        return label

    def _source_desc(self, text: str) -> Optional[str]:
        for rx, label in self.sources:
            m = rx.search(text)
            if m:
                return self._format_source(label, m)
        return None

    def _taint_in(self, text: str, tainted: dict, vuln: Optional[str] = None) -> Optional[str]:
        """Return a source description if *text* carries taint that is NOT
        sanitized for vulnerability class *vuln* (improvement 4.1).

        When *vuln* is None any sanitizer suppresses the taint (the pre-4.1
        behaviour, used by the access-control sinks that content sanitizers do
        not address, e.g. IDOR)."""
        excl = _SOURCE_EXCLUDE.get(vuln)
        # A direct source reference. Iterate so a source excluded for this class
        # (e.g. $_FILES for path traversal) is skipped and a later one still counts.
        guarded = vuln in INJECTION_CLASSES     # digit guard: content classes only, not IDOR
        for rx, label in self.sources:
            for m in rx.finditer(text):
                tok = m.group(0)
                if excl and excl.search(tok):
                    continue
                if guarded and self._elem_guarded(text, m):
                    continue
                if not self._token_safe(text, tok, frozenset(), vuln):
                    return self._format_source(label, m)
        # A previously-tainted variable used in concatenation / interpolation. The
        # per-class source exclusion is NOT re-applied here by description: it is
        # already baked into the variable's sanitized set in _taint_rhs (a variable
        # fed only by an excluded source is marked safe for that class), so a mixed
        # variable ($_FILES + $_GET) stays tainted and still fires.
        for var, desc in tainted.items():
            if re.search(re.escape(var) + r"\b", text):
                if guarded and var in self._active_guard_subjects:
                    continue
                base = self._sanitized.get(var, frozenset())
                if not self._token_safe(text, var, base, vuln):
                    return desc
        # Access-control sinks (IDOR: vuln not a content class) read guard-only vars —
        # killed from ``live`` so content sinks stay quiet — because a digit-validated
        # value is still attacker-chosen. A real wrapping sanitizer ((int) cast) is
        # still honoured via _token_safe, so it does not fire there.
        if not guarded:
            for var, desc in getattr(self, "_guard_only", {}).items():
                if re.search(re.escape(var) + r"\b", text) \
                        and not self._token_safe(text, var, frozenset(), vuln):
                    return desc
        # A call to a local helper that returns user input (improvement 4.2).
        return self._call_returns_source(text)

    def _taint_rhs(self, rhs: str, tainted: dict) -> Tuple[Optional[str], frozenset]:
        """For an assignment RHS, return (source description, classes it is safe
        for). A value neutralised for *every* injection class is treated as
        clean (returns (None, ...)), so it never taints the target."""
        src = self._source_desc(rhs)
        if src and self._rhs_sources_all_guarded(rhs):
            src = None                       # guarded inputs don't taint; a non-source
                                             # taint in the RHS may still remain (fall through)
        if src:
            # The skip decision uses the raw wrapper classes (so a fully sanitizing
            # wrapper — urlencode(), intval() — still neutralises the value, matching
            # the pre-item-B behaviour). The RETURNED set then drops the two whole-RHS
            # classes and re-derives them from the full RHS, so a value fed by distinct
            # sources is judged on all of them. (Two reads of the SAME superglobal, one
            # wrapped and one not, are still conflated by _token_safe — a pre-existing
            # occurrence-insensitivity, not specific to these classes.)
            wrap = self._wrap_classes(rhs, self._source_token(rhs))
            if INJECTION_CLASSES <= wrap:
                return None, frozenset()
            san = (wrap - _WHOLE_RHS_CLASSES) | self._value_exclusion_san(rhs, tainted)
            return src, san
        for var, desc in tainted.items():
            if re.search(re.escape(var) + r"\b", rhs):
                if var in getattr(self, "_active_guard_subjects", ()):
                    continue        # digit-guarded var: clean here; _apply_assign_live
                                    # re-checks without the guard to keep IDOR (guard_only)
                # Same split for a tainted variable: a variable fully sanitized in THIS
                # RHS (urlencode($v)) is still skipped so the next tainted variable is
                # considered, but the whole-RHS path/redirect safety is recomputed from
                # the full RHS rather than inherited — a second tainted variable
                # ($_FILES name) cannot mark the value safe when another part
                # ($_POST dir) is a real path source.
                combined = (self._sanitized.get(var, frozenset())
                            | self._wrap_classes(rhs, var))
                if INJECTION_CLASSES <= combined:
                    continue
                san = (combined - _WHOLE_RHS_CLASSES) | self._value_exclusion_san(rhs, tainted)
                return desc, san
        cs = self._call_returns_source(rhs)            # 4.2: source-returning helper
        if cs:
            return cs, frozenset()
        return None, frozenset()

    def _value_exclusion_san(self, rhs: str, tainted: dict) -> frozenset:
        """The whole-RHS classes (path traversal / open redirect) this value is safe
        for: a constant-table lookup keyed by user input, or no taint reaches the
        class once per-class source exclusions ($_FILES for path, $_SERVER for
        redirect) are applied. Decided from the FULL RHS, so a mixed value — a real
        request source alongside an excluded one — is not marked safe."""
        if self._is_map_lookup(rhs, tainted):
            return _WHOLE_RHS_CLASSES
        return frozenset(cls for cls in _WHOLE_RHS_CLASSES
                         if self._taint_in(rhs, tainted, cls) is None)

    def _is_map_lookup(self, rhs: str, tainted: dict) -> bool:
        """True when every source/tainted token in *rhs* sits inside an array
        subscript attached to a non-tainted array — a constant-table lookup keyed by
        user input (``$pages[$_GET['p']]``). ``$_GET['p']`` is NOT one: the array
        itself is the source. An array literal of tainted values is NOT one either."""
        marked = rhs
        for rx, _label in self.sources:
            marked = rx.sub("\x01", marked)
        for var in tainted:
            marked = re.sub(re.escape(var) + r"\b", "\x01", marked)
        if "\x01" not in marked:
            return False                       # no taint here at all
        # Strip subscripts attached to an identifier / marker / closing bracket, so a
        # key like [\x01] collapses into the array it indexes; repeat for nesting.
        while True:
            nxt = re.sub(r"([\w\x01\]\)])\[[^\[\]]*\]", r"\1", marked)
            if nxt == marked:
                break
            marked = nxt
        return "\x01" not in marked

    def _source_token(self, text: str) -> str:
        """The literal text of the first direct input source in *text* (used as
        the token a wrapping sanitizer must cover)."""
        for rx, _ in self.sources:
            m = rx.search(text)
            if m:
                return m.group(0)
        return ""

    def _wrap_classes(self, text: str, token: str) -> frozenset:
        """The set of vulnerability classes neutralised for *token* by a cast or
        wrapping sanitizer call in *text*. The cast/sanitizer must apply to this
        token, not merely appear in the statement: ``(int)$id . $_GET['x']``
        sanitizes ``$id`` but leaves ``$_GET['x']`` tainted."""
        if not token:
            return frozenset()
        classes: set = set()
        # A numeric/boolean cast directly applied to the token, e.g. (int) $x.
        for cm in CAST_SAN.finditer(text):
            if re.match(r"\s*" + re.escape(token) + r"\b", text[cm.end():]):
                classes |= _CAST_CLASSES
        # A function-style sanitizer whose balanced-paren region covers the token.
        for sm in SANITIZER_FUNCS.finditer(text):
            open_idx = text.find("(", sm.start())
            if open_idx == -1:
                continue
            region = self._arg_region(text, open_idx)
            if token in region or self._source_desc(region):
                classes |= SANITIZER_CLASSES.get(sm.group(1).lower(), frozenset())
        return frozenset(classes)

    def _token_safe(self, text: str, token: str, base: frozenset,
                    vuln: Optional[str]) -> bool:
        """True if *token* is sanitized (for class *vuln*, or by any sanitizer
        when *vuln* is None) given classes *base* it already carries."""
        san = base | self._wrap_classes(text, token)
        if vuln is None:
            return bool(san)
        return vuln in san

    # --- sink checks --------------------------------------------------------

    def _arg_region(self, stmt: str, open_idx: int) -> str:
        """Return the balanced-parenthesis group starting at *open_idx*, both parens
        included. Parentheses inside string literals are ignored (quote/escape-aware
        via ``_scan_code``) so a ``)`` in a string argument — ``"WHERE a=')'"`` — no
        longer closes the region early and truncate the call's arguments.

        If the parens never balance (``open_idx`` landed inside a string, or a heredoc
        body holds a stray apostrophe) the group is taken with the old quote-blind
        count instead, so those degenerate cases — and callers that slice raw text,
        such as the SSTI check — behave exactly as before."""
        tail = stmt[open_idx:]          # slice first: a negative open_idx stays a tail
        depth = 0
        for i, ch in PhpAnalyzer._scan_code(tail):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return tail[:i + 1]
        # unbalanced: fall back to the previous quote-blind scan verbatim
        depth, out = 0, []
        for ch in tail:
            out.append(ch)
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
        return "".join(out)

    @staticmethod
    def _blank_strings(s: str) -> str:
        """A same-length copy of ``s`` with the CONTENTS of '...'/"..." string
        literals replaced by spaces (quotes kept). Sink KEYWORDS are matched against
        this copy so a keyword inside a string literal — the word "include" in a log
        message, say — is not mistaken for a real sink; because the length is
        preserved, a match's offsets still index into the original statement, from
        which the argument region (and its tainted variables) is sliced.

        Built as the complement of ``_scan_code``: every CODE position (the quote
        delimiters included) keeps its character; everything inside a literal, and
        each backslash-escape pair, is left as the space it starts as."""
        out = [" "] * len(s)
        for i, c in PhpAnalyzer._scan_code(s):
            out[i] = c
        return "".join(out)

    def _check_stmt(self, line, stmt, tainted, findings):
        # Match sink KEYWORDS against a copy with string contents blanked, so a
        # keyword inside a literal is never a sink; regions are still sliced from the
        # original stmt (same length -> same offsets). SSTI keeps the raw stmt: it
        # matches resource prefixes (string:/eval:) that live inside a literal.
        blanked = self._blank_strings(stmt)
        # SQL injection
        m = SQLI_SINKS.search(blanked)
        if m:
            region = self._sink_arg(self._region_after(stmt, m), m.group(0).strip("( "))
            src = self._taint_in(region, tainted, "sqli")
            if src and self._is_dynamic(region):
                return self._emit(findings, "sqli", line, m.group(0).strip("("),
                                  src, region)

        # Yii 1 ActiveRecord finder on a model receiver (X::model()-> or a variable
        # assigned from X::model()) with a tainted condition: a raw string condition
        # (Car::model()->findAll("n=" . $input)) or an array whose raw-SQL key value
        # is tainted (findAll(array('condition' => ...$input))). A pre-built tainted
        # $cond variable is caught too; a CDbCriteria object argument is not (it is
        # checked where it is built).
        for m in YII_AR_SINK.finditer(blanked):
            method = m.group(1)
            recv = _AR_MODEL_RECEIVER.search(blanked[:m.start()])
            if not recv:
                continue                       # not ...model()-> and not $var->
            if recv.group(1) and recv.group(1) not in self._model_vars:
                continue                       # a $var receiver that is not a model
            region = self._sink_arg(self._region_after(stmt, m), method)
            cond = self._criteria_sql_part(region)   # array -> raw-SQL-key values
            if cond is None or cond.strip() in self._criteria_vars:
                continue                       # bound-only array, or a CDbCriteria arg
            src = self._taint_in(cond, tainted, "sqli")
            if src and self._is_dynamic(cond):
                return self._emit(findings, "sqli", line,
                                  method + "() condition", src, cond)

        # Yii 1 CDbCriteria: a tainted, dynamic string into a raw-SQL property or
        # addCondition() of a `new CDbCriteria`, or a raw-SQL key in its constructor.
        if self._check_criteria_sink(line, stmt, blanked, tainted, findings):
            return

        # Command injection
        m = CMD_SINKS.search(blanked)
        if m:
            region = self._sink_arg(self._region_after(stmt, m), m.group(1))
            src = self._taint_in(region, tainted, "command_injection")
            if src:
                return self._emit(findings, "command_injection", line,
                                  m.group(1), src, region)

        # Code injection
        m = CODE_SINKS.search(blanked)
        if m:
            region = self._sink_arg(self._region_after(stmt, m), m.group(1))
            src = self._taint_in(region, tainted, "code_injection")
            if src:
                return self._emit(findings, "code_injection", line, m.group(1),
                                  src, region)

        # Server-side template injection: checked before echo/XSS so that
        # `echo $twig->createTemplate($_GET['t'])->render()` is reported as SSTI.
        m = SSTI_SINKS.search(stmt)
        if m:
            name = re.sub(r"\s+", "", next(g for g in m.groups() if g))
            region = self._sink_arg(self._region_after(stmt, m), name)
            src = self._taint_in(region, tainted, "ssti")
            if src:
                return self._emit(findings, "ssti", line, name, src, region)

        # File inclusion
        m = INCLUDE_SINKS.search(blanked)
        if m:
            region = stmt[m.end():]
            src = self._taint_in(region, tainted, "file_inclusion")
            if src and self._is_dynamic(region):
                return self._emit(findings, "file_inclusion", line,
                                  m.group(0).strip(), src, region)

        # Path traversal: a tainted, request-controlled path into a file read/write/
        # delete/move. finditer (not first-match) so a sink nested in another call's
        # argument is still seen; placed before echo so `echo file_get_contents(...)`
        # is reported as traversal rather than XSS.
        for m in FILE_SINKS.finditer(blanked):
            name = m.group(1).lower()
            pre = stmt[:m.start()].rstrip()
            if pre.endswith("new") or pre.endswith("function"):
                continue                      # `new File(` / a function definition head
            open_idx = stmt.find("(", m.start())
            if open_idx == -1:
                continue
            args = self._call_args(self._arg_region(stmt, open_idx))
            for idx in FILE_PATH_ARGS.get(name, (0,)):
                if idx >= len(args):
                    continue
                region = args[idx]
                if _PHP_INPUT_LITERAL.match(region):
                    continue                  # file_get_contents('php://input') body read
                # $_FILES-only taint is marked safe for path traversal in _taint_rhs.
                src = self._taint_in(region, tainted, "path_traversal")
                if not src or self._path_is_url_fetch(region, tainted) \
                        or self._realpath_confined(line):
                    continue
                return self._emit(findings, "path_traversal", line,
                                  m.group(1), src, region)

        # Open redirect: header('Location: ' . tainted-target). Only the Location
        # header is in scope, and only when the taint controls the target start. The
        # src gate is class-agnostic so a variable reassigned from $_GET to $_SERVER
        # still reaches the per-variant check, which applies the $_SERVER exclusion.
        rm = REDIRECT_SINK.search(blanked)
        if rm:
            open_idx = stmt.find("(", rm.start())
            args = self._call_args(self._arg_region(stmt, open_idx)) if open_idx != -1 else []
            arg = args[0] if args else ""
            # _redirect_controls_target is the gate: it reads each variable's recorded
            # assignments (_var_rhs), so a flow-sensitive reassignment that sanitizes
            # the live value (e.g. a conditional fallback to $_SERVER) cannot hide a
            # path on which the target is attacker-controlled.
            if arg and self._expr_has_location(arg, tainted) \
                    and self._redirect_controls_target(arg, tainted):
                src = self._taint_in(arg, tainted, None) or self._redirect_src(arg, tainted)
                return self._emit(findings, "open_redirect", line,
                                  "header Location", src, arg)

        # IDOR: Eloquent fetch-by-id on tainted input, no ownership check in the
        # enclosing function (falls back to file scope for top-level code). A
        # content sanitizer (even an int cast) does not make an id non-IDOR, so
        # this sink keeps the pre-4.1 "any sanitizer suppresses" semantics.
        if not self._line_guarded(line):
            m = IDOR_SINKS.search(blanked)
            if m:
                region = self._region_after(stmt, m)
                src = self._taint_in(region, tainted, None)
                if src:
                    return self._emit(findings, "idor", line,
                                      (m.group(1) or m.group(2)), src, region)

        # XSS (echo/print of tainted output)
        m = ECHO_SINKS.search(blanked)
        if m:
            region = stmt[m.end():]
            src = self._taint_in(region, tainted, "xss")
            if src:
                return self._emit(findings, "xss", line, m.group(1), src, region)

        # Backtick shell execution: `... $var ...`
        if "`" in stmt:
            bt = re.search(r"`([^`]*)`", stmt)
            if bt:
                src = self._taint_in(bt.group(1), tainted, "command_injection")
                if src:
                    return self._emit(findings, "command_injection", line,
                                      "backticks", src, bt.group(1))

        # Inter-procedural (4.2): a call to a local helper that funnels a tainted
        # argument into an internal sink.
        self._check_helper_sinks(line, stmt, tainted, findings)

    def _region_after(self, stmt, match):
        """Argument region for a call-style sink (balanced parens) or rest of line."""
        open_idx = stmt.find("(", match.start())
        if open_idx != -1 and open_idx - match.start() < 40:
            return self._arg_region(stmt, open_idx)
        return stmt[match.end():]

    def _is_dynamic(self, region: str) -> bool:
        """True if the SQL/path is built dynamically (concatenation or interpolation),
        i.e. not a static constant string — the hallmark of an injectable sink."""
        if "." in region and re.search(r"['\"]\s*\.|\.\s*\$", region):
            return True
        # interpolation of a variable inside a double-quoted string
        if re.search(r'"[^"]*\$\w+[^"]*"', region):
            return True
        # a bare tainted variable or superglobal passed directly
        if re.search(r"\$_(GET|POST|REQUEST|COOKIE)\b", region):
            return True
        if re.search(r"\$\w+", region) and '"' not in region and "'" not in region:
            return True
        return False

    def _check_blade(self, source, tainted, findings):
        for mo in re.finditer(r"\{!!(.+?)!!\}", source, re.DOTALL):
            region = mo.group(1)
            src = self._taint_in(region, tainted, "xss") or self._source_desc(region)
            if src:
                line = source[:mo.start()].count("\n") + 1
                self._emit(findings, "xss", line, "{!! !!} raw echo", src, region)

    def _emit(self, findings, vuln, line, sink, source, region=""):
        code = self._lines[line - 1] if 0 < line <= len(self._lines) else ""
        param, method = self._endpoint_for(region) if region else ("", "GET")
        f = Finding(vuln=vuln, file=self._rel, line=line, sink=sink.strip(),
                    source=source, framework=self.framework, code=code,
                    param=param, method=method, function=self._line_function(line),
                    message=f"Tainted value from {source} reaches {sink.strip()}.")
        findings.append(f)
        if self._on_source:
            self._on_source(source, line)

    # --- lexer: statement splitter -----------------------------------------

    def _statements(self, src: str) -> List[Tuple[int, int, str]]:
        """Yield (start_line, brace_depth, statement_text) tuples.

        Strips comments, respects single/double quotes and heredocs, treats
        ``<?=`` as an echo, and splits on ``;`` ``{`` ``}`` and ``?>``. The
        brace depth (0 at top level, +1 inside each ``{ }``) lets the
        flow-sensitive pass tell an unconditional reassignment from one buried
        in a conditional/loop body (improvement 4.4)."""
        out: List[Tuple[int, int, str]] = []
        i, n = 0, len(src)
        line = 1
        depth = 0            # current brace-nesting depth
        buf = []
        start_line = 1
        start_depth = 0
        started = False      # True once the current statement has a non-space char
        in_php = False

        def flush():
            nonlocal started
            text = "".join(buf).strip()
            if text:
                out.append((start_line, start_depth, text))
            buf.clear()
            started = False

        def mark():
            # Anchor the statement's line to its first meaningful character,
            # so the number is not left on the previous statement's terminator.
            nonlocal start_line, start_depth, started
            if not started:
                start_line = line
                start_depth = depth
                started = True

        while i < n:
            ch = src[i]
            two = src[i:i + 2]
            three = src[i:i + 3]

            if not in_php:
                # scan for a PHP open tag; everything else is inert HTML
                if three == "<?=":
                    in_php = True
                    flush()
                    buf.append("echo ")
                    mark()
                    i += 3
                    continue
                if src[i:i + 5].lower() == "<?php":
                    in_php = True
                    flush()
                    i += 5
                    continue
                if two == "<?":
                    in_php = True
                    flush()
                    i += 2
                    continue
                if ch == "\n":
                    line += 1
                i += 1
                continue

            # inside PHP
            if two == "?>":
                flush()
                in_php = False
                i += 2
                continue
            if two == "//" or ch == "#":
                while i < n and src[i] != "\n":
                    i += 1
                continue
            if two == "/*":
                i += 2
                while i < n and src[i:i + 2] != "*/":
                    if src[i] == "\n":
                        line += 1
                    i += 1
                i += 2
                continue
            if ch in "'\"":
                quote = ch
                mark()
                buf.append(ch)
                i += 1
                while i < n and src[i] != quote:
                    if src[i] == "\\":
                        buf.append(src[i:i + 2])
                        i += 2
                        continue
                    if src[i] == "\n":
                        line += 1
                    buf.append(src[i])
                    i += 1
                if i < n:
                    buf.append(src[i])
                    i += 1
                continue
            if three == "<<<":
                # heredoc/nowdoc: capture label, then skip to a line starting with it
                m = re.match(r"<<<\s*(['\"]?)(\w+)\1", src[i:])
                if m:
                    label = m.group(2)
                    mark()
                    buf.append(src[i:i + m.end()])
                    i += m.end()
                    end_rx = re.compile(r"^\s*" + re.escape(label) + r"\b", re.M)
                    em = end_rx.search(src, i)
                    stop = em.end() if em else n
                    chunk = src[i:stop]
                    buf.append(chunk)
                    line += chunk.count("\n")
                    i = stop
                    continue
            if ch == "{":
                flush()
                depth += 1
                i += 1
                continue
            if ch == "}":
                flush()
                depth = max(0, depth - 1)
                i += 1
                continue
            if ch == ";":
                flush()
                i += 1
                continue
            if ch == "\n":
                line += 1
            if not ch.isspace():
                mark()
            buf.append(ch)
            i += 1

        flush()
        return out
