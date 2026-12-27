"""Static taint analysis for Python source, built on the standard-library ``ast``.

Approach (intra-procedural, flow-insensitive taint tracking):

1. Parse the file into an AST.
2. For every function (and for module-level code) collect *sources* of
   untrusted input: web-request attributes, route-handler parameters, ``input()``,
   ``sys.argv``, CGI/WSGI fields, etc. The set of taint sources depends on the
   detected framework (native / FastAPI / Django).
3. Propagate taint to any variable assigned from a tainted expression
   (concatenation, f-strings, ``.format``, ``%`` formatting, slicing, casts that
   are *not* sanitizers), iterating to a fixpoint.
4. Walk the body for *sinks* (SQL execution, command execution, ``eval``/``exec``,
   HTML responses, file/redirect/HTTP operations). When a sink receives a tainted
   argument that is not neutralised by a sanitizer, emit a :class:`Finding` at the
   sink's ``file:line``.

This is deliberately a lightweight prototype analyzer: it is intra-procedural
(it does not follow taint across function-call boundaries). Taint propagation is
flow-insensitive (a variable that becomes tainted stays tainted), but the sink
pass is flow-sensitive for *killing* taint: a variable reassigned an
unconditional clean value loses its taint downstream (improvement 4.4). These
limitations are discussed as threats to validity.
"""
from __future__ import annotations

import ast
import re
from typing import Callable, List, Optional, Tuple

from .model import INJECTION_CLASSES, Finding


# --- OWASP LLM Top 10 (apps that call an LLM SDK) ---------------------------
# Only analyze LLM calls when the file imports a supported SDK (kills the
# `something.create(` collision with ORM/other `.create` calls).
_LLM_IMPORT = re.compile(r"(?m)^\s*(?:from|import)\s+(?:openai|anthropic)\b")
# litellm is OpenAI-format: completion(model, messages, ...) returns a response whose
# text is resp.choices[0].message.content (same shape as OpenAI), and text_completion
# (model, prompt, ...) is a role-less prompt. These are resolved through the file's
# imports (never by bare name), so a local completion() is not mistaken for the SDK.
_LITELLM_CHAT_FUNCS = frozenset({"completion", "acompletion"})
_LITELLM_TEXT_FUNCS = frozenset({"text_completion", "atext_completion"})
_LITELLM_FUNCS = _LITELLM_CHAT_FUNCS | _LITELLM_TEXT_FUNCS
# --- LangChain (Python) --------------------------------------------------------
# Any import whose module root is `langchain` or `langchain_<pkg>` (langchain_openai,
# langchain_core, langchain_anthropic, ...). A word boundary after the optional
# `_<pkg>` so `langchainx` does not match.
_LANGCHAIN_IMPORT = re.compile(
    r"(?m)^\s*(?:from|import)\s+langchain(?:_[A-Za-z0-9_]+)?(?![A-Za-z0-9_])")
# Chat-model constructors (allowlist — NOT a broad Chat* prefix, which would wrongly
# include ChatPromptTemplate). A model-bearing value is one of these, a known wrapper
# method on a model, or a prompt|model[|parser] pipe.
_LC_MODEL_CTORS = frozenset({
    "ChatOpenAI", "AzureChatOpenAI", "ChatAnthropic", "ChatAnthropicMessages",
    "ChatGoogleGenerativeAI", "ChatVertexAI", "ChatGoogleVertexAI", "ChatBedrock",
    "ChatBedrockConverse", "BedrockChat", "ChatOllama", "ChatMistralAI", "ChatCohere",
    "ChatGroq", "ChatFireworks", "ChatTogether", "ChatPerplexity", "ChatHuggingFace",
    "ChatLiteLLM", "ChatNVIDIA", "ChatDeepSeek", "ChatXAI", "init_chat_model"})
# Methods that return a still-model-bearing runnable when called on a model.
_LC_MODEL_WRAPPERS = frozenset({
    "bind_tools", "with_structured_output", "bind", "with_config", "with_retry",
    "with_fallbacks", "configurable_fields", "configurable_alternatives", "with_types"})
# Message constructors in an INSTRUCTION position (LLM01). Each self-reports at its own
# call, so a list scan does not also report them. SystemMessagePromptTemplate is used as
# ``SystemMessagePromptTemplate.from_template(X)`` (callee ``from_template``), handled
# separately, so it is not a bare constructor name here.
_LC_INSTRUCTION_MSG_CTORS = frozenset({"SystemMessage"})
# All message constructors, whose content is checked for a hard-coded secret (LLM02) —
# like OpenAI, a secret in any message, not only a system one, is flagged.
_LC_MESSAGE_CTORS = frozenset({
    "SystemMessage", "HumanMessage", "AIMessage", "ChatMessage", "FunctionMessage",
    "ToolMessage"})
# Calls whose first list argument is a message list to scan for ("system", X) tuples
# and {"role": "system", ...} dicts.
_LC_MESSAGE_LIST_METHODS = frozenset({"from_messages", "invoke", "ainvoke"})
# .invoke / .ainvoke on a model (or a model-bearing chain) returns an AIMessage whose
# .content is model output (LLM05 source). .stream is deliberately NOT included.
_LC_INVOKE_METHODS = frozenset({"invoke", "ainvoke"})
# Dotted-name suffixes of an LLM completion/response "create" call (OpenAI +
# Anthropic): client.chat.completions.create, client.completions.create,
# client.responses.create, client.messages.create (sync or awaited).
# Lower-cased dotted-name suffixes; `.chatcompletion`/`.completion` cover the 0.x
# SDK (openai.ChatCompletion.create / Completion.create) still emitted a lot by AI
# assistants.
_LLM_CREATE_SUFFIXES = (".chat.completions.create", ".completions.create",
                        ".responses.create", ".messages.create",
                        ".chatcompletion.create", ".completion.create")
_LLM_CREATE_EXACT = ("chatcompletion.create", "completion.create")
# Keyword args that are instruction slots (LLM01): a role-less / system prompt.
_LLM_INSTRUCTION_KW = {"system", "instructions", "prompt"}
# Keyword args that carry prompt content of any kind (for the secret check).
_LLM_PROMPT_KW = {"system", "instructions", "prompt", "input"}
# message-dict roles that are instruction (not user-data) positions.
_INSTRUCTION_ROLES = {"system", "developer"}
# --- LLM05 "improper output handling": the model's OUTPUT is an untrusted source ---
# Source description used in the LLM05 pass (never says "user input" / "request").
_LLM_OUTPUT_SOURCE = "untrusted LLM model output"
# Attribute names on a completion response that are METADATA, not model text, so a
# chain ending in one is not tainted (e.g. logging `resp.usage.total_tokens` into SQL
# is not an output-handling bug). Model-text / tool-call fields (content, text,
# output_text, arguments, ...) are deliberately NOT here, so they stay tainted.
_LLM_METADATA_FIELDS = frozenset({
    "usage", "id", "model", "created", "created_at", "role", "type", "object",
    "index", "stop_reason", "finish_reason", "system_fingerprint", "service_tier",
    "completion_tokens", "prompt_tokens", "total_tokens", "logprobs",
    "usage_metadata", "response_metadata"})     # LangChain AIMessage metadata
# For SUBSCRIPT access on model-derived data (e.g. json.loads(out)["id"]) only a
# narrow set is metadata, NOT model text: a parsed JSON "id"/"type"/"model"/"role"
# IS model-produced, so those stay tainted. (On the SDK RESPONSE object `resp.id` is
# the response id -> covered by _LLM_METADATA_FIELDS above; the two differ by design.)
_LLM_METADATA_SUBSCRIPT = frozenset({"usage", "finish_reason", "system_fingerprint"})
# Sink classes for which an LLM-output->sink flow is reported as LLM05 (the injection
# sinks this analyzer emits). Access-control / open-redirect / LLM01 / LLM02 excluded.
_LLM05_SINKS = frozenset({
    "sqli", "command_injection", "code_injection", "ssti", "xss", "ssrf",
    "path_traversal"})
# High-confidence hard-coded secret value shapes (provider key prefixes + PEM).
# Deliberately narrow: we flag a value that is unmistakably a live credential, not
# any long string, so a prompt that merely contains base64 data is not a finding.
# A left boundary stops a match inside a hyphenated word (e.g. "task-management-
# system" contains "sk-management-system"), and the `sk-` body must contain a digit
# (real keys do; English compound words don't) -- both kill natural-language FPs.
_SECRET_VALUE_RE = re.compile(
    r"(?<![A-Za-z0-9_\-])"
    r"(sk-(?=[A-Za-z0-9_\-]*[0-9])[A-Za-z0-9_\-]{20,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|xox[baprs]-[A-Za-z0-9\-]{10,}"
    r"|AIza[0-9A-Za-z_\-]{20,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----)")


def _is_oa_create(fname: str) -> bool:
    """OpenAI/Anthropic completion/response create() by dotted-name suffix."""
    f = fname.lower()
    return any(f.endswith(sfx) for sfx in _LLM_CREATE_SUFFIXES) or f in _LLM_CREATE_EXACT


class _LlmBindings:
    """Per-file resolution of which calls are LLM completion calls. openai/anthropic
    are matched by dotted-name suffix (gated on their import, ``has_oa``); litellm is
    matched only through its actual import bindings so a local ``completion()`` or an
    unrelated ``.completion`` is never mistaken for it."""
    __slots__ = ("has_oa", "litellm_modules", "litellm_funcs", "has_langchain",
                 "lc_model_names", "lc_model_attrs", "lc_parser_names",
                 "lc_parser_attrs")

    def __init__(self, has_oa=False, litellm_modules=frozenset(), litellm_funcs=None,
                 has_langchain=False, lc_model_names=frozenset(),
                 lc_model_attrs=frozenset(), lc_parser_names=frozenset(),
                 lc_parser_attrs=frozenset()):
        self.has_oa = has_oa
        self.litellm_modules = litellm_modules      # module aliases: {"litellm", "x"}
        self.litellm_funcs = litellm_funcs or {}    # bound name -> litellm func name
        self.has_langchain = has_langchain
        self.lc_model_names = lc_model_names        # vars bound to a chat model/chain
        self.lc_model_attrs = lc_model_attrs        # self.<attr> bound to one
        self.lc_parser_names = lc_parser_names      # vars bound to an output parser
        self.lc_parser_attrs = lc_parser_attrs      # self.<attr> bound to one

    @property
    def any_sdk(self) -> bool:
        return (self.has_oa or bool(self.litellm_modules) or bool(self.litellm_funcs)
                or self.has_langchain)


_NO_LLM = _LlmBindings()


def _collect_llm_bindings(tree, source: str) -> _LlmBindings:
    has_oa = bool(_LLM_IMPORT.search(source))
    modules = set()
    funcs = {}
    local_defs = {n.name for n in tree.body
                  if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                root = a.name.split(".")[0]
                if root == "litellm":
                    modules.add((a.asname or a.name).split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.module == "litellm" and node.level == 0:
                for a in node.names:
                    if a.name in _LITELLM_FUNCS:
                        bound = a.asname or a.name
                        if bound not in local_defs:   # a local def shadows the import
                            funcs[bound] = a.name
    has_lc = bool(_LANGCHAIN_IMPORT.search(source))
    lc_mn, lc_ma, lc_pn, lc_pa = (_collect_lc_models(tree) if has_lc
                                  else (frozenset(),) * 4)
    return _LlmBindings(has_oa, frozenset(modules), funcs,
                        has_langchain=has_lc, lc_model_names=lc_mn,
                        lc_model_attrs=lc_ma, lc_parser_names=lc_pn,
                        lc_parser_attrs=lc_pa)


def _lc_ctor_name(node):
    """The bare constructor/callee name of a Call, else ''."""
    return _name_of(node.func).split(".")[-1] if isinstance(node, ast.Call) else ""


def _lc_is_model_ctor(node) -> bool:
    return _lc_ctor_name(node) in _LC_MODEL_CTORS


def _lc_is_parser_ctor(node) -> bool:
    """An output-parser constructor: any ``*OutputParser`` (StrOutputParser,
    PydanticOutputParser, ...). Output parsers only — NOT RunnableLambda, which wraps
    arbitrary code that may replace the output."""
    name = _lc_ctor_name(node)
    return bool(name) and name.endswith("OutputParser")


def _flatten_pipe(node):
    """Left-to-right operands of an `a | b | c` BinOp chain."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _flatten_pipe(node.left) + _flatten_pipe(node.right)
    return [node]


def _lc_is_parser_expr(node, pnames, pattrs) -> bool:
    if _lc_is_parser_ctor(node):
        return True
    if isinstance(node, ast.Name):
        return node.id in pnames
    return (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
            and node.value.id == "self" and node.attr in pattrs)


def _lc_is_model_expr(node, mn, ma, pn, pa) -> bool:
    """True if ``node`` evaluates to a chat model or a model-bearing runnable, given the
    resolved sets of model names/attrs (mn/ma) and parser names/attrs (pn/pa)."""
    if isinstance(node, ast.Call):
        if _lc_is_model_ctor(node):
            return True
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr in _LC_MODEL_WRAPPERS:
            return _lc_is_model_expr(func.value, mn, ma, pn, pa)
        return False
    if isinstance(node, ast.Name):
        return node.id in mn
    if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
            and node.value.id == "self"):
        return node.attr in ma
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        operands = _flatten_pipe(node)
        # the LAST model operand; everything after it must be an output parser
        idx = next((i for i in range(len(operands) - 1, -1, -1)
                    if _lc_is_model_expr(operands[i], mn, ma, pn, pa)), None)
        if idx is None:
            return False
        return all(_lc_is_parser_expr(o, pn, pa) for o in operands[idx + 1:])
    return False


def _lc_binding_targets(tree):
    """(name_binds, attr_binds, bad_names, bad_attrs). ``*_binds`` map a plain Assign /
    annotated-assign target (a single ``Name`` or ``self.<attr>``) to its value nodes.
    ``bad_*`` are names/attrs that also appear in a store position we did NOT record a
    clean value for — a function parameter, a ``for``/``with`` target, tuple unpacking,
    an augmented assign or a walrus — so the name is ambiguous and must not be tracked."""
    name_binds, attr_binds, recorded = {}, {}, set()

    def _is_self_attr(t):
        return (isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name)
                and t.value.id == "self")

    def _record(target, value):
        if isinstance(target, ast.Name):
            name_binds.setdefault(target.id, []).append(value)
            recorded.add(id(target))
        elif _is_self_attr(target):
            attr_binds.setdefault(target.attr, []).append(value)
            recorded.add(id(target))

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            if len(node.targets) == 1:
                _record(node.targets[0], node.value)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            _record(node.target, node.value)

    bad_names, bad_attrs = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.arg):
            bad_names.add(node.arg)
        elif (isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
              and id(node) not in recorded):
            bad_names.add(node.id)
        elif (isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store)
              and _is_self_attr(node) and id(node) not in recorded):
            bad_attrs.add(node.attr)
    return name_binds, attr_binds, bad_names, bad_attrs


def _collect_lc_models(tree):
    """File-wide sets of variable names and ``self.<attr>`` names bound to a chat model
    (or a model-bearing chain). A name is tracked only if it has a qualifying binding
    AND every binding of it qualifies (a name rebound to a non-model, or bound anywhere
    ambiguously, is dropped). A small fixpoint resolves a name/chain that references an
    earlier model (e.g. ``llm = llm.bind_tools(t)``) or a parser variable."""
    name_binds, attr_binds, bad_names, bad_attrs = _lc_binding_targets(tree)

    def _eligible(binds, bad):
        return {k: v for k, v in binds.items() if k not in bad}

    name_binds = _eligible(name_binds, bad_names)
    attr_binds = _eligible(attr_binds, bad_attrs)

    # parser names/attrs first (chains depend on them; parsers don't depend on models)
    pn, pa = frozenset(), frozenset()
    for _ in range(8):
        npn = frozenset(k for k, vs in name_binds.items()
                        if vs and all(_lc_is_parser_expr(v, pn, pa) for v in vs))
        npa = frozenset(k for k, vs in attr_binds.items()
                        if vs and all(_lc_is_parser_expr(v, pn, pa) for v in vs))
        if (npn, npa) == (pn, pa):
            break
        pn, pa = npn, npa

    def _ok(vs, mn, ma, k_name=None, k_attr=None):
        # every binding qualifies once the name itself is assumed model-bearing
        m2 = mn | ({k_name} if k_name else set())
        a2 = ma | ({k_attr} if k_attr else set())
        return (vs and any(_lc_is_model_expr(v, mn, ma, pn, pa) for v in vs)
                and all(_lc_is_model_expr(v, m2, a2, pn, pa) for v in vs))

    mn, ma = frozenset(), frozenset()
    for _ in range(8):
        nmn = frozenset(k for k, vs in name_binds.items() if _ok(vs, mn, ma, k_name=k))
        nma = frozenset(k for k, vs in attr_binds.items() if _ok(vs, mn, ma, k_attr=k))
        if (nmn, nma) == (mn, ma):
            break
        mn, ma = nmn, nma
    return mn, ma, pn, pa


def _is_langchain_invoke(node, b: _LlmBindings) -> bool:
    """A ``<model>.invoke(...)`` / ``.ainvoke(...)`` whose receiver is a model-bearing
    expression — the AIMessage it returns is an LLM05 output source."""
    if not (b.has_langchain and isinstance(node, ast.Call)):
        return False
    func = node.func
    return (isinstance(func, ast.Attribute) and func.attr in _LC_INVOKE_METHODS
            and _lc_is_model_expr(func.value, b.lc_model_names, b.lc_model_attrs,
                                  b.lc_parser_names, b.lc_parser_attrs))


def _llm_call_kind(node, b: _LlmBindings):
    """'oa' | 'litellm_chat' | 'litellm_text' | None for a Call node."""
    if not isinstance(node, ast.Call):
        return None
    func = node.func
    if b.has_oa and _is_oa_create(_name_of(func)):
        return "oa"
    if isinstance(func, ast.Attribute) and func.attr in _LITELLM_FUNCS:
        if _name_of(func.value) in b.litellm_modules:
            return "litellm_text" if func.attr in _LITELLM_TEXT_FUNCS else "litellm_chat"
    if isinstance(func, ast.Name) and func.id in b.litellm_funcs:
        real = b.litellm_funcs[func.id]
        return "litellm_text" if real in _LITELLM_TEXT_FUNCS else "litellm_chat"
    return None


def _is_llm_call(node, b: _LlmBindings) -> bool:
    return _llm_call_kind(node, b) is not None


def _is_llm_metadata(node) -> bool:
    """A model-response field that is metadata, not model text, so it does not taint in
    the LLM05 pass. Attribute access on the SDK response object uses the full set;
    SUBSCRIPT access (on parsed JSON the model produced) uses the narrow set only."""
    if isinstance(node, ast.Attribute):
        return node.attr in _LLM_METADATA_FIELDS
    if isinstance(node, ast.Subscript):
        key = _const_str(node.slice)
        return bool(key) and (key in _LLM_METADATA_SUBSCRIPT or key.endswith("_tokens"))
    return False


def _resolve_elts(node, scope):
    """Elements of a list/tuple literal, resolving a bare name to a literal it was
    assigned (so ``messages=msgs`` where ``msgs = [ ... ]`` is inspectable)."""
    if isinstance(node, (ast.List, ast.Tuple)):
        return node.elts
    if isinstance(node, ast.Name):
        lit = scope.list_literals.get(node.id)
        if isinstance(lit, (ast.List, ast.Tuple)):
            return lit.elts
    return []


def _dict_value(node, key: str):
    """Value for a constant string *key* in a dict literal, or None."""
    if not isinstance(node, ast.Dict):
        return None
    for k, v in zip(node.keys, node.values):
        if k is not None and _const_str(k) == key:
            return v
    return None


def _kw_value(node, name):
    for k in node.keywords:
        if k.arg == name:
            return k.value
    return None


def _messages_node(node, kind):
    """The messages list expression: the ``messages=`` kwarg, or (litellm only) the
    second positional arg of ``completion(model, messages)``."""
    m = _kw_value(node, "messages")
    if m is None and kind == "litellm_chat" and len(node.args) >= 2:
        m = node.args[1]
    return m


def _llm_instruction_args(node, scope, kind) -> list:
    """Arg expressions that sit in an INSTRUCTION slot of an LLM call."""
    out = []
    if kind == "litellm_text":
        # text_completion(model, prompt): the whole prompt is a role-less instruction
        p = _kw_value(node, "prompt")
        if p is None and len(node.args) >= 2:
            p = node.args[1]
        if p is not None:
            out.append(p)
        return out
    for k in node.keywords:
        if k.arg in _LLM_INSTRUCTION_KW:
            out.append(k.value)
    msgs = _messages_node(node, kind)
    if msgs is not None:
        for el in _resolve_elts(msgs, scope):
            if _const_str(_dict_value(el, "role")) in _INSTRUCTION_ROLES:
                c = _dict_value(el, "content")
                if c is not None:
                    out.append(c)
    return out


def _llm_prompt_args(node, scope, kind) -> list:
    """Arg expressions carrying any prompt content of an LLM call."""
    out = []
    if kind == "litellm_text":
        p = _kw_value(node, "prompt")
        if p is None and len(node.args) >= 2:
            p = node.args[1]
        if p is not None:
            out.append(p)
        return out
    for k in node.keywords:
        if k.arg in _LLM_PROMPT_KW:
            out.append(k.value)
    msgs = _messages_node(node, kind)
    if msgs is not None:
        for el in _resolve_elts(msgs, scope):
            c = _dict_value(el, "content")
            if c is not None:
                out.append(c)
    return out


def _lc_message_list(node):
    """The message-list argument of a ``ChatPromptTemplate(...)`` or ``.from_messages(...)``
    call (a ``model.invoke([...])`` list is handled at the call site, gated on a model
    receiver)."""
    if _lc_ctor_name(node) == "ChatPromptTemplate":
        return node.args[0] if node.args else None
    func = node.func
    if isinstance(func, ast.Attribute) and func.attr == "from_messages":
        return node.args[0] if node.args else None
    return None


def _lc_first_content(node, content_kw=True):
    """content= kwarg (if *content_kw*) else first positional arg of a call."""
    c = _kw_value(node, "content") if content_kw else None
    if c is None and node.args:
        c = node.args[0]
    return c


def _lc_instruction_content(node) -> list:
    """[content] when *node* is an instruction-position message: a ``SystemMessage(...)``
    or a ``SystemMessagePromptTemplate.from_template(...)`` call."""
    if _lc_ctor_name(node) in _LC_INSTRUCTION_MSG_CTORS:
        c = _lc_first_content(node)
        return [c] if c is not None else []
    func = node.func
    if (isinstance(func, ast.Attribute) and func.attr == "from_template"
            and _name_of(func.value).split(".")[-1] == "SystemMessagePromptTemplate"):
        c = _lc_first_content(node, content_kw=False)   # from_template(template)
        return [c] if c is not None else []
    return []


def _lc_message_ctor_content(node) -> list:
    """[content] when *node* is any message constructor (System/Human/AI/...), for the
    LLM02 secret check."""
    if _lc_ctor_name(node) not in _LC_MESSAGE_CTORS:
        return []
    c = _lc_first_content(node)
    return [c] if c is not None else []


def _lc_tuple_role_content(el):
    """(role, content_node) for a ``("role", content)`` tuple element, else (None, None)."""
    if isinstance(el, ast.Tuple) and len(el.elts) == 2:
        role = _const_str(el.elts[0])
        if role is not None:
            return role, el.elts[1]
    return None, None


def _lc_list_contents(msgs, scope, instruction_only: bool) -> list:
    """Content expressions of a LangChain message list: ``("system", X)`` tuples and
    ``{"role": "system", "content": X}`` dicts (system/developer roles only when
    *instruction_only*, every role otherwise). Message-constructor elements are skipped —
    a SystemMessage in the list self-reports at its own call."""
    out = []
    for el in _resolve_elts(msgs, scope):
        if isinstance(el, ast.Call):
            continue
        role, content = _lc_tuple_role_content(el)
        if content is None:
            role = _const_str(_dict_value(el, "role"))
            content = _dict_value(el, "content")
        if content is None:
            continue
        if instruction_only and role not in _INSTRUCTION_ROLES:
            continue
        out.append(content)
    return out


def _is_secret_literal(node) -> bool:
    return (isinstance(node, ast.Constant) and isinstance(node.value, str)
            and bool(_SECRET_VALUE_RE.search(node.value)))


def _expr_has_secret(node, scope) -> bool:
    """A hard-coded secret literal (direct, or via a var assigned one) in *node*."""
    for sub in ast.walk(node):
        if _is_secret_literal(sub):
            return True
        if isinstance(sub, ast.Name) and sub.id in scope.secret_vars:
            return True
    return False


# --- Source recognition -----------------------------------------------------

# Request attributes that carry user input (Django / Flask / FastAPI Request).
REQUEST_ATTRS = {
    "GET", "POST", "QUERY", "query_params", "path_params", "data", "body",
    "args", "values", "form", "files", "cookies", "headers", "json", "content",
    "query", "params", "get_json",
}
# Base identifiers commonly bound to the incoming request object.
REQUEST_BASES = {"request", "req", "self.request"}

# Callables that remove taint, each tied to the vulnerability class(es) it
# actually neutralises (improvement 4.1). A sanitizer makes its value safe only
# for its classes, so html.escape(x) stops XSS but NOT SQL injection:
# cursor.execute("... " + html.escape(x)) is still reported. Numeric casts and
# content-free encoders (base64/percent/JSON) are safe across every injection
# class (INJECTION_CLASSES) but never neutralise an access-control class (IDOR).
# Keyed by the call's final name (e.g. "escape" for markupsafe.escape).
SANITIZER_NAMES = {
    # numeric cast / boolean / encoding -> safe for every injection sink
    "int": INJECTION_CLASSES, "float": INJECTION_CLASSES, "bool": INJECTION_CLASSES,
    "b64encode": INJECTION_CLASSES, "json_dumps": INJECTION_CLASSES,
    "quote": INJECTION_CLASSES, "quote_plus": INJECTION_CLASSES,   # percent-encoding
    "mark_safe_off": INJECTION_CLASSES, "sanitize": INJECTION_CLASSES,
    # HTML/markup escaping -> XSS only
    "escape": frozenset({"xss"}), "escape_html": frozenset({"xss"}),
    "clean": frozenset({"xss"}),                                   # bleach.clean
    # shell quoting -> command injection only
    "escapeshellarg": frozenset({"command_injection"}),
    "shlex_quote": frozenset({"command_injection"}),
}
# Fully-qualified sanitizers whose dotted name pins the class precisely.
SANITIZER_FULL = {
    "html.escape": frozenset({"xss"}), "markupsafe.escape": frozenset({"xss"}),
    "cgi.escape": frozenset({"xss"}), "bleach.clean": frozenset({"xss"}),
    "shlex.quote": frozenset({"command_injection"}),
    "urllib.parse.quote": INJECTION_CLASSES,                       # percent-encoding
}

# Standard-library http.server: inside a *RequestHandler subclass these `self`
# attributes carry the raw request (path + query string, headers, body).
HTTP_HANDLER_ATTRS = {"path", "headers", "rfile", "requestline"}

# Calls whose result does NOT carry their arguments' taint. Every other call
# propagates taint from its receiver/arguments (unless it is a sanitizer), which
# is what lets taint survive helpers such as split/unquote/re.findall/dict(...).
NON_PROPAGATING = {
    "len", "isinstance", "issubclass", "hasattr", "callable", "type", "id", "hash",
    "range", "execute", "executemany", "executescript", "connect", "cursor",
    "commit", "close", "flush", "time", "ctime", "now",
}

# FastAPI parameter markers whose presence means "this parameter is user input".
FASTAPI_PARAM_MARKERS = {"Query", "Path", "Body", "Form", "Cookie", "Header", "File"}
# FastAPI route-decorator method names.
ROUTE_METHODS = {"get", "post", "put", "delete", "patch", "options",
                 "head", "api_route", "route", "websocket"}
# Parameter names never treated as user input.
PARAM_SKIP = {"self", "cls", "request", "req", "db", "session", "background_tasks",
              "response", "websocket", "current_user", "settings"}

# How a request attribute delivers its input (used to tell the dynamic search
# whether a parameter is reachable with a GET query string).
_ATTR_METHOD = {
    "GET": "GET", "QUERY": "GET", "query_params": "GET", "args": "GET",
    "query": "GET", "params": "GET",
    "POST": "POST", "form": "POST", "data": "POST", "body": "POST",
    "json": "POST", "get_json": "POST", "files": "POST", "content": "POST",
    "values": "REQUEST", "cookies": "COOKIE", "headers": "HEADER",
    "path_params": "PATH",
}
# FastAPI parameter marker -> input method.
_MARKER_METHOD = {"Query": "GET", "Path": "PATH", "Body": "POST", "Form": "POST",
                  "File": "POST", "Cookie": "COOKIE", "Header": "HEADER"}
# Flask route path segment: <name> or <converter:name> (e.g. <int:uid>).
_FLASK_PATH_PARAM = re.compile(r"<(?:[^:>]+:)?(\w+)>")

# --- IDOR (broken object-level access control, OWASP A01) --------------------
# A request-controlled id reaching a by-id data fetch, in a handler that performs
# no ownership / authorization check. Decorators that imply an access check:
IDOR_GUARD_DECORATORS = {"login_required", "permission_required", "user_passes_test",
                         "staff_member_required", "permission_classes",
                         "has_permissions", "authenticated"}
# A real authorization *action* in the handler suppresses its IDOR findings.
# Only explicit permission calls/exceptions count -- NOT the mere presence of a
# variable named user/owner/account (those over-suppressed real IDOR before).
_IDOR_AUTHZ_RE = re.compile(
    r"\bhas_perm\s*\(|\bhas_object_permission\b|PermissionDenied|self\.get_object\s*\(|"
    r"\bauthorize\s*\(|\bcheck_object_permissions\b|\bcheck_owner\s*\(|\brequire_\w+\s*\(")
# Keyword names that scope a query to an owner; when one of these is passed on the
# fetch itself with a current-user value, the fetch is authorized (not IDOR).
IDOR_OWNER_KEYS = {"user", "owner", "created_by", "account", "tenant", "author",
                   "user_id", "owner_id", "created_by_id", "account_id",
                   "tenant_id", "author_id", "owner_user"}
_CUR_USER_RE = re.compile(r"\brequest\.user\b|\bcurrent_user\b|self\.request\.user")


def _const_str(node) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _subscript_key(node: ast.Subscript):
    """The subscript expression (Python 3.9+ stores it directly in ``slice``)."""
    return node.slice


def route_path_params(template: str) -> List[str]:
    """Names of ``{param}`` placeholders in a FastAPI route template."""
    return re.findall(r"\{(\w+)(?::[^}]*)?\}", template or "")


def _name_of(node) -> str:
    """Return the dotted call/attribute name, e.g. ``os.system`` or ``cursor.execute``."""
    if isinstance(node, ast.Attribute):
        base = _name_of(node.value)
        return (base + "." if base else "") + node.attr
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Call):
        return _name_of(node.func)
    return ""


class _FuncScope:
    """Taint state for a single function (or the synthetic module scope)."""

    def __init__(self, framework: str, func_name: str = "", http_handler: bool = False,
                 summaries: Optional[dict] = None, llm_source: bool = False,
                 llm_bindings=None):
        self.framework = framework
        self.func_name = func_name
        self.http_handler = http_handler   # method of an http.server RequestHandler
        # LLM05 pass: the ONLY taint source is an LLM completion result (model output);
        # request/input/argv/environ are not sources here (see is_source_expr).
        self.llm_source = llm_source
        # Per-file resolution of which calls are LLM completion calls (openai/
        # anthropic/litellm). Needed in both passes for is_source_expr and the sinks.
        self.llm_bindings = llm_bindings if llm_bindings is not None else _NO_LLM
        self.guarded = False               # handler has an ownership/authz check (IDOR)
        self.tainted = {}   # var name -> human-readable source description
        self.sanitized = {} # var name -> frozenset of classes it is already safe for
        self.origin = {}    # var name -> (request param, input method)
        self.secret_vars = set()  # var names assigned a hard-coded secret literal
        self.list_literals = {}   # var name -> the List/Tuple literal it was bound to
        # Inter-procedural summaries (improvement 4.2): name -> {params,
        # returns_source, sink_params}. Shared ref so fixpoint updates are visible.
        self.summaries = summaries if summaries is not None else {}

    def _returns_source_call(self, node) -> bool:
        """True if *node* calls a local helper that hands back user input."""
        if not isinstance(node, ast.Call):
            return False
        fname = _name_of(node.func)
        s = self.summaries.get(fname) or self.summaries.get(fname.split(".")[-1])
        return bool(s and s["returns_source"])

    # --- request-parameter recovery (for the SAST-guided dynamic search) ----

    def _direct_param(self, node) -> Optional[Tuple[str, str]]:
        """(param, method) if *node* reads one named request parameter, e.g.
        ``request.GET.get('q')`` or ``request.GET['q']``."""
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr in ("get", "getlist", "getone") and node.args:
            key = _const_str(node.args[0])
            if key and self._req_attr_desc(node.func.value):
                return key, _ATTR_METHOD.get(node.func.value.attr, "GET")
        if isinstance(node, ast.Subscript):
            key = _const_str(_subscript_key(node))
            if key and self._req_attr_desc(node.value):
                return key, _ATTR_METHOD.get(node.value.attr, "GET")
        return None

    def origin_of(self, node) -> Optional[Tuple[str, str]]:
        """Best-effort (param, method) behind the taint in expression *node*."""
        for sub in ast.walk(node):
            ep = self._direct_param(sub)
            if ep:
                return ep
            if isinstance(sub, ast.Name) and sub.id in self.origin:
                return self.origin[sub.id]
        return None

    def _helper_source_label(self) -> str:
        """What a source-returning helper hands back, in the current pass's terms."""
        return _LLM_OUTPUT_SOURCE if self.llm_source else "user input"

    def is_source_expr(self, node) -> Optional[str]:
        """Return a source description if *node* reads untrusted input directly."""
        if self.llm_source:
            # LLM05 pass: the ONLY source is a completion/response create() call, so a
            # value assigned from it (and any content chain off it) is model output.
            # Request/input/argv/environ are NOT sources in this pass.
            if isinstance(node, ast.Await):
                return self.is_source_expr(node.value)
            if isinstance(node, ast.Call) and (
                    _is_llm_call(node, self.llm_bindings)
                    or _is_langchain_invoke(node, self.llm_bindings)):
                return _LLM_OUTPUT_SOURCE
            return None
        # input(...) builtin
        if isinstance(node, ast.Call):
            fname = _name_of(node.func)
            if fname == "input":
                return "input()"
            if fname.split(".")[-1] in ("getvalue", "getfirst", "getlist") and \
                    "FieldStorage" in fname or fname.endswith("FieldStorage"):
                return "cgi.FieldStorage"
            # request.GET.get('x'), request.query_params.get(...), await request.json()
            tgt = node.func
            if isinstance(tgt, ast.Attribute):
                desc = self._req_attr_desc(tgt.value)
                if desc:
                    return desc
            # parse_qs(environ['QUERY_STRING']) etc. -> taint flows via its argument
        # request.GET  /  request.query_params  /  request.data ...
        if isinstance(node, ast.Attribute):
            desc = self._req_attr_desc(node)
            if desc:
                return desc
            # http.server: self.path / self.headers / self.rfile in a RequestHandler
            if self.http_handler and isinstance(node.value, ast.Name) \
                    and node.value.id == "self" and node.attr in HTTP_HANDLER_ATTRS:
                return f"http.server request (self.{node.attr})"
        # request.GET['id'] / request.POST['x'] / sys.argv[1] / environ['QUERY_STRING']
        if isinstance(node, ast.Subscript):
            base = node.value
            desc = self._req_attr_desc(base)
            if desc:
                return desc
            bn = _name_of(base)
            if bn in ("sys.argv", "argv"):
                return "sys.argv"
            if bn in ("environ", "os.environ") or bn.endswith(".environ"):
                return "WSGI environ"
        if isinstance(node, ast.Await):
            return self.is_source_expr(node.value)
        return None

    def _req_attr_desc(self, node) -> Optional[str]:
        """If *node* is a request-input attribute chain, describe it; else None."""
        if isinstance(node, ast.Attribute) and node.attr in REQUEST_ATTRS:
            base = _name_of(node.value)
            if base in REQUEST_BASES or base.endswith("request") or base.endswith("req"):
                return f"{base}.{node.attr}"
        return None

    def sanitizer_classes(self, node) -> Optional[frozenset]:
        """The classes a sanitizer call neutralises, or None if *node* is not a
        known sanitizer."""
        if isinstance(node, ast.Call):
            fname = _name_of(node.func)
            if fname in SANITIZER_FULL:
                return SANITIZER_FULL[fname]
            last = fname.split(".")[-1]
            if last in SANITIZER_NAMES:
                return SANITIZER_NAMES[last]
        return None

    def _taint_children(self, node) -> list:
        """The sub-expressions through which taint propagates for *node* (the same
        structure taint_of and taint_san both walk)."""
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            return [node.left, node.right]
        if isinstance(node, ast.JoinedStr):           # f"...{x}..."
            return [v.value for v in node.values if isinstance(v, ast.FormattedValue)]
        if isinstance(node, ast.Call):
            # A call's result carries the taint of its receiver or any argument
            # ("...".format(x), x.split('?'), unquote(x), dict(gen), helper(x) ...),
            # except for NON_PROPAGATING calls (sanitizers are handled separately).
            if _name_of(node.func).split(".")[-1] in NON_PROPAGATING:
                return []
            out = []
            if isinstance(node.func, ast.Attribute):
                out.append(node.func.value)
            for a in list(node.args) + [k.value for k in node.keywords]:
                out.append(a.value if isinstance(a, ast.Starred) else a)
            return out
        if isinstance(node, ast.Lambda):              # re.sub(..., lambda m: x, ...)
            return [node.body]
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            parts = [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
            return parts + [g.iter for g in node.generators]
        if isinstance(node, ast.Dict):
            return [v for v in node.values if v is not None]
        if isinstance(node, ast.Starred):
            return [node.value]
        if isinstance(node, ast.Subscript):           # tainted[...] , dict.get handled above
            return [node.value]
        if isinstance(node, ast.Attribute):           # tainted.attr
            return [node.value]
        if isinstance(node, ast.Await):
            return [node.value]
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return list(node.elts)
        if isinstance(node, ast.IfExp):
            return [node.body, node.orelse]
        return []

    def taint_of(self, node, vuln: Optional[str] = None) -> Optional[str]:
        """Return a source description if *node* carries taint that is NOT
        sanitized for vulnerability class *vuln* (improvement 4.1).

        With *vuln* None, any sanitizer suppresses the taint (the pre-4.1
        behaviour, kept for the access-control sinks a content sanitizer does not
        address, e.g. IDOR)."""
        if node is None:
            return None
        if self.llm_source and _is_llm_metadata(node):
            return None                               # response metadata, not model text
        sc = self.sanitizer_classes(node)
        if sc is not None:
            if vuln is None or vuln in sc:
                return None
            # Sanitized for another class only: taint still flows for *vuln*
            # through the wrapped argument(s) -> fall through to the children.
        if self._returns_source_call(node):           # 4.2: source-returning helper
            return f"{self._helper_source_label()} (returned by {_name_of(node.func)}())"
        direct = self.is_source_expr(node)
        if direct:
            return direct
        if isinstance(node, ast.Name):
            src = self.tainted.get(node.id)
            if src is None:
                return None
            if vuln is not None and vuln in self.sanitized.get(node.id, frozenset()):
                return None
            return src
        if isinstance(node, ast.Constant):
            return None
        for child in self._taint_children(node):
            t = self.taint_of(child, vuln)
            if t:
                return t
        return None

    def taint_san(self, node) -> Tuple[Optional[str], frozenset]:
        """For a value expression during propagation, return (source description,
        classes it is safe for). A value neutralised for every injection class is
        treated as clean (returns (None, ...)) so it never taints the target."""
        if node is None:
            return None, frozenset()
        if self.llm_source and _is_llm_metadata(node):
            return None, frozenset()               # response metadata, not model text
        sc = self.sanitizer_classes(node)
        if sc is not None:
            if INJECTION_CLASSES <= sc:
                return None, frozenset()           # universal sanitizer -> clean
            src, inner = self._children_taint_san(node)
            if src is None:
                return None, frozenset()
            return src, inner | sc                 # safe for this class downstream
        if self._returns_source_call(node):           # 4.2: source-returning helper
            return f"{self._helper_source_label()} (returned by {_name_of(node.func)}())", frozenset()
        direct = self.is_source_expr(node)
        if direct:
            return direct, frozenset()
        if isinstance(node, ast.Name):
            return self.tainted.get(node.id), self.sanitized.get(node.id, frozenset())
        if isinstance(node, ast.Constant):
            return None, frozenset()
        return self._children_taint_san(node)

    def _children_taint_san(self, node) -> Tuple[Optional[str], frozenset]:
        """Combine taint/san across a composite node's tainted children: the
        source is the first tainted child's; a class is safe only if *every*
        tainted part is safe for it (intersection)."""
        found = []
        for child in self._taint_children(node):
            s, sn = self.taint_san(child)
            if s is not None:
                found.append((s, sn))
        if not found:
            return None, frozenset()
        san = set(found[0][1])
        for _, sn in found[1:]:
            san &= sn
        return found[0][0], frozenset(san)


class PythonAnalyzer:
    """Analyze a single Python source file for a given framework."""

    def __init__(self, framework: str = "python-native"):
        self.framework = framework

    def analyze(self, rel_path: str, source: str,
                on_source: Optional[Callable] = None) -> List[Finding]:
        try:
            tree = ast.parse(source, filename=rel_path)
        except SyntaxError:
            return []
        self._lines = source.splitlines()
        self._rel = rel_path
        self._on_source = on_source
        self._template_names = _template_class_names(tree)
        self._llm_bindings = _collect_llm_bindings(tree, source)
        self._llm_mode = False            # pass 1 (request/input sources)
        findings: List[Finding] = []

        # Inter-procedural summaries (improvement 4.2): learn, for every function
        # in the file, whether it RETURNS user input (a source-returning helper)
        # and which of its parameters flow to a dangerous SINK. Built before the
        # main pass so call sites can use them. (Taint flowing *through* an
        # argument to the call's result is already handled by call propagation.)
        self._summaries = {}
        self._build_summaries(tree)

        # Module-level (native scripts with no functions) plus each function body.
        module_scope = _FuncScope(self.framework, summaries=self._summaries,
                                  llm_bindings=self._llm_bindings)
        self._seed_module(tree, module_scope)
        self._fixpoint(tree.body, module_scope)
        self._collect_sinks(tree.body, module_scope, findings)
        # Module-level secrets / list literals are in scope inside every function
        # (a module-level `API_KEY = "sk-..."` or messages template used in a call).
        module_secrets = set(module_scope.secret_vars)
        module_lists = dict(module_scope.list_literals)

        # Methods of http.server request-handler classes read the raw request
        # from self.path / self.headers / self.rfile (stdlib web apps).
        handler_methods = set()
        for cls in ast.walk(tree):
            if isinstance(cls, ast.ClassDef) and any(
                    _name_of(b).split(".")[-1].endswith("RequestHandler") for b in cls.bases):
                handler_methods.update(id(n) for n in cls.body
                                       if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                scope = _FuncScope(self.framework, node.name,
                                   http_handler=id(node) in handler_methods,
                                   summaries=self._summaries,
                                   llm_bindings=self._llm_bindings)
                scope.guarded = self._has_ownership_guard(node)
                scope.secret_vars |= module_secrets
                for _n, _lit in module_lists.items():
                    scope.list_literals.setdefault(_n, _lit)
                self._seed_params(node, scope)
                self._fixpoint(node.body, scope)
                self._collect_sinks(node.body, scope, findings)

        # LLM05 (improper output handling): a SECOND pass whose only taint source is
        # an LLM completion result (model output). It reuses the very same sinks and
        # sanitizers, so a model-output -> SQL/command/eval/SSTI/HTML/SSRF/path flow is
        # caught and relabelled; request-tainted flows already reported in pass 1 are
        # not duplicated. Only runs for files that import a supported LLM SDK.
        if self._llm_bindings.any_sdk:
            pass1 = list(findings)
            self._llm_mode = True
            self._summaries = {}
            self._build_summaries(tree)               # summaries in LLM-source terms
            p2: List[Finding] = []
            mod2 = _FuncScope(self.framework, summaries=self._summaries, llm_source=True,
                              llm_bindings=self._llm_bindings)
            self._seed_module(tree, mod2)
            self._fixpoint(tree.body, mod2)
            self._collect_sinks(tree.body, mod2, p2)
            mod2_secrets = set(mod2.secret_vars)
            mod2_lists = dict(mod2.list_literals)
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    scope = _FuncScope(self.framework, node.name,
                                       http_handler=id(node) in handler_methods,
                                       summaries=self._summaries, llm_source=True,
                                       llm_bindings=self._llm_bindings)
                    scope.secret_vars |= mod2_secrets
                    for _n, _lit in mod2_lists.items():
                        scope.list_literals.setdefault(_n, _lit)
                    # No _seed_params: a parameter is not model output (inter-procedural
                    # LLM-output flow is modelled by returns_source summaries instead).
                    self._fixpoint(node.body, scope)
                    self._collect_sinks(node.body, scope, p2)
            findings.extend(self._relabel_llm05(p2, pass1))
            self._llm_mode = False
        return findings

    def _relabel_llm05(self, pass2: List[Finding], pass1: List[Finding]) -> List[Finding]:
        """Keep the pass-2 findings whose sink class is an LLM05 injection sink, relabel
        them to ``llm_improper_output_handling``, and drop any that pass 1 already
        reported as that same sink class on that same line (a request-tainted flow)."""
        pass1_sink_lines = {(f.vuln, f.line) for f in pass1}
        out: List[Finding] = []
        seen = set()
        for f in pass2:
            if f.vuln not in _LLM05_SINKS:
                continue
            # Defensive: only relabel a flow that genuinely starts at model output.
            # (Request/input sources are suppressed in the LLM pass, so this should
            # always hold; the guard keeps a stray non-LLM source from being
            # mislabelled as "model output".)
            if not str(f.source).startswith(_LLM_OUTPUT_SOURCE):
                continue
            if (f.vuln, f.line) in pass1_sink_lines:
                continue                              # already a pass-1 finding here
            key = (f.line, f.vuln)
            if key in seen:
                continue
            seen.add(key)
            underlying = f.vuln.replace("_", " ")
            f.vuln = "llm_improper_output_handling"
            f.param, f.method = "", "GET"
            # keep f.source as-is (preserves "(returned by helper())")
            f.how = ("the model's own output (an LLM response), which the application "
                     "does not control")
            f.message = (f"Untrusted model output reaches {f.sink}() "
                         f"(treated as a {underlying} sink).")
            out.append(f)
        return out

    # --- inter-procedural summaries (improvement 4.2) -----------------------

    def _param_names(self, func) -> List[str]:
        """Positional-then-keyword parameter names of *func*, minus framework
        objects (self/request/db/...) that are never a caller-supplied value."""
        a = func.args
        names = [p.arg for p in (list(a.posonlyargs) + list(a.args) + list(a.kwonlyargs))]
        return [n for n in names if n not in PARAM_SKIP]

    def _build_summaries(self, tree):
        """Fixpoint over every function: record returns_source (the function hands
        back user input) and sink_params (a parameter reaches a sink inside it).
        Iterated because one helper may call another."""
        funcs = {}
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                funcs[node.name] = node        # last definition of a name wins
        for name, f in funcs.items():
            self._summaries[name] = {"params": self._param_names(f),
                                     "returns_source": False, "sink_params": set()}
        for _ in range(8):
            changed = False
            for name, f in funcs.items():
                rs, sp = self._summarize_func(f)
                cur = self._summaries[name]
                if rs != cur["returns_source"] or sp != cur["sink_params"]:
                    cur["returns_source"], cur["sink_params"] = rs, sp
                    changed = True
            if not changed:
                break

    def _summarize_func(self, func):
        """Analyze *func* with every parameter treated as tainted, and report
        (returns_source, {(param, vuln)}). Uses the current summaries for any
        helper it calls, so the enclosing fixpoint converges."""
        scope = _FuncScope(self.framework, func.name, summaries=self._summaries,
                           llm_source=self._llm_mode, llm_bindings=self._llm_bindings)
        for p in self._param_names(func):
            scope.tainted[p] = f"parameter '{p}'"
            scope.origin[p] = (p, "PARAM")
        self._fixpoint(func.body, scope)

        # sink_params: run the (flow-sensitive) sink pass into a throwaway list;
        # a finding whose recovered origin is a parameter is a parameter->sink flow.
        tmp: List[Finding] = []
        self._collect_sinks(func.body, scope, tmp)
        params = set(self._param_names(func))
        sink_params = {(f.param, f.vuln) for f in tmp
                       if f.method == "PARAM" and f.param in params}

        # returns_source: a return value tainted by a real input source (not just
        # a parameter, whose through-flow the caller already models).
        returns_source = False
        for node in self._scope_nodes(func.body):
            if isinstance(node, ast.Return) and node.value is not None:
                if scope.taint_of(node.value):
                    ep = scope.origin_of(node.value)
                    if ep is None or ep[1] != "PARAM":
                        returns_source = True
                        break
        return returns_source, sink_params

    def _call_summary(self, node):
        """The summary for a call to a locally-defined function, or None."""
        if not isinstance(node, ast.Call):
            return None
        fname = _name_of(node.func)
        return self._summaries.get(fname) or self._summaries.get(fname.split(".")[-1])

    def _arg_for_param(self, call, params, pname):
        """The argument expression a call passes for parameter *pname*, or None."""
        for kw in call.keywords:
            if kw.arg == pname:
                return kw.value
        try:
            idx = params.index(pname)
        except ValueError:
            return None
        return call.args[idx] if idx < len(call.args) else None

    def _func_source(self, func) -> str:
        start = max(0, getattr(func, "lineno", 1) - 1)
        end = getattr(func, "end_lineno", None) or (start + 60)
        return "\n".join(self._lines[start:end])

    def _has_ownership_guard(self, func) -> bool:
        """True if the handler performs a real authorization action (a guard
        decorator or an explicit permission call), so a by-id fetch inside it is
        not reported as IDOR. Variable *names* no longer count as a guard."""
        for d in func.decorator_list:
            if _name_of(d).split(".")[-1] in IDOR_GUARD_DECORATORS:
                return True
        return bool(_IDOR_AUTHZ_RE.search(self._func_source(func)))

    @staticmethod
    def _call_owner_scoped(node) -> bool:
        """True if this fetch is scoped to the current user, e.g.
        ``Order.objects.get(pk=id, user=request.user)`` -- then it is authorized."""
        for kw in node.keywords:
            if kw.arg in IDOR_OWNER_KEYS:
                try:
                    val = ast.unparse(kw.value)
                except Exception:
                    val = ""
                if _CUR_USER_RE.search(val):
                    return True
        return False

    # --- taint seeding ------------------------------------------------------

    def _seed_module(self, tree, scope):
        pass  # module scope relies on direct sources (input/argv/environ)

    def _seed_params(self, func, scope):
        """Mark route-handler parameters as tainted per framework conventions."""
        is_route = self._is_route_handler(func)
        args = func.args
        all_args = list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs)
        defaults_map = self._default_markers(args)
        has_request = any(a.arg in ("request", "req") for a in all_args)
        path_params = set(self._route_path_params(func))
        flask_params = set(self._flask_route_params(func)) if self.framework == "flask" else set()
        for a in all_args:
            name = a.arg
            if name in PARAM_SKIP:
                continue
            marker = defaults_map.get(name)
            if self.framework == "fastapi":
                # Tainted if it carries a Query/Path/Body/... marker, or is a plain
                # str/int path or query parameter on a route handler.
                if marker in FASTAPI_PARAM_MARKERS or (is_route and self._simple_type(a.annotation)):
                    scope.tainted[name] = f"request parameter '{name}'"
                    if name in path_params:
                        method = "PATH"
                    else:
                        method = _MARKER_METHOD.get(marker, "GET")
                    scope.origin[name] = (name, method)
            elif self.framework == "django":
                # Django view: positional URL kwargs after `request` are user-controlled.
                if has_request and name not in ("request", "req"):
                    scope.tainted[name] = f"URL parameter '{name}'"
                    scope.origin[name] = (name, "PATH")
            elif self.framework == "flask":
                # Flask view: a parameter named by a <converter:name> segment of the
                # route is a user-controlled URL path value. (request.args/form are
                # recognised as sources directly, independent of the parameters.)
                if is_route and name in flask_params:
                    scope.tainted[name] = f"URL parameter '{name}'"
                    scope.origin[name] = (name, "PATH")
            # native: parameters are not assumed to be user input.
            if name in scope.tainted and self._on_source:
                self._on_source(scope.tainted[name], func.lineno)

    def _default_markers(self, args) -> dict:
        """Map param name -> marker call name (Query/Path/...) from its default."""
        out = {}
        names = list(args.posonlyargs) + list(args.args)
        defaults = list(args.defaults)
        if defaults:
            for a, d in zip(names[-len(defaults):], defaults):
                if isinstance(d, ast.Call):
                    out[a.arg] = _name_of(d.func).split(".")[-1]
        for a, d in zip(args.kwonlyargs, args.kw_defaults):
            if isinstance(d, ast.Call):
                out[a.arg] = _name_of(d.func).split(".")[-1]
        return out

    def _simple_type(self, ann) -> bool:
        if ann is None:
            return True
        return _name_of(ann) in ("str", "int", "float", "bool", "")

    def _route_path_params(self, func) -> List[str]:
        """``{param}`` names in the handler's route decorator template, if any."""
        out = []
        for d in func.decorator_list:
            if isinstance(d, ast.Call) and _name_of(d.func).split(".")[-1] in ROUTE_METHODS:
                tmpl = _const_str(d.args[0]) if d.args else None
                for k in d.keywords:
                    if k.arg == "path":
                        tmpl = _const_str(k.value)
                out += route_path_params(tmpl)
        return out

    def _flask_route_params(self, func) -> List[str]:
        """``<converter:name>`` segment names in the handler's Flask route(s)."""
        out = []
        for d in func.decorator_list:
            if isinstance(d, ast.Call) and _name_of(d.func).split(".")[-1] in ROUTE_METHODS:
                tmpl = _const_str(d.args[0]) if d.args else None
                if tmpl:
                    out += _FLASK_PATH_PARAM.findall(tmpl)
        return out

    def _is_route_handler(self, func) -> bool:
        for d in func.decorator_list:
            name = _name_of(d)
            last = name.split(".")[-1]
            if last in ROUTE_METHODS:
                return True
        return False

    # --- taint propagation --------------------------------------------------

    def _scope_nodes(self, stmts):
        """Yield every node in *stmts* without descending into nested function,
        class or lambda bodies (those are analyzed in their own scope).

        A function/class/lambda node is still yielded, but its body is not
        traversed here, so module scope never re-analyzes a function's body."""
        stack = list(stmts)
        while stack:
            node = stack.pop()
            yield node
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef, ast.Lambda)):
                continue
            for child in ast.iter_child_nodes(node):
                stack.append(child)

    def _fixpoint(self, body, scope):
        """Iterate assignments until the tainted set stops growing."""
        assigns = []
        for node in self._scope_nodes(body):
            if isinstance(node, ast.Assign):
                for t in node.targets:
                    assigns.extend(self._pair(t, node.value))
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                assigns.append(([node.target], node.value))
            elif isinstance(node, ast.AugAssign):
                assigns.append(([node.target], node.value))
            elif isinstance(node, (ast.For, ast.AsyncFor)):
                assigns.append(([node.target], node.iter))   # for x in tainted: ...
        changed = True
        guard = 0
        while changed and guard < 50:
            changed = False
            guard += 1
            for targets, value in assigns:
                src, san = scope.taint_san(value)
                if not src:
                    continue
                for t in targets:
                    for name in self._target_names(t):
                        if name not in scope.tainted:
                            scope.tainted[name] = src
                            scope.sanitized[name] = san
                            changed = True
                            if self._on_source:
                                self._on_source(src, getattr(value, "lineno", 0))
                        if name not in scope.origin:
                            ep = scope.origin_of(value)
                            if ep:
                                scope.origin[name] = ep
                                changed = True

    def _pair(self, target, value):
        """Split ``a, b = x, y`` into element-wise assignments so only the
        variables that actually receive tainted values become tainted."""
        if isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)) \
                and len(target.elts) == len(value.elts) \
                and not any(isinstance(e, ast.Starred) for e in target.elts + value.elts):
            out = []
            for t, v in zip(target.elts, value.elts):
                out.extend(self._pair(t, v))
            return out
        return [([target], value)]

    def _target_names(self, target):
        if isinstance(target, ast.Name):
            return [target.id]
        if isinstance(target, (ast.Tuple, ast.List)):
            out = []
            for e in target.elts:
                out += self._target_names(e)
            return out
        if isinstance(target, (ast.Attribute, ast.Subscript)):
            n = _name_of(target)
            return [n] if n else []
        return []

    # --- sink detection -----------------------------------------------------

    def _collect_sinks(self, body, scope, findings):
        """Flow-sensitive sink pass (improvement 4.4). Walk the statements in
        order with a *live* taint set seeded from the fixpoint; a variable
        reassigned a clean value is killed for the statements that follow, so
        ``x = request.GET['q']; x = '5'; cur.execute(x)`` is no longer reported.
        Nested blocks are entered with a copy and their taint is unioned back on
        exit, so a kill buried in a conditional/loop body never leaks out (no
        false negatives) while an unconditional reassignment does."""
        saved_t, saved_s = scope.tainted, scope.sanitized
        scope.tainted = dict(saved_t)
        scope.sanitized = dict(saved_s)
        try:
            self._flow_block(body, scope, findings)
        finally:
            scope.tainted, scope.sanitized = saved_t, saved_s

    def _flow_block(self, stmts, scope, findings):
        for node in stmts:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue                                  # separate scope
            # 1) sinks in this statement's own expressions (not nested blocks),
            #    evaluated before the statement's own reassignment takes effect.
            for call in self._stmt_calls(node):
                self._check_call(call, scope, findings)
            # 2) apply this statement's taint gen/kill to the live state.
            self._apply_flow_assign(node, scope)
            # 3) recurse into nested blocks with copies; union gens back on exit.
            subs = self._sub_blocks(node)
            if subs:
                base_t, base_s = scope.tainted, scope.sanitized
                for block in subs:
                    scope.tainted, scope.sanitized = dict(base_t), dict(base_s)
                    self._flow_block(block, scope, findings)
                    base_t.update(scope.tainted)          # keep gens, drop kills
                    base_s.update(scope.sanitized)
                scope.tainted, scope.sanitized = base_t, base_s

    def _stmt_calls(self, node):
        """Every Call in *node*'s own expressions, not descending into the nested
        statement blocks (those are walked separately by _flow_block)."""
        calls = []
        for field, value in ast.iter_fields(node):
            if field in ("body", "orelse", "finalbody", "handlers"):
                continue
            for item in (value if isinstance(value, list) else [value]):
                if isinstance(item, ast.AST):
                    calls.extend(n for n in ast.walk(item) if isinstance(n, ast.Call))
        return calls

    def _sub_blocks(self, node):
        """The nested statement lists of *node* (if/for/while/with/try bodies)."""
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            return []
        blocks = []
        for field in ("body", "orelse", "finalbody"):
            v = getattr(node, field, None)
            if isinstance(v, list) and v and all(isinstance(x, ast.stmt) for x in v):
                blocks.append(v)
        for h in getattr(node, "handlers", []) or []:
            if getattr(h, "body", None):
                blocks.append(h.body)
        return blocks

    def _apply_flow_assign(self, node, scope):
        """Update the live taint set for an assignment: (re)taint a target from a
        tainted value, or kill it on a clean (re)assignment."""
        def gen_kill(targets, value, allow_kill=True):
            src, san = scope.taint_san(value)
            for t in targets:
                for name in self._target_names(t):
                    if src:
                        scope.tainted[name] = src
                        scope.sanitized[name] = san
                    elif allow_kill:
                        scope.tainted.pop(name, None)
                        scope.sanitized.pop(name, None)

        if isinstance(node, ast.Assign):
            for t in node.targets:
                for targets, value in self._pair(t, node.value):
                    gen_kill(targets, value)
            # track a var assigned a hard-coded secret literal (for LLM02)
            if _is_secret_literal(node.value):
                for t in node.targets:
                    for name in self._target_names(t):
                        scope.secret_vars.add(name)
            # track a var bound to a list/tuple literal (for LLM messages=var); a
            # later rebind to a non-literal drops it.
            for t in node.targets:
                is_lit = isinstance(node.value, (ast.List, ast.Tuple))
                for name in self._target_names(t):
                    if is_lit:
                        scope.list_literals[name] = node.value
                    else:
                        scope.list_literals.pop(name, None)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            gen_kill([node.target], node.value)
        elif isinstance(node, ast.AugAssign):
            # x += value accumulates; a tainted RHS taints x but a clean RHS does
            # not wipe the existing value, so never kill here.
            gen_kill([node.target], node.value, allow_kill=False)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            gen_kill([node.target], node.iter)

    def _check_call(self, node, scope, findings):
        fname = _name_of(node.func)
        last = fname.split(".")[-1]
        pos = node.args

        def first_tainted(args, vuln):
            for a in args:
                t = scope.taint_of(a, vuln)
                if t:
                    return t
            return None

        def dyn_tainted(args, vuln):
            """Tainted AND dynamically built (not a bare constant) -> injectable."""
            for a in args:
                t = scope.taint_of(a, vuln)
                if t and not isinstance(a, ast.Constant):
                    return t
            return None

        # OWASP LLM01/LLM02 — only in files that import a supported LLM SDK, and
        # only on a completion/response create() call (so `.create` does not collide
        # with ORM/other create methods). No other sink matches a create() call.
        llm_kind = None if scope.llm_source else _llm_call_kind(node, scope.llm_bindings)
        if llm_kind is not None:
            for a in _llm_instruction_args(node, scope, llm_kind):  # LLM01: instruction taint
                src = scope.taint_of(a, "llm_prompt_injection")
                if src and not isinstance(a, ast.Constant):
                    self._emit(findings, "llm_prompt_injection", node, fname, src, scope)
                    break
            for a in _llm_prompt_args(node, scope, llm_kind):      # LLM02: hard-coded secret
                if _expr_has_secret(a, scope):
                    self._emit(findings, "llm_sensitive_info_in_prompt", node, fname,
                               "a hard-coded secret in the prompt", scope)
                    break
            return None

        # OWASP LLM01/LLM02 — LangChain (Python). A request-tainted value in an
        # INSTRUCTION-position message (a SystemMessage, a ("system", X) tuple, or a
        # {"role": "system"} dict) is prompt injection; a hard-coded secret in any
        # message is sensitive-info-in-prompt. A user-role message is correct use and
        # not flagged. Each SystemMessage self-reports at its own call.
        if scope.llm_bindings.has_langchain and not scope.llm_source:
            instr = _lc_instruction_content(node)       # LLM01: system message / template
            prompts = _lc_message_ctor_content(node)    # LLM02: any message's content
            if not (instr or prompts):
                lists = []
                ml = _lc_message_list(node)
                if ml is not None:
                    lists.append(ml)
                if _is_langchain_invoke(node, scope.llm_bindings) and node.args:
                    lists.append(node.args[0])   # model.invoke([ ...messages... ])
                for ml in lists:
                    instr += _lc_list_contents(ml, scope, instruction_only=True)
                    prompts += _lc_list_contents(ml, scope, instruction_only=False)
            for a in instr:
                src = scope.taint_of(a, "llm_prompt_injection")
                if src and not isinstance(a, ast.Constant):
                    self._emit(findings, "llm_prompt_injection", node, fname, src, scope)
                    break
            for a in prompts:
                if _expr_has_secret(a, scope):
                    self._emit(findings, "llm_sensitive_info_in_prompt", node, fname,
                               "a hard-coded secret in the prompt", scope)
                    break

        # SQL injection
        if last in ("execute", "executemany", "executescript", "raw", "extra",
                    "annotate_raw") or fname in ("connection.execute",):
            src = dyn_tainted(pos[:1], "sqli")
            if src:
                return self._emit(findings, "sqli", node, fname, src, scope)
        if last == "RawSQL" or fname.endswith("RawSQL"):
            src = dyn_tainted(pos[:1], "sqli")
            if src:
                return self._emit(findings, "sqli", node, fname, src, scope)
        if last == "text":   # sqlalchemy text()
            src = dyn_tainted(pos[:1], "sqli")
            if src:
                return self._emit(findings, "sqli", node, fname, src, scope)

        # OS command injection
        if fname in ("os.system", "os.popen") or last in ("getoutput", "getstatusoutput"):
            src = first_tainted(pos[:1], "command_injection")
            if src:
                return self._emit(findings, "command_injection", node, fname, src, scope)
        if last in ("call", "run", "Popen", "check_output", "check_call") and \
                ("subprocess" in fname or last == "Popen"):
            shell_true = any(isinstance(k.value, ast.Constant) and k.value.value is True
                             for k in node.keywords if k.arg == "shell")
            if shell_true:
                src = first_tainted(pos, "command_injection")
                if src:
                    return self._emit(findings, "command_injection", node, fname, src, scope)

        # IDOR: a request-controlled id reaches a by-id object fetch, and the
        # handler has no ownership/authorization check. These ORM fetches are
        # parameterized (not SQLi) but return an object chosen by the caller.
        if not scope.guarded:
            recv = fname.rsplit(".", 1)[0] if "." in fname else ""
            orm_fetch = (
                last in ("get_object_or_404", "get_list_or_404")
                or (last in ("get", "filter", "get_or_create", "aget", "afilter",
                             "aget_or_create") and recv.endswith(".objects"))
                or last in ("filter_by",)
                or (last == "get" and recv.endswith(".query")))
            if orm_fetch and not self._call_owner_scoped(node):
                # A content sanitizer (even int()) does not make an id non-IDOR,
                # so this access-control sink keeps the pre-4.1 semantics.
                src = first_tainted(list(node.args) + [k.value for k in node.keywords], None)
                if src:
                    return self._emit(findings, "idor", node, fname, src, scope)

        # Code injection
        if fname in ("eval", "exec") or last in ("eval", "exec"):
            src = first_tainted(pos[:1], "code_injection")
            if src:
                return self._emit(findings, "code_injection", node, fname, src, scope)
        if fname in ("pickle.loads", "yaml.load", "cPickle.loads"):
            src = first_tainted(pos[:1], "code_injection")
            if src:
                return self._emit(findings, "code_injection", node, fname, src, scope)

        # Server-side template injection (4.6): user input as the template SOURCE.
        # Only the first argument is the template; values passed as context
        # (render_template_string("Hi {{n}}", n=request.args["n"])) are data.
        if self._is_template_sink(fname, last):
            src = dyn_tainted(pos[:1], "ssti")
            if src:
                return self._emit(findings, "ssti", node, fname, src, scope)

        # XSS / HTML response
        if last in ("HttpResponse", "HttpResponseBadRequest", "HTMLResponse",
                    "mark_safe", "Markup", "format_html"):
            src = first_tainted(pos[:1], "xss")
            if src:
                return self._emit(findings, "xss", node, fname, src, scope)

        # http.server handlers: the response body and the Location header
        if scope.http_handler and fname == "self.wfile.write":
            src = first_tainted(pos[:1], "xss")
            if src:
                return self._emit(findings, "xss", node, fname, src, scope)
        if scope.http_handler and fname == "self.send_header" and len(pos) >= 2 \
                and isinstance(pos[0], ast.Constant) \
                and str(pos[0].value).lower() == "location":
            src = first_tainted(pos[1:2], "open_redirect")
            if src:
                return self._emit(findings, "open_redirect", node, fname, src, scope)

        # Open redirect
        if last in ("redirect", "HttpResponseRedirect", "RedirectResponse"):
            src = first_tainted(pos[:1], "open_redirect")
            if src:
                return self._emit(findings, "open_redirect", node, fname, src, scope)

        # Path traversal / file ops
        if fname == "open" or last in ("send_file", "send_from_directory"):
            src = first_tainted(pos[:1], "path_traversal")
            if src:
                return self._emit(findings, "path_traversal", node, fname, src, scope)
        if fname in ("os.remove", "os.unlink"):
            src = first_tainted(pos[:1], "path_traversal")
            if src:
                return self._emit(findings, "path_traversal", node, fname, src, scope)

        # SSRF
        if fname in ("requests.get", "requests.post", "requests.put", "requests.delete",
                     "urllib.request.urlopen", "httpx.get", "httpx.post") or \
                (last == "urlopen"):
            src = first_tainted(pos[:1], "ssrf")
            if src:
                return self._emit(findings, "ssrf", node, fname, src, scope)

        # Inter-procedural (4.2): a call to a local helper that funnels one of its
        # parameters into a sink -> flag if the matching argument is tainted.
        summ = self._call_summary(node)
        if summ and summ["sink_params"]:
            for pname, vuln in summ["sink_params"]:
                arg = self._arg_for_param(node, summ["params"], pname)
                if arg is None:
                    continue
                src = scope.taint_of(arg, vuln)
                if src:
                    return self._emit(findings, vuln, node,
                                      f"{fname}() -> {vuln} sink", src, scope)

    def _is_template_sink(self, fname: str, last: str) -> bool:
        """A call that compiles its first argument as template source."""
        if last in ("render_template_string", "from_string"):
            return True
        if fname in _TEMPLATE_QUALIFIED:
            return True
        # A bare Template(...) only when it was imported from a template engine,
        # so string.Template (plain $-substitution, no code) is never a sink.
        return fname in getattr(self, "_template_names", ())

    def _emit(self, findings, vuln, node, sink, source, scope):
        line = getattr(node, "lineno", 0)
        code = self._lines[line - 1] if 0 < line <= len(self._lines) else ""
        ep = None
        for arg in list(node.args) + [k.value for k in node.keywords]:
            ep = scope.origin_of(arg)
            if ep:
                break
        param, method = ep or ("", "GET")
        f = Finding(vuln=vuln, file=self._rel, line=line, sink=sink,
                    source=source, framework=self.framework, code=code,
                    column=getattr(node, "col_offset", 0),
                    param=param, method=method, function=scope.func_name,
                    message=f"Tainted value from {source} reaches {sink}().")
        findings.append(f)
        if self._on_source:
            self._on_source(source, line)


# Template engines whose Template class compiles its argument as template source
# (Jinja2/Mako/Tornado/Django). string.Template is deliberately absent.
_TEMPLATE_MODULES = ("jinja2", "mako.template", "tornado.template", "django.template")
_TEMPLATE_QUALIFIED = frozenset(f"{m}.Template" for m in _TEMPLATE_MODULES) | {"template.Template"}


def _template_class_names(tree) -> frozenset:
    """Local names bound to a template engine's Template class by
    ``from jinja2 import Template [as T]`` (and the Mako/Tornado/Django forms)."""
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module in _TEMPLATE_MODULES:
            for alias in node.names:
                if alias.name == "Template":
                    names.add(alias.asname or alias.name)
    return frozenset(names)
