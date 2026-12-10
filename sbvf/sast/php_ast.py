"""Optional tree-sitter backend for the PHP analyzer (improvement 4.3).

The core scanner runs on the standard library alone, so the quote-aware lexer in
:mod:`sbvf.sast.php` is always available. When the optional ``php`` extra is
installed (``pip install "sbvf[php]"``, i.e. ``tree-sitter`` + ``tree-sitter-php``)
this module supplies the *structural* facts the lexer can only approximate:

* function/method boundaries — the lexer counts ``{``/``}`` without knowing about
  strings or comments, so a ``"}"`` inside a body truncates it;
* parameter lists — a regex over ``(...)`` stops at the first ``)``, so a default
  such as ``$a = array()`` hides every later parameter;
* call arguments — split on real argument nodes instead of a hand-rolled,
  escape-unaware comma scan.

Taint propagation itself is unchanged and still runs over the lexer's statements,
so the line, sink and code of every finding (and therefore its fingerprint) are
the same in both modes.

Selection is controlled by ``SBVF_PHP_PARSER``:

* ``auto`` (default) — use tree-sitter when importable, else the lexer;
* ``lexer`` — never use tree-sitter;
* ``treesitter`` — require it (raises if the extra is missing).

A file that tree-sitter cannot parse cleanly (``has_error``) falls back to the
lexer for that file only.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import List, Optional

_MODES = ("auto", "lexer", "treesitter")
_parser = None            # cached tree_sitter.Parser
_import_error: Optional[str] = None


@dataclass(frozen=True)
class PhpFunction:
    name: str
    params: List[str]     # "$name" in declaration order
    body: str             # text between the body braces
    start_line: int       # 1-based line of the ``function`` keyword
    end_line: int         # 1-based line of the closing brace
    span: str             # ``function`` keyword through closing brace


def mode() -> str:
    m = os.environ.get("SBVF_PHP_PARSER", "auto").strip().lower() or "auto"
    if m not in _MODES:
        raise ValueError(f"SBVF_PHP_PARSER must be one of {', '.join(_MODES)}, got {m!r}")
    return m


def _get_parser():
    """The cached tree-sitter parser, or None when the extra is not installed."""
    global _parser, _import_error
    if _parser is not None or _import_error is not None:
        return _parser
    try:
        import tree_sitter_php
        from tree_sitter import Language, Parser
        _parser = Parser(Language(tree_sitter_php.language_php()))
    except Exception as exc:          # ImportError, or an ABI mismatch
        _import_error = f"{type(exc).__name__}: {exc}"
    return _parser


def available() -> bool:
    return _get_parser() is not None


def enabled() -> bool:
    """Whether the analyzer should use tree-sitter under the current mode."""
    m = mode()
    if m == "lexer":
        return False
    if m == "treesitter":
        if not available():
            raise RuntimeError(
                "SBVF_PHP_PARSER=treesitter but tree-sitter is unavailable "
                f"({_import_error}); install it with: pip install \"sbvf[php]\"")
        return True
    return available()


class PhpTree:
    """A parsed PHP file exposing the structural facts the analyzer needs."""

    def __init__(self, data: bytes, root):
        self._data = data
        self._root = root

    def _text(self, node) -> str:
        return self._data[node.start_byte:node.end_byte].decode("utf-8", "replace")

    def functions(self) -> List[PhpFunction]:
        """Every named function and method that has a body (closures and
        abstract/interface methods are skipped, as in the lexer)."""
        out: List[PhpFunction] = []
        stack = [self._root]
        while stack:
            node = stack.pop()
            if node.type in ("function_definition", "method_declaration"):
                fn = self._function(node)
                if fn:
                    out.append(fn)
            stack.extend(reversed(node.children))
        out.sort(key=lambda f: f.start_line)
        return out

    def _function(self, node) -> Optional[PhpFunction]:
        name = node.child_by_field_name("name")
        body = node.child_by_field_name("body")
        params = node.child_by_field_name("parameters")
        if name is None or body is None or body.type != "compound_statement":
            return None
        kw = next((c for c in node.children if c.type == "function"), node)
        names: List[str] = []
        if params is not None:
            for p in params.named_children:
                var = next((c for c in p.named_children if c.type == "variable_name"), None)
                if var is not None:
                    names.append(self._text(var))
        inner = self._data[body.start_byte + 1:body.end_byte - 1].decode("utf-8", "replace")
        span = self._data[kw.start_byte:body.end_byte].decode("utf-8", "replace")
        return PhpFunction(self._text(name), names, inner,
                           kw.start_point[0] + 1, body.end_point[0] + 1, span)


def parse(source: str) -> Optional[PhpTree]:
    """Parse *source*; None if tree-sitter is off/unavailable or the parse has errors."""
    if not enabled():
        return None
    data = source.encode("utf-8")
    tree = _get_parser().parse(data)
    if tree.root_node.has_error:
        return None
    return PhpTree(data, tree.root_node)


def split_args(region: str) -> Optional[List[str]]:
    """Split a call's parenthesised argument list ``"(a, b)"`` into argument
    texts using the real grammar; None when tree-sitter is off or the fragment
    does not parse as a call."""
    if not enabled() or not region.startswith("("):
        return None
    data = ("<?php f" + region + ";").encode("utf-8")
    tree = _get_parser().parse(data)
    if tree.root_node.has_error:
        return None
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type == "arguments":
            return [data[a.start_byte:a.end_byte].decode("utf-8", "replace")
                    for a in node.named_children if a.type != "comment"]
        stack.extend(reversed(node.children))
    return None
