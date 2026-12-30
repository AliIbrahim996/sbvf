"""Orchestrator: walk a codebase, run the right analyzer per file, stream steps.

Unlike the dynamic framework, static analysis never sends a network request: it
only reads source files on disk, so it is inherently safe to run offline. The
engine emits :class:`~sbvf.sast.model.Step` events (detect / file / source /
finding / summary) so the live dashboard and the CLI can show every step.
"""
from __future__ import annotations

import os
import re
from typing import Callable, Dict, List, Optional

from .model import (CONFIDENCE_LEVELS, CONFIDENCE_RANK, Finding, Step, SEVERITY_RANK, VULN_INFO,
                    confidence_counts, confidence_of)
from .detect import prune_dirs, iter_source_files, detect_frameworks, framework_for
from .php import PhpAnalyzer
from .python_analyzer import PythonAnalyzer
from .js import JsAnalyzer
from .rules import scan_rules
from .supply_chain import scan_supply_chain
from .vendored import classify_vendored


class Scanner:
    """Runs the static analysis over a path and reports findings."""

    def __init__(self, on_step: Optional[Callable[[Step], None]] = None):
        self.on_step = on_step

    def _step(self, kind: str, text: str, **data):
        if self.on_step:
            self.on_step(Step(kind=kind, text=text, data=data))

    def _report(self, f: Finding):
        self._step("finding",
                   f"   [{f.severity.upper()}] {f.title} ({f.cwe}) "
                   f"{f.location()} - {f.source} -> {f.sink}",
                   finding=f.to_dict())

    def scan(self, root: str) -> Dict:
        root = os.path.abspath(root)
        if not os.path.exists(root):
            raise FileNotFoundError(root)

        self._step("detect", f"Indexing source files under {os.path.basename(root)} ...")
        files = iter_source_files(root)
        frameworks = detect_frameworks(root, files)
        fw_label = ", ".join(f"{k}={v}" for k, v in frameworks.items() if v) or "none"
        self._step("detect",
                   f"Detected: {fw_label} - {len(files)} source file(s)",
                   frameworks=frameworks, file_count=len(files))

        findings: List[Finding] = []
        template_flows = []           # (js file, flow) from res.render(...) calls
        base = root if os.path.isdir(root) else os.path.dirname(root)

        for idx, path in enumerate(files, 1):
            rel = os.path.relpath(path, base).replace("\\", "/")
            fw = framework_for(path, frameworks)
            self._step("file", f"[{idx}/{len(files)}] {rel}  ({fw})",
                       index=idx, total=len(files), file=rel, framework=fw)
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    source = fh.read()
            except Exception as exc:
                self._step("file", f"   ! could not read {rel}: {exc}")
                continue

            def on_source(desc, line, _rel=rel):
                self._step("source", f"   source: {desc} at {_rel}:{line}",
                           file=_rel, line=line, source=desc)

            if path.endswith(".php"):
                analyzer = PhpAnalyzer(fw)
            elif path.endswith(".py"):
                analyzer = PythonAnalyzer(fw)
            else:
                analyzer = JsAnalyzer(fw)

            file_findings = analyzer.analyze(rel, source, on_source=on_source)
            template_flows += [(rel, fl) for fl in getattr(analyzer, "template_flows", [])]
            for f in file_findings:
                findings.append(f)
                self._report(f)

        if template_flows:
            self._step("file", f"Checking {len(template_flows)} template render(s) "
                               f"for unescaped EJS output ...")
            for f in _template_findings(base, template_flows):
                findings.append(f)
                self._report(f)

        self._step("file", "Applying pattern rules (A02 misconfig, A04 crypto, "
                           "A08 integrity, A10 exception handling) ...")
        for f in scan_rules(root, on_step=self.on_step, files=files,
                            frameworks=frameworks):
            findings.append(f)

        self._step("file", "Scanning dependency manifests (A03 supply chain) ...")
        for f in scan_supply_chain(root, on_step=self.on_step):
            findings.append(f)

        findings.sort(key=lambda f: (SEVERITY_RANK.get(f.severity, 9),
                                     f.file, f.line))
        counts = _counts(findings)
        self._step("summary",
                   f"Scan complete: {len(findings)} finding(s) across "
                   f"{len(files)} file(s).",
                   total_findings=len(findings), counts=counts,
                   frameworks=frameworks, files=len(files))

        finding_dicts = [f.to_dict() for f in findings]
        vendored = classify_vendored(root, finding_dicts,
                                     single_file=os.path.isfile(root))
        result = {
            "root": root,
            "frameworks": frameworks,
            "files_scanned": len(files),
            "findings": finding_dicts,
            "counts": counts,
        }
        if vendored:                               # third-party files to group at render time
            result["vendored_files"] = vendored
        return result


# Server-side template engines: file extensions and the regexes that mark an
# UNESCAPED output construct (the escaped variants are safe and not listed).
#   EJS         <%- expr %>            (escaped: <%= %>)
#   Handlebars  {{{ expr }}} / {{& e}} (escaped: {{ expr }})
#   Pug/Jade    != expr  /  !{ expr }  (escaped: = expr / #{ expr })
TEMPLATE_ENGINES = {
    "ejs": {"exts": (".ejs",),
            "raw": [re.compile(r"<%-(.*?)%>", re.S)], "label": "<%- %> EJS"},
    "hbs": {"exts": (".hbs", ".handlebars"),
            "raw": [re.compile(r"\{\{\{(.*?)\}\}\}", re.S),
                    re.compile(r"\{\{&\s*(.*?)\}\}", re.S)], "label": "{{{ }}} Handlebars"},
    "pug": {"exts": (".pug", ".jade"),
            "raw": [re.compile(r"!=\s*([^\n]+)"),
                    re.compile(r"!\{(.*?)\}", re.S)], "label": "!= / !{} Pug"},
}
_TPL_IDENT = re.compile(r"[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*")


def _template_findings(base: str, flows) -> List[Finding]:
    """XSS where a tainted value passed to ``res.render`` is printed unescaped.

    For each recorded render flow, open the view (EJS, Handlebars or Pug) and look
    for an *unescaped* output construct whose expression is one of the tainted
    object paths, e.g. ``res.render('products', {output: {term: req.query.q}})``
    with ``<%- output.term %>`` / ``{{{ output.term }}}`` / ``!= output.term``.
    The finding is reported at the ``res.render`` line -- the handler that sends
    the page -- with the template engine and location in the sink.
    """
    templates = []
    base = os.path.abspath(base)
    for dirpath, dirnames, filenames in os.walk(base):
        prune_dirs(base, dirpath, dirnames)
        templates += [os.path.relpath(os.path.join(dirpath, fn), base).replace("\\", "/")
                      for fn in filenames
                      if os.path.splitext(fn)[1] in _ALL_TEMPLATE_EXTS]
    out: List[Finding] = []
    for js_rel, fl in flows:
        tpl = _resolve_view(fl["view"], templates)
        if not tpl:
            continue
        engine = next(e for e in TEMPLATE_ENGINES.values()
                      if os.path.splitext(tpl)[1] in e["exts"])
        try:
            with open(os.path.join(base, tpl), "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        f = _match_raw_output(text, tpl, engine, js_rel, fl)
        if f:
            out.append(f)
    return out


def _resolve_view(view: str, templates: List[str]) -> Optional[str]:
    """Find the template file a ``res.render('view')`` call refers to."""
    view = view.lstrip("/")
    cands = []
    for eng in TEMPLATE_ENGINES.values():
        for ext in eng["exts"]:
            v = view if view.endswith(ext) else view + ext
            cands += [t for t in templates if t == v or t.endswith("/" + v)]
    cands.sort(key=lambda t: ("views/" not in t, len(t)))
    return cands[0] if cands else None


def _match_raw_output(text, tpl, engine, js_rel, fl) -> Optional[Finding]:
    for rx in engine["raw"]:
        for m in rx.finditer(text):
            expr = m.group(1).strip()
            im = _TPL_IDENT.match(expr)
            if not im or expr.startswith(("include", "{")):   # EJS include / Pug attrs
                continue
            ident = re.sub(r"\s+", "", im.group(0))
            hit = next(((p, src, ep) for p, src, ep in fl["paths"]
                        if ident == p or ident.startswith(p + ".") or p.startswith(ident + ".")),
                       None)
            if not hit:
                continue
            tline = text[:m.start()].count("\n") + 1
            param, method = hit[2] or ("", "GET")
            sink = f"res.render -> {tpl}:{tline} ({engine['label']}, unescaped)"
            return Finding(
                vuln="xss", file=js_rel, line=fl["line"], sink=sink, source=hit[1],
                framework=fl["framework"], code=fl["code"], param=param, method=method,
                function=fl["function"],
                message=f"Tainted value from {hit[1]} is rendered unescaped by {tpl}:{tline}.")
    return None


_ALL_TEMPLATE_EXTS = {ext for e in TEMPLATE_ENGINES.values() for ext in e["exts"]}


def _counts(findings: List[Finding]) -> Dict:
    by_vuln, by_sev = {}, {"high": 0, "medium": 0, "low": 0}
    by_conf = {level: 0 for level in CONFIDENCE_LEVELS}
    for f in findings:
        by_vuln[f.vuln] = by_vuln.get(f.vuln, 0) + 1
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        by_conf[f.confidence] += 1
    return {"by_vuln": by_vuln, "by_severity": by_sev, "by_confidence": by_conf}


def counts_of_dicts(findings: List[Dict]) -> Dict:
    """Recompute :func:`_counts` from serialized finding dicts.

    Post-scan filters (diff / baseline) hold findings as dicts; this wraps each
    back into a minimal :class:`Finding` so severity (a VULN_INFO-derived property)
    is read the one way, here, instead of each filter re-deriving it.
    """
    views = [Finding(vuln=d.get("vuln", ""), file=d.get("file", ""),
                     line=int(d.get("line", 0) or 0), sink=d.get("sink", ""),
                     source=d.get("source", ""), framework=d.get("framework", ""))
             for d in findings]
    counts = _counts(views)
    counts["by_confidence"] = confidence_counts(findings)   # views lose rule/dynamic
    return counts


def filter_by_confidence(result: Dict, minimum: str) -> Dict:
    """Keep findings at or above *minimum* confidence (proven > likely > possible).

    Returns a copy with recomputed counts and a ``confidence_filter`` note recording
    how many findings were hidden, so a caller can say so rather than hide silently.
    """
    if minimum not in CONFIDENCE_RANK:
        raise ValueError(f"unknown confidence {minimum!r}; use one of {CONFIDENCE_LEVELS}")
    limit = CONFIDENCE_RANK[minimum]
    findings = result.get("findings", [])
    kept = [f for f in findings if CONFIDENCE_RANK[confidence_of(f)] <= limit]
    out = dict(result)
    out["findings"] = kept
    out["counts"] = counts_of_dicts(kept)
    out["confidence_filter"] = {"minimum": minimum, "hidden": len(findings) - len(kept)}
    return out


def scan_path(root: str, on_step: Optional[Callable[[Step], None]] = None) -> Dict:
    """Convenience wrapper: scan *root* and return the result dict."""
    return Scanner(on_step=on_step).scan(root)
