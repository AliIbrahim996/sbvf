"""Maven managed-version resolution (opt-in) for the known-CVE dependency scan.

``osv.parse_pom`` reports only Maven dependencies that carry a *literal* version in
the project's own ``pom.xml``. Spring-Boot-style projects declare their dependencies
with **no** ``<version>`` — the version is managed by a parent POM
(``spring-boot-starter-parent``) or an imported BOM (``spring-boot-dependencies``)
that is not in the repository. This module fills in the versions for those
**direct** dependencies by resolving the parent chain and imported BOMs.

Scope and stance:

* **Direct dependencies only.** Transitive dependencies (tomcat-embed, jackson,
  snakeyaml, ... pulled in by a starter) still need a fully resolved dependency
  tree and are out of scope — many Spring Boot CVEs live there.
* **Only project-level ``<dependencies>``.** ``<build>``/``<plugins>`` and
  ``<profiles>`` dependencies are not resolved (``osv.parse_pom`` over-includes
  profile/plugin deps today; this pass deliberately does not follow them).
* **Skip, and count, anything uncertain** — a leftover ``${...}``, a version range,
  a failed fetch, an unknown property. A wrong version would produce a false CVE or
  a false all-clear, so under-reporting is always preferred.

Maven semantics encoded here (verified against Maven's *Introduction to the
Dependency Mechanism* and the POM reference, not from memory):

* A child POM's ``dependencyManagement`` / ``<properties>`` override the parent's
  (child wins), so a child redefining ``<jackson.version>`` changes a version it
  inherits through the **parent** chain.
* An **imported** BOM (``<scope>import</scope>``) is expanded in its **own**
  context: its version properties resolve against the BOM's own property map, so
  the importing project's properties do **not** override them.
* Within the effective management list the **first** declaration wins (explicit
  entries before imports when declared first; child before parent); imports are
  expanded recursively.

Network and privacy:

* Opt-in only. The one network destination is Maven Central
  (``repo1.maven.org``); only ``{group, artifact, version}`` coordinates leave the
  machine. Parents/BOMs already present in the repo are used without any fetch.
* If the project configures a non-Central ``<repositories>`` or the user's
  ``~/.m2/settings.xml`` defines a mirror/repository, **no external fetch is made**
  (a private ``com.acme:acme-parent`` coordinate must never leak to Central); only
  repo-local resolution runs and the pass is marked ``private``.
* Fetched POMs are untrusted: the same ``<!DOCTYPE>``/``<!ENTITY>`` refusal and
  size cap as ``osv.parse_pom``, plus a depth cap, cycle detection, a per-run cache
  and a timeout. A fetch failure is counted, never turned into a finding.

Stdlib only (``urllib``, ``xml.etree``, ``re``); no third-party client.
"""
from __future__ import annotations

import os
import re
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from .osv import Dep, _find_line, _pom_local, _POM_MAX_BYTES, _RANGE_START

_CENTRAL = "https://repo1.maven.org/maven2"
_MAX_DEPTH = 16                     # parent-chain / nested-import depth cap
_MAX_POMS = 400                    # overall fetch/parse budget per run
_PROP_EXPAND_STEPS = 10            # ${a}->${b} chain cap

#: a fetch callable: (group, artifact, version) -> pom XML text, or None on failure.
FetchFn = Callable[[str, str, str], Optional[str]]


@dataclass
class _ManagedEntry:
    group: str
    artifact: str
    version: str                   # raw (may be a ${property} or range)
    is_import: bool = False


@dataclass
class PomModel:
    group: str = ""
    artifact: str = ""
    version: str = ""
    parent: Optional[Tuple[str, str, str]] = None   # (group, artifact, version)
    properties: Dict[str, str] = field(default_factory=dict)
    managed: List[_ManagedEntry] = field(default_factory=list)
    deps: List[Tuple[str, str, str, str]] = field(default_factory=list)  # g,a,version,scope


class _Budget:
    """Shared per-run limits: a POM cache and a fetch/parse counter."""
    def __init__(self) -> None:
        self.cache: Dict[Tuple[str, str, str], Optional[PomModel]] = {}
        self.pom_count = 0
        self.fetched = 0


# --------------------------------------------------------------------------- parse

def _refuse(raw: str) -> bool:
    if len(raw) > _POM_MAX_BYTES:
        return True
    low = raw.lower()
    return "<!doctype" in low or "<!entity" in low


def parse_pom_model(raw: str) -> Optional[PomModel]:
    """Parse a ``pom.xml`` into a :class:`PomModel`. Reads only the project-level
    ``<dependencies>`` and ``<dependencyManagement>`` (never ``build``/``profiles``
    sections). Returns ``None`` on a refused or malformed document."""
    if not raw or _refuse(raw):
        return None
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return None

    m = PomModel()
    parent_g = parent_a = parent_v = ""
    for child in list(root):
        name = _pom_local(child.tag)
        text = (child.text or "").strip()
        if name == "groupId":
            m.group = text
        elif name == "artifactId":
            m.artifact = text
        elif name == "version":
            m.version = text
        elif name == "parent":
            for p in list(child):
                pt, ptext = _pom_local(p.tag), (p.text or "").strip()
                if pt == "groupId":
                    parent_g = ptext
                elif pt == "artifactId":
                    parent_a = ptext
                elif pt == "version":
                    parent_v = ptext
        elif name == "properties":
            for p in list(child):
                if p.text and p.text.strip():
                    m.properties[_pom_local(p.tag)] = p.text.strip()
        elif name == "dependencyManagement":
            for deps in list(child):
                if _pom_local(deps.tag) != "dependencies":
                    continue
                for dep in list(deps):
                    if _pom_local(dep.tag) == "dependency":
                        m.managed.append(_read_managed(dep))
        elif name == "dependencies":        # project-level only (root child)
            for dep in list(child):
                if _pom_local(dep.tag) == "dependency":
                    m.deps.append(_read_dep(dep))

    if parent_g:
        m.parent = (parent_g, parent_a, parent_v)
    if not m.group and parent_g:
        m.group = parent_g
    if not m.version and parent_v:
        m.version = parent_v
    return m


def _read_managed(dep) -> _ManagedEntry:
    g = a = v = scope = typ = ""
    for c in list(dep):
        ct, txt = _pom_local(c.tag), (c.text or "").strip()
        if ct == "groupId":
            g = txt
        elif ct == "artifactId":
            a = txt
        elif ct == "version":
            v = txt
        elif ct == "scope":
            scope = txt.lower()
        elif ct == "type":
            typ = txt.lower()
    _ = typ                                   # type is usually 'pom' for imports; scope is the signal
    return _ManagedEntry(g, a, v, is_import=(scope == "import"))


def _read_dep(dep) -> Tuple[str, str, str, str]:
    g = a = v = scope = ""
    for c in list(dep):
        ct, txt = _pom_local(c.tag), (c.text or "").strip()
        if ct == "groupId":
            g = txt
        elif ct == "artifactId":
            a = txt
        elif ct == "version":
            v = txt
        elif ct == "scope":
            scope = txt.lower()
    return (g, a, v, scope)


# ----------------------------------------------------------------------- resolving

def _expand(value: str, props: Dict[str, str]) -> str:
    """Resolve a value that is a single whole ``${property}`` reference (the only
    form used for versions in practice). Partial interpolation is left unresolved
    on purpose, so the caller skips it. Follows ``${a}->${b}`` chains up to a cap."""
    v = (value or "").strip()
    for _ in range(_PROP_EXPAND_STEPS):
        mt = re.fullmatch(r"\$\{([^}]+)\}", v)
        if not mt:
            return v
        key = mt.group(1)
        if key not in props:
            return v                        # unresolved -> left as ${...}
        nxt = (props[key] or "").strip()
        if nxt == v:
            return v
        v = nxt
    return v


def _chain(model: PomModel, get_pom, seen: set) -> Optional[List[PomModel]]:
    """Return [model, parent, grandparent, ...]; None if the chain is too deep."""
    chain = [model]
    cur = model
    for _ in range(_MAX_DEPTH):
        if not cur.parent or not cur.parent[2]:
            return chain
        key = cur.parent
        if key in seen:
            return chain                    # cycle -> stop cleanly
        seen.add(key)
        parent = get_pom(*key)
        if parent is None:
            return chain                    # unresolved parent -> stop (deps counted later)
        chain.append(parent)
        cur = parent
    return None                             # exceeded depth


def _merged_props(chain: List[PomModel]) -> Dict[str, str]:
    """Merge properties root->child so the child wins, plus the built-ins."""
    props: Dict[str, str] = {}
    for m in reversed(chain):
        props.update(m.properties)
    child = chain[0]
    if child.group:
        props.setdefault("project.groupId", child.group)
    if child.version:
        props.setdefault("project.version", child.version)
        props.setdefault("pom.version", child.version)
    if child.parent:
        props.setdefault("project.parent.version", child.parent[2])
    return props


def _effective_management(model: PomModel, get_pom, budget: _Budget,
                          seen: set) -> Dict[Tuple[str, str], str]:
    """Resolve *model*'s effective managed versions: ``(group, artifact) -> version``.

    Explicit entries resolve against the merged (child-wins) property map; imported
    BOMs are expanded recursively in their own context. First declaration wins
    (child before parent, document order within a POM). Values may still be
    unresolved (``${...}``/range); the caller filters those out."""
    chain = _chain(model, get_pom, seen)
    if chain is None:
        return {}
    props = _merged_props(chain)
    mm: Dict[Tuple[str, str], str] = {}
    for m in chain:                          # child first, then parents
        for e in m.managed:
            if not e.group or not e.artifact:
                continue
            if e.is_import:
                bom_ver = _expand(e.version, props)
                if not bom_ver or "${" in bom_ver or bom_ver.startswith(_RANGE_START):
                    continue
                bom = get_pom(e.group, e.artifact, bom_ver)
                if bom is None:
                    continue
                inner = _effective_management(bom, get_pom, budget, set(seen))
                for ga, ver in inner.items():
                    mm.setdefault(ga, ver)   # first wins; own-context version
            else:
                ga = (e.group, e.artifact)
                if ga not in mm:
                    mm[ga] = _expand(e.version, props)
    return mm


# --------------------------------------------------------------------------- fetch

def _central_url(group: str, artifact: str, version: str) -> str:
    return f"{_CENTRAL}/{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}.pom"


def _default_fetch(timeout: float) -> FetchFn:
    def fetch(group: str, artifact: str, version: str) -> Optional[str]:
        url = _central_url(group, artifact, version)
        # Generic client identity only: never the user, project or any local detail.
        req = urllib.request.Request(url, headers={"User-Agent": "sbvf-maven-resolve"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read(_POM_MAX_BYTES + 1).decode("utf-8", "replace")
        except (urllib.error.URLError, OSError, ValueError, TimeoutError):
            return None
        return None if _refuse(raw) else raw
    return fetch


# ------------------------------------------------------------------- repo scanning

def _iter_poms(root: str) -> List[str]:
    out: List[str] = []
    if os.path.isfile(root):
        return [root] if os.path.basename(root) == "pom.xml" else []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "target")]
        if "pom.xml" in filenames:
            out.append(os.path.join(dirpath, "pom.xml"))
    return out


_NON_CENTRAL = re.compile(r"<repositories>.*?<url>\s*(.*?)\s*</url>", re.S | re.I)


def _repo_is_private(poms: List[Tuple[str, str, PomModel]]) -> bool:
    """True if any pom declares a non-Central <repositories> URL, or the user's
    ~/.m2/settings.xml defines a mirror or repository — in which case no external
    fetch is safe (coordinates could resolve off a private registry)."""
    for _rel, raw, _m in poms:
        for url in _NON_CENTRAL.findall(raw):
            host = url.lower()
            if host and "repo1.maven.org" not in host and "repo.maven.apache.org" not in host \
                    and "central.maven.org" not in host:
                return True
    settings = os.path.join(os.path.expanduser("~"), ".m2", "settings.xml")
    try:
        with open(settings, "r", encoding="utf-8", errors="replace") as fh:
            s = fh.read().lower()
        if "<mirror>" in s or "<repository>" in s:
            return True
    except OSError:
        pass
    return False


def resolve_managed(root: str, *, fetch: Optional[FetchFn] = None,
                    timeout: float = 20.0) -> Tuple[List[Dep], dict]:
    """Resolve managed versions for direct, version-less Maven dependencies.

    Returns ``(deps, report)``. ``deps`` are extra :class:`osv.Dep` entries (only
    fully-resolved ones) to merge into the known-CVE scan. ``report`` carries
    ``resolved`` / ``unresolved`` / ``fetched`` counts and ``private`` (True when an
    external fetch was suppressed for safety). Never raises."""
    root = os.path.abspath(root)
    base = root if os.path.isdir(root) else os.path.dirname(root)
    report = {"resolved": 0, "unresolved": 0, "fetched": 0, "private": False}

    poms: List[Tuple[str, str, PomModel]] = []
    for path in _iter_poms(root):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                raw = fh.read()
        except OSError:
            continue
        model = parse_pom_model(raw)
        if model is not None:
            rel = os.path.relpath(path, base).replace("\\", "/")
            poms.append((rel, raw, model))
    if not poms:
        return [], report

    private = _repo_is_private(poms)
    report["private"] = private
    netfetch = None if private else (fetch or _default_fetch(timeout))

    repo_index: Dict[Tuple[str, str, str], PomModel] = {
        (m.group, m.artifact, m.version): m for _rel, _raw, m in poms if m.group and m.version}
    budget = _Budget()

    def get_pom(group: str, artifact: str, version: str) -> Optional[PomModel]:
        key = (group, artifact, version)
        if key in budget.cache:
            return budget.cache[key]
        if budget.pom_count >= _MAX_POMS:
            budget.cache[key] = None
            return None
        model = repo_index.get(key)
        if model is None and netfetch is not None:
            raw = netfetch(group, artifact, version)
            if raw is not None:
                budget.fetched += 1
                model = parse_pom_model(raw)
        budget.pom_count += 1
        budget.cache[key] = model
        return model

    out: List[Dep] = []
    out_names: set = set()
    used: set = set()
    for rel, raw, model in poms:
        noversion = [(g, a, scope) for (g, a, v, scope) in model.deps if g and a and not v]
        if not noversion:
            continue
        mm = _effective_management(model, get_pom, budget, set())
        for g, a, scope in noversion:
            ver = mm.get((g, a))
            if ver and "${" not in ver and not ver.startswith(_RANGE_START):
                name = f"{g}:{a}"
                if (rel, name) in out_names:
                    continue
                out_names.add((rel, name))
                out.append(Dep("Maven", name, ver, rel,
                               _find_line(raw, f"<artifactId>{a}", used),
                               scope in ("test", "provided")))
                report["resolved"] += 1
            else:
                report["unresolved"] += 1
    report["fetched"] = budget.fetched
    return out, report
