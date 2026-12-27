"""Maven managed-version resolution (opt-in) for the known-CVE dependency scan.

``osv.parse_pom`` reports only Maven dependencies that carry a *literal* version in
the project's own ``pom.xml``. Spring-Boot-style projects declare their dependencies
with **no** ``<version>`` — the version is managed by a parent POM
(``spring-boot-starter-parent``) or an imported BOM (``spring-boot-dependencies``)
that is not in the repository. This module fills in the versions for those
**direct** dependencies by resolving the parent chain and imported BOMs.

Scope and stance:

* **Direct dependencies** are resolved by default. With ``transitive=True`` the
  dependency **tree** is walked as well (tomcat-embed, jackson, snakeyaml, ...
  pulled in by a Spring Boot starter — where many CVEs live).
* **Only project-level ``<dependencies>``.** ``<build>``/``<plugins>`` and
  ``<profiles>`` dependencies are not resolved (``osv.parse_pom`` over-includes
  profile/plugin deps today; this pass deliberately does not follow them).
* **Skip, and count, anything uncertain** — a leftover ``${...}``, a version range,
  a failed fetch, an unknown property. A wrong version would produce a false CVE or
  a false all-clear, so under-reporting is always preferred.

Transitive stance (conservative by design):

* The tree walk discovers which transitive artifacts are **reachable** (applying
  Maven scope propagation, ``<optional>`` suppression and ``<exclusions>``) and picks
  each one's version in two tiers. **Root-pinned**: the version comes from the
  effective root ``dependencyManagement`` (incl. imported BOMs) — exact no matter the
  tree shape, so always trusted (the whole Spring-Boot-BOM case). **Mediated**: not
  root-pinned, the version is chosen by Maven's *nearest-wins* mediation (first
  declaration at equal depth) so plain-library projects with no BOM are covered too —
  but a mediated version is trusted only when it can't have been beaten by a part of
  the tree we couldn't resolve (its depth must not exceed the shallowest truncation
  depth) and never in the ambiguous cross-scope version-conflict case; otherwise it is
  counted unresolved, never guessed. ``report['truncated']`` is set whenever the tree
  could not be fully walked, and the walk only ever under-reports.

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
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from .osv import Dep, _find_line, _pom_local, _POM_MAX_BYTES, _RANGE_START

_CENTRAL = "https://repo1.maven.org/maven2"
_MAX_DEPTH = 16                     # parent-chain / nested-import depth cap
_MAX_POMS = 400                    # overall fetch/parse budget (direct mode)
_MAX_POMS_TRANSITIVE = 2500        # transitive mode fetches every node's POM
_MAX_TREE_DEPTH = 32               # transitive dependency-tree depth cap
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
class _DepDecl:
    group: str = ""
    artifact: str = ""
    version: str = ""              # raw (may be "", a ${property} or range)
    scope: str = ""               # "", compile, runtime, provided, test
    optional: bool = False
    #: exclusions declared on this dependency: (groupId, artifactId), "*" = wildcard
    exclusions: Tuple[Tuple[str, str], ...] = ()


@dataclass
class PomModel:
    group: str = ""
    artifact: str = ""
    version: str = ""
    parent: Optional[Tuple[str, str, str]] = None   # (group, artifact, version)
    properties: Dict[str, str] = field(default_factory=dict)
    managed: List[_ManagedEntry] = field(default_factory=list)
    deps: List[_DepDecl] = field(default_factory=list)


class _Budget:
    """Shared per-run limits: a POM cache and a fetch/parse counter."""
    def __init__(self, cap: int = _MAX_POMS) -> None:
        self.cache: Dict[Tuple[str, str, str], Optional[PomModel]] = {}
        self.pom_count = 0
        self.fetched = 0
        self.cap = cap
        self.hit_cap = False
        self.fetch_failed = False
        self.block_local = False       # transitive mode: never fetch project-group coords
        self.local_groups: Tuple[str, ...] = ()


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


def _read_dep(dep) -> _DepDecl:
    g = a = v = scope = ""
    optional = False
    exclusions: List[Tuple[str, str]] = []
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
        elif ct == "optional":
            optional = txt.lower() == "true"
        elif ct == "exclusions":
            for ex in list(c):
                if _pom_local(ex.tag) != "exclusion":
                    continue
                eg = ea = ""
                for part in list(ex):
                    pt, ptxt = _pom_local(part.tag), (part.text or "").strip()
                    if pt == "groupId":
                        eg = ptxt
                    elif pt == "artifactId":
                        ea = ptxt
                if eg or ea:
                    exclusions.append((eg, ea))
    return _DepDecl(g, a, v, scope, optional, tuple(exclusions))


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


# --------------------------------------------------------------- transitive walk

def _local_groups(poms: List[Tuple[str, str, PomModel]]) -> Tuple[str, ...]:
    """The project modules' own groupIds. Coordinates related to these are never
    fetched from Central in transitive mode (an internal library/parent might
    resolve only off a private registry; its coordinates must not leak). Parent
    groups are deliberately NOT included here — an external parent such as
    ``org.springframework.boot`` is a third party that must stay fetchable; an
    internal parent shares the modules' own group and is caught by the dot-boundary
    check in :func:`_is_local`."""
    return tuple(sorted({m.group for _rel, _raw, m in poms if m.group}))


def _is_local(group: str, local_groups: Tuple[str, ...]) -> bool:
    # Related iff one is the other or a dot-boundary ancestor/descendant: this
    # catches an internal parent (com.acme) of a module (com.acme.app) and vice
    # versa, without catching org.springframework.boot for org.springframework.samples.
    for g in local_groups:
        if group == g or group.startswith(g + ".") or g.startswith(group + "."):
            return True
    return False


# Maven scope propagation: (direct/ancestor scope, declared child scope) -> resolved
# scope on the subtree, or None if the child is dropped. "import" never reaches here
# (it does not limit transitivity). Verified against Maven's dependency-mechanism guide.
def _propagate(parent_scope: str, child_scope: str) -> Optional[str]:
    child = child_scope or "compile"
    if child in ("provided", "test"):       # never transitive
        return None
    if child not in ("compile", "runtime"):  # system, or anything odd -> drop
        return None
    if parent_scope == "compile":
        return child                        # compile->compile, runtime->runtime
    if parent_scope == "runtime":
        return "runtime"
    if parent_scope == "provided":
        return "provided"
    if parent_scope == "test":
        return "test"
    return None


def _excluded(group: str, artifact: str, exclusions: frozenset) -> bool:
    for eg, ea in exclusions:
        if (eg in ("*", group)) and (ea in ("*", artifact)):
            return True
    return False


def _effective_deps(model: PomModel, get_pom) -> List[_DepDecl]:
    """A node's effective ``<dependencies>``: its own plus those inherited from its
    parent chain, child winning on the same (group, artifact). group/artifact that
    use ``${...}`` are expanded against the merged (child-wins) property map."""
    chain = _chain(model, get_pom, set())
    if chain is None:
        chain = [model]
    props = _merged_props(chain)
    seen: set = set()
    out: List[_DepDecl] = []
    for m in chain:                          # child first, then parents
        for d in m.deps:
            g = _expand(d.group, props)
            a = _expand(d.artifact, props)
            if not g or not a or "${" in g or "${" in a:
                continue
            if (g, a) in seen:
                continue                     # child already declared it (child wins)
            seen.add((g, a))
            out.append(_DepDecl(g, a, d.version, d.scope, d.optional, d.exclusions))
    return out


def _litver(v: Optional[str]) -> str:
    """A version string if it is a usable literal (not empty, ``${...}`` or a range),
    else ``""``."""
    if v and "${" not in v and not v.startswith(_RANGE_START):
        return v
    return ""


def _walk_transitive(rel: str, raw: str, model: PomModel,
                     root_mm: Dict[Tuple[str, str], str], get_pom, budget: "_Budget",
                     local_groups: Tuple[str, ...], direct_names: set,
                     dep_lines: Dict[Tuple[str, str], int],
                     out: List[Dep], out_names: set, report: dict) -> None:
    """Walk *model*'s dependency tree and emit a :class:`Dep` for each reachable
    TRANSITIVE artifact, attributed (``via``) to the direct dependency that pulls it in.

    Versions follow Maven's rules in two tiers:

    * **Root-pinned** — the version is pinned by the effective root
      ``dependencyManagement`` (incl. imported BOMs). Exact regardless of tree shape,
      so always trusted.
    * **Mediated** — not root-pinned: the version is chosen by *nearest-wins*
      (first declaration at equal depth), Maven's dependency mediation. A single
      scope-agnostic breadth-first pass makes the first visit of an artifact its
      nearest occurrence, and only the winner's POM is traversed (Maven's pruning).
      A mediated version is emitted only when it can't have been beaten by a part of
      the tree we couldn't resolve — its depth must not exceed the shallowest
      truncation depth ``d_min`` — and never when a cross-scope version conflict makes
      the production-classpath version genuinely ambiguous (Maven's docs don't pin that
      case down); such a version is counted unresolved, never guessed.

    ``dev`` and ``via`` come from a separate labeling pass over the edges actually
    traversed: an artifact reachable from any production (compile/runtime) direct
    dependency is ``dev=False`` and attributed to a production dependency, even if its
    nearest occurrence was on a test path. ``report['truncated']`` is set whenever the
    tree could not be fully walked, and the walk only ever under-reports."""
    def pin(g: str, a: str) -> str:
        return _litver(root_mm.get((g, a)))

    mm_cache: Dict[Tuple[str, str, str], Dict[Tuple[str, str], str]] = {}

    def node_mm(node: PomModel) -> Dict[Tuple[str, str], str]:
        key = (node.group, node.artifact, node.version)
        if key not in mm_cache:
            mm_cache[key] = _effective_management(node, get_pom, budget, set())
        return mm_cache[key]

    # ----- single scope-agnostic BFS: winners, edges, version conflicts -----------
    seeds: List[Tuple[str, str, str, str, int]] = []   # g, a, scope, name, line
    queue = deque()
    for d in _effective_deps(model, get_pom):
        if d.optional:
            continue
        scope = d.scope or "compile"
        name = f"{d.group}:{d.artifact}"
        line = dep_lines.get((d.group, d.artifact), 1)
        seeds.append((d.group, d.artifact, scope, name, line))
        ver = pin(d.group, d.artifact) or _litver(d.version)
        queue.append((d.group, d.artifact, ver or None, 1,
                      frozenset(d.exclusions), scope in ("test", "provided")))

    visited: set = set()
    winners: Dict[Tuple[str, str], dict] = {}          # (g,a) -> {ver, depth, path_dev}
    edges: Dict[Tuple[str, str], List[Tuple[str, str]]] = {}
    versions_seen: Dict[Tuple[str, str], set] = {}
    d_min = [10 ** 9]                                  # shallowest truncation depth

    def truncate(depth: int) -> None:
        report["truncated"] = True
        if depth < d_min[0]:
            d_min[0] = depth

    while queue:
        g, a, ver, depth, excl, path_dev = queue.popleft()
        versions_seen.setdefault((g, a), set())
        if ver:
            versions_seen[(g, a)].add(ver)
        if (g, a) in visited:
            continue
        visited.add((g, a))
        winners[(g, a)] = {"ver": ver, "depth": depth, "path_dev": path_dev}
        if depth >= _MAX_TREE_DEPTH:
            truncate(depth)
            continue
        if ver is None:                     # version unknown -> subtree unknown
            truncate(depth)
            continue
        node = get_pom(g, a, ver)
        if node is None:
            truncate(depth)
            continue
        from_props = _merged_props(_chain(node, get_pom, set()) or [node])
        nm = node_mm(node)
        for d in _effective_deps(node, get_pom):
            if d.optional:
                continue
            cg, ca = d.group, d.artifact
            if _excluded(cg, ca, excl):
                continue
            if _propagate("compile", d.scope) is None:   # dropped on child's own scope
                continue
            edges.setdefault((g, a), []).append((cg, ca))
            cver = pin(cg, ca) or _litver(_expand(d.version, from_props)) \
                or _litver(nm.get((cg, ca)))
            queue.append((cg, ca, cver or None, depth + 1,
                          excl | frozenset(d.exclusions), path_dev))

    # ----- labeling pass: dev / via from production reachability over edges -------
    via_map: Dict[Tuple[str, str], Tuple[str, int]] = {}
    dev_map: Dict[Tuple[str, str], bool] = {}

    def label(seed_subset, is_dev: bool) -> None:
        dq = deque((g, a, name, line) for (g, a, name, line) in seed_subset)
        local_seen: set = set()
        while dq:
            g, a, name, line = dq.popleft()
            if (g, a) in local_seen:
                continue
            local_seen.add((g, a))
            if (g, a) not in via_map:
                via_map[(g, a)] = (name, line)
                dev_map[(g, a)] = is_dev
            for (cg, ca) in edges.get((g, a), []):
                dq.append((cg, ca, name, line))

    label([(g, a, n, ln) for (g, a, sc, n, ln) in seeds
           if sc not in ("test", "provided")], False)     # production first
    label([(g, a, n, ln) for (g, a, sc, n, ln) in seeds
           if sc in ("test", "provided")], True)          # then dev

    # ----- emit -------------------------------------------------------------------
    for (g, a), w in winners.items():
        if w["depth"] < 2:
            continue                        # direct dep (handled by the direct pass)
        name = f"{g}:{a}"
        if name in direct_names or _is_local(g, local_groups):
            continue
        if (rel, name) in out_names:
            continue
        dev = dev_map.get((g, a), True)
        via_name, via_line = via_map.get((g, a), ("", dep_lines.get((g, a), 1)))
        pv = pin(g, a)
        if pv:                              # root-pinned: always trusted
            out_names.add((rel, name))
            out.append(Dep("Maven", name, pv, rel, via_line, dev, via=via_name))
            report["transitive"] += 1
            report["pinned"] += 1
            continue
        # mediated: nearest-wins, trusted only if it can't have been beaten by an
        # unresolved part of the tree, and not in the ambiguous cross-scope conflict.
        mv = _litver(w["ver"])
        conflict = len({v for v in versions_seen.get((g, a), set()) if _litver(v)}) > 1
        ambiguous = conflict and w["path_dev"] and not dev
        if mv and w["depth"] <= d_min[0] and not ambiguous:
            out_names.add((rel, name))
            out.append(Dep("Maven", name, mv, rel, via_line, dev, via=via_name))
            report["transitive"] += 1
            report["mediated"] += 1
        else:
            report["unresolved"] += 1


def resolve_managed(root: str, *, fetch: Optional[FetchFn] = None,
                    timeout: float = 20.0,
                    transitive: bool = False) -> Tuple[List[Dep], dict]:
    """Resolve managed versions for direct (and, with ``transitive``, transitive)
    Maven dependencies.

    Returns ``(deps, report)``. ``deps`` are extra :class:`osv.Dep` entries (only
    fully-resolved ones) to merge into the known-CVE scan. ``report`` carries
    ``resolved`` / ``unresolved`` / ``fetched`` counts, ``private`` (True when an
    external fetch was suppressed for safety) and, with ``transitive``,
    ``transitive`` (count emitted) and ``truncated`` (True if a fetch failed or the
    budget was hit, so the transitive set may be incomplete). Never raises."""
    root = os.path.abspath(root)
    base = root if os.path.isdir(root) else os.path.dirname(root)
    report = {"resolved": 0, "unresolved": 0, "fetched": 0, "private": False}
    if transitive:
        report["transitive"] = 0          # total emitted transitive deps
        report["pinned"] = 0              # of those, root-BOM-pinned (always exact)
        report["mediated"] = 0           # of those, nearest-wins mediated
        report["truncated"] = False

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
    # Coordinates we must never fetch from Central in transitive mode: anything under
    # the project's own groupId(s) that is not itself a repo module — an internal
    # library whose mirror is set only in CI would otherwise leak to Central (the
    # transitive walk fetches every node's POM, unlike direct mode).
    local_groups = _local_groups(poms)
    budget = _Budget(cap=_MAX_POMS_TRANSITIVE if transitive else _MAX_POMS)
    budget.block_local = transitive
    budget.local_groups = local_groups

    def get_pom(group: str, artifact: str, version: str) -> Optional[PomModel]:
        key = (group, artifact, version)
        if key in budget.cache:
            return budget.cache[key]
        if budget.pom_count >= budget.cap:
            budget.hit_cap = True
            budget.cache[key] = None
            return None
        model = repo_index.get(key)
        blocked = (model is None and budget.block_local
                   and _is_local(group, budget.local_groups))
        if model is None and netfetch is not None and not blocked:
            raw = netfetch(group, artifact, version)
            if raw is not None:
                budget.fetched += 1
                model = parse_pom_model(raw)
            else:
                budget.fetch_failed = True
        budget.pom_count += 1
        budget.cache[key] = model
        return model

    out: List[Dep] = []
    out_names: set = set()           # (rel, "g:a") already emitted
    used: set = set()
    for rel, raw, model in poms:
        noversion = [d for d in model.deps if d.group and d.artifact and not d.version]
        if not noversion and not transitive:
            continue                 # 1.10.0: no parent/BOM fetch when nothing to resolve
        # Each direct dep's line, found once with a shared cursor so the direct pass
        # and the transitive walk agree on it (``_find_line`` consumes a line).
        direct_names: set = set()
        dep_lines: Dict[Tuple[str, str], int] = {}
        for d in model.deps:
            if d.group and d.artifact:
                direct_names.add(f"{d.group}:{d.artifact}")
                if (d.group, d.artifact) not in dep_lines:
                    dep_lines[(d.group, d.artifact)] = _find_line(
                        raw, f"<artifactId>{d.artifact}", used)
        mm = _effective_management(model, get_pom, budget, set())
        for d in noversion:
            ver = mm.get((d.group, d.artifact))
            if ver and "${" not in ver and not ver.startswith(_RANGE_START):
                name = f"{d.group}:{d.artifact}"
                if (rel, name) in out_names:
                    continue
                out_names.add((rel, name))
                out.append(Dep("Maven", name, ver, rel,
                               dep_lines[(d.group, d.artifact)],
                               d.scope in ("test", "provided")))
                report["resolved"] += 1
            else:
                report["unresolved"] += 1
        # --- transitive walk (opt-in) -----------------------------------------
        if transitive:
            _walk_transitive(rel, raw, model, mm, get_pom, budget, local_groups,
                             direct_names, dep_lines, out, out_names, report)

    report["fetched"] = budget.fetched
    if transitive and (budget.fetch_failed or budget.hit_cap):
        report["truncated"] = True
    return out, report
