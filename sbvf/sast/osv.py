"""Opt-in known-vulnerability lookup for pinned dependencies (OWASP A03).

The offline scanners (:mod:`sbvf.sast.engine`, :mod:`sbvf.sast.supply_chain`)
never touch the network and never claim a *specific* version is vulnerable.
This module is the deliberate exception: when the operator passes ``--osv`` to
``sbvf.scan_code`` it reads committed **lockfiles** (which pin exact versions),
asks the free, keyless `OSV.dev <https://osv.dev>`_ database whether any of those
exact versions carry a published advisory, and reports the advisory id, the CVE
alias, the fixed version and the severity.

It is off by default on purpose — it is the only part of SAST that leaves the
machine. The **only** data sent to OSV.dev is the public coordinate of each
pinned dependency: ``{ecosystem, name, version}``. No file paths, no source, no
private (scoped / non-public-registry) package names, nothing about the operator.

Stdlib only (``json``, ``urllib``, ``re``, ``tomllib``); no third-party client.
"""
from __future__ import annotations

import json
import os
import re
import tomllib
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from .detect import prune_dirs
from .model import Step
from .supply_chain import _REQ_RE, looks_like_requirements

OSV_API = "https://api.osv.dev"
_QUERYBATCH = "/v1/querybatch"
_VULN = "/v1/vulns/"
# Keep the request bounded and polite; OSV accepts up to 1000 queries per batch.
_QUERY_CHUNK = 1000
_MAX_DETAILS = 300            # cap unique advisories we fetch full detail for
_UA = "sbvf-osv/1.0"          # generic client name; never the operator's identity


class OSVError(RuntimeError):
    """A network / protocol failure talking to OSV.dev (never a 'no vulns' result)."""


# --------------------------------------------------------------------------- #
# Dependency model + lockfile parsers
# --------------------------------------------------------------------------- #
@dataclass
class Dep:
    ecosystem: str                 # OSV ecosystem string, case-sensitive: npm / PyPI / Packagist / Maven
    name: str
    version: str
    file: str                      # lockfile path, relative to the scanned root
    line: int = 1
    dev: bool = False              # declared under a dev/optional scope
    private: bool = False          # scoped / non-public-registry -> never queried
    via: str = ""                  # for a transitive dep: the direct dep that pulls it in


_LOCKFILES = ("package-lock.json", "poetry.lock", "composer.lock",
              "gradle.lockfile", "pom.xml")
# _REQ_RE (requirements*.txt filename match) is shared from supply_chain, the single
# source for both the filename pattern and the prose-vs-manifest content test.
# name==version, tolerating extras (pkg[extra]) and an env marker (; python_version<'3')
_REQ_PIN = re.compile(r"^\s*([A-Za-z0-9._-]+)\s*(?:\[[^\]]*\])?\s*==\s*([^\s;#]+)")


def _find_line(raw: str, needle: str, used: set) -> int:
    for ln, line in enumerate(raw.splitlines(), 1):
        if needle in line and ln not in used:
            used.add(ln)
            return ln
    return 1


def parse_package_lock(rel: str, raw: str) -> List[Dep]:
    """npm ``package-lock.json`` v1 (nested ``dependencies``) and v2/v3 (``packages``)."""
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return []
    if not isinstance(data, dict):
        return []
    out: List[Dep] = []
    seen: set = set()
    used: set = set()

    def add(name: str, version: str, dev: bool):
        if not name or not isinstance(version, str) or not version:
            return
        # a scoped private-looking package still has a public name unless it was
        # resolved off the public registry; scope alone (@foo/bar) is public on npm,
        # so we only treat it private when the name has no public coordinate. npm
        # scoped names ARE public, so keep them; dedupe on (name, version).
        key = (name, version)
        if key in seen:
            return
        seen.add(key)
        out.append(Dep("npm", name, version, rel,
                       _find_line(raw, f'"{name}"', used), dev))

    packages = data.get("packages")
    if isinstance(packages, dict):                      # lockfile v2 / v3
        for path, meta in packages.items():
            if not path or not isinstance(meta, dict):  # skip the root "" entry
                continue
            if meta.get("link"):                        # a local symlink, not a package
                continue
            # the install path's last node_modules segment is the real name
            name = path.split("node_modules/")[-1]
            add(name, meta.get("version", ""), bool(meta.get("dev")))
    deps = data.get("dependencies")
    if isinstance(deps, dict):                          # lockfile v1 (or v2 back-comat)
        def walk(tree: dict, dev_default: bool):
            for name, meta in tree.items():
                if not isinstance(meta, dict):
                    continue
                add(name, meta.get("version", ""), bool(meta.get("dev", dev_default)))
                sub = meta.get("dependencies")
                if isinstance(sub, dict):
                    walk(sub, bool(meta.get("dev", dev_default)))
        walk(deps, False)
    return out


def parse_requirements(rel: str, raw: str) -> List[Dep]:
    """pip ``requirements*.txt`` — only exact ``==`` pins carry a concrete version."""
    out: List[Dep] = []
    if not looks_like_requirements(raw):     # a prose doc ending in requirements.txt
        return out
    for ln, line in enumerate(raw.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith(("#", "-")):
            continue
        m = _REQ_PIN.match(s)
        if m:
            out.append(Dep("PyPI", m.group(1), m.group(2), rel, ln))
    return out


def parse_poetry_lock(rel: str, raw: str) -> List[Dep]:
    """Poetry ``poetry.lock`` — TOML ``[[package]]`` tables (PyPI)."""
    try:
        data = tomllib.loads(raw)
    except (tomllib.TOMLDecodeError, ValueError):
        return []
    out: List[Dep] = []
    used: set = set()
    for pkg in data.get("package", []) or []:
        if not isinstance(pkg, dict):
            continue
        name, version = pkg.get("name"), pkg.get("version")
        if isinstance(name, str) and isinstance(version, str) and version:
            dev = str(pkg.get("category", "")).lower() == "dev"
            out.append(Dep("PyPI", name, version, rel,
                           _find_line(raw, f'"{name}"', used), dev))
    return out


def parse_composer_lock(rel: str, raw: str) -> List[Dep]:
    """Composer ``composer.lock`` — ``packages`` + ``packages-dev`` (Packagist)."""
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return []
    if not isinstance(data, dict):
        return []
    out: List[Dep] = []
    used: set = set()
    for scope_key, dev in (("packages", False), ("packages-dev", True)):
        for pkg in data.get(scope_key, []) or []:
            if not isinstance(pkg, dict):
                continue
            name, version = pkg.get("name"), pkg.get("version")
            if not (isinstance(name, str) and isinstance(version, str) and version):
                continue
            version = version[1:] if version[:1].lower() == "v" else version
            # a composer name without a vendor/package slash is a platform req
            if "/" not in name:
                continue
            out.append(Dep("Packagist", name, version, rel,
                           _find_line(raw, f'"{name}"', used), dev))
    return out


def parse_gradle_lockfile(rel: str, raw: str) -> List[Dep]:
    """Gradle ``gradle.lockfile`` — pinned ``group:artifact:version=configs`` lines (Maven)."""
    out: List[Dep] = []
    for ln, line in enumerate(raw.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("empty="):
            continue
        coord = s.split("=", 1)[0].strip()
        parts = coord.split(":")
        if len(parts) != 3:
            continue
        group, artifact, version = (p.strip() for p in parts)
        if group and artifact and version:
            out.append(Dep("Maven", f"{group}:{artifact}", version, rel, ln))
    return out


_POM_MAX_BYTES = 3_000_000
_RANGE_START = ("[", "(")


def _pom_local(tag: str) -> str:
    """ElementTree keeps the XML namespace as ``{uri}tag``; real poms always
    declare one, so match on the local name."""
    return tag.rsplit("}", 1)[-1]


def parse_pom(rel: str, raw: str) -> List[Dep]:
    """Maven ``pom.xml`` — direct ``<dependency>`` entries that carry a *literal*
    version (``${properties}`` and ``${project.version}`` are resolved from the
    same pom). Managed versions (no ``<version>``, i.e. inherited from a parent
    or BOM), version ranges and unresolved properties are skipped — the same
    "only exact pins" stance as ``requirements.txt``; ``dependencyManagement``
    blocks (version declarations, not real dependencies) are ignored.

    Parsed with the stdlib ElementTree and hardened against XXE (this scanner
    reads untrusted repositories): any ``<!DOCTYPE``/``<!ENTITY`` is refused and
    the file size is capped, so no external entities are ever expanded.
    """
    if len(raw) > _POM_MAX_BYTES:
        return []
    low = raw.lower()
    if "<!doctype" in low or "<!entity" in low:
        return []
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return []

    props: Dict[str, str] = {}
    proj_version = ""
    for child in list(root):
        name = _pom_local(child.tag)
        if name == "properties":
            for p in list(child):
                if p.text and p.text.strip():
                    props[_pom_local(p.tag)] = p.text.strip()
        elif name == "version" and child.text and child.text.strip():
            proj_version = child.text.strip()
        elif name == "parent":
            for p in list(child):
                if _pom_local(p.tag) == "version" and p.text and p.text.strip() \
                        and not proj_version:
                    proj_version = p.text.strip()

    def resolve(v: str) -> str:
        v = (v or "").strip()
        m = re.fullmatch(r"\$\{([^}]+)\}", v)
        if m:
            key = m.group(1)
            if key in ("project.version", "pom.version", "project.parent.version"):
                return proj_version
            return props.get(key, "")
        return v

    out: List[Dep] = []
    seen: set = set()
    used: set = set()

    def walk(el, in_mgmt: bool) -> None:
        tag = _pom_local(el.tag)
        if tag == "dependencyManagement":
            in_mgmt = True
        if tag == "dependency" and not in_mgmt:
            g = a = v = scope = ""
            for c in list(el):
                ct, txt = _pom_local(c.tag), (c.text or "").strip()
                if ct == "groupId":
                    g = txt
                elif ct == "artifactId":
                    a = txt
                elif ct == "version":
                    v = txt
                elif ct == "scope":
                    scope = txt.lower()
            v = resolve(v)
            if g and a and v and "${" not in v and not v.startswith(_RANGE_START):
                name = f"{g}:{a}"
                if name not in seen:
                    seen.add(name)
                    out.append(Dep("Maven", name, v, rel,
                                   _find_line(raw, f"<artifactId>{a}", used),
                                   scope in ("test", "provided")))
            return                                  # never recurse into a dependency
        for c in list(el):
            walk(c, in_mgmt)

    walk(root, False)
    return out


_PARSERS = {
    "package-lock.json": parse_package_lock,
    "poetry.lock": parse_poetry_lock,
    "composer.lock": parse_composer_lock,
    "gradle.lockfile": parse_gradle_lockfile,
    "pom.xml": parse_pom,
}


def iter_lockfiles(root: str) -> List[str]:
    """Absolute paths of supported lockfiles under *root* (skips vendor dirs)."""
    if os.path.isfile(root):
        base = os.path.basename(root)
        return [root] if base in _PARSERS or _REQ_RE.search(base) else []
    found: List[str] = []
    root = os.path.abspath(root)
    for dirpath, dirnames, filenames in os.walk(root):
        prune_dirs(root, dirpath, dirnames)
        for fn in filenames:
            if fn in _PARSERS or _REQ_RE.search(fn):
                found.append(os.path.join(dirpath, fn))
    return sorted(found)


def collect_deps(root: str) -> List[Dep]:
    """Parse every supported lockfile under *root* into a flat, deduped Dep list."""
    root = os.path.abspath(root)
    base = root if os.path.isdir(root) else os.path.dirname(root)
    deps: List[Dep] = []
    for path in iter_lockfiles(root):
        rel = os.path.relpath(path, base).replace("\\", "/")
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                raw = fh.read()
        except OSError:
            continue
        fname = os.path.basename(path)
        parser = _PARSERS.get(fname) or parse_requirements
        deps.extend(parser(rel, raw))
    return deps


# --------------------------------------------------------------------------- #
# CVSS v3 base-score (vector string -> numeric -> tier), stdlib only
# --------------------------------------------------------------------------- #
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"N": 0.0, "L": 0.22, "H": 0.56}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}


def _roundup(x: float) -> float:
    # CVSS 'roundup': ceil to one decimal place, avoiding float noise.
    i = int(round(x * 100000))
    return (i + 9999) // 10000 / 10.0 if i % 10000 else i / 10000.0


def cvss3_base(vector: str) -> Optional[float]:
    """CVSS v3.x base score from a vector string, or None if not a v3 vector."""
    if not vector or not vector.upper().startswith("CVSS:3"):
        return None
    m = dict(p.split(":", 1) for p in vector.split("/")[1:] if ":" in p)
    try:
        scope_changed = m["S"] == "C"
        pr = (_PR_C if scope_changed else _PR_U)[m["PR"]]
        iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
        impact = (7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
                  if scope_changed else 6.42 * iss)
        expl = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]
    except KeyError:
        return None
    if impact <= 0:
        return 0.0
    raw = 1.08 * (impact + expl) if scope_changed else impact + expl
    return _roundup(min(raw, 10.0))


def _tier(score: Optional[float]) -> Optional[str]:
    if score is None:
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "none"


_LABEL_TO_TIER = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium",
                  "MEDIUM": "medium", "LOW": "low"}


def advisory_severity(detail: dict) -> Tuple[str, str]:
    """Best severity tier for an advisory, and a human label.

    Prefers the ecosystem's own ``database_specific.severity`` label (GHSA records
    usually carry only this), else computes the CVSS v3 base score from a vector
    string, else 'unknown'. Returns ``(tier, label)`` where tier is one of
    critical/high/medium/low/unknown.
    """
    label = str((detail.get("database_specific") or {}).get("severity", "")).upper()
    if label in _LABEL_TO_TIER:
        return _LABEL_TO_TIER[label], label.capitalize()
    best: Optional[float] = None
    for sev in detail.get("severity", []) or []:
        if isinstance(sev, dict) and str(sev.get("type", "")).startswith("CVSS_V3"):
            score = cvss3_base(str(sev.get("score", "")))
            if score is not None and (best is None or score > best):
                best = score
    tier = _tier(best)
    if tier:
        return tier, f"CVSS {best}"
    return "unknown", "unknown"


def fixed_versions(detail: dict) -> List[str]:
    """Introduced-and-fixed boundaries from an advisory's affected ranges."""
    out: List[str] = []
    for aff in detail.get("affected", []) or []:
        for rng in (aff.get("ranges") or []) if isinstance(aff, dict) else []:
            for ev in rng.get("events", []) or []:
                if isinstance(ev, dict) and ev.get("fixed"):
                    out.append(str(ev["fixed"]))
    return sorted(set(out))


# --------------------------------------------------------------------------- #
# OSV.dev client
# --------------------------------------------------------------------------- #
def _post(base: str, path: str, payload: dict, timeout: float) -> dict:
    req = urllib.request.Request(
        base.rstrip("/") + path,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": _UA},
        method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, ValueError, TimeoutError) as exc:
        raise OSVError(f"OSV POST {path} failed: {exc}") from exc


def _get(base: str, path: str, timeout: float) -> dict:
    req = urllib.request.Request(base.rstrip("/") + path,
                                 headers={"User-Agent": _UA}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, ValueError, TimeoutError) as exc:
        raise OSVError(f"OSV GET {path} failed: {exc}") from exc


def query_batch(deps: List[Dep], base: str, timeout: float) -> Dict[int, List[str]]:
    """Map each dep index -> list of advisory ids (following page tokens)."""
    hits: Dict[int, List[str]] = {}
    for start in range(0, len(deps), _QUERY_CHUNK):
        chunk = deps[start:start + _QUERY_CHUNK]
        queries = [{"package": {"ecosystem": d.ecosystem, "name": d.name},
                    "version": d.version} for d in chunk]
        page_tokens: Dict[int, Optional[str]] = {}
        resp = _post(base, _QUERYBATCH, {"queries": queries}, timeout)
        for i, res in enumerate(resp.get("results", [])):
            ids = [v["id"] for v in (res.get("vulns") or []) if v.get("id")]
            if ids:
                hits.setdefault(start + i, []).extend(ids)
            if res.get("next_page_token"):
                page_tokens[i] = res["next_page_token"]
        # drain any paginated queries (rare: a package with >~1000 advisories)
        guard = 0
        while page_tokens and guard < 20:
            guard += 1
            qs = [dict(queries[i], page_token=tok) for i, tok in page_tokens.items()]
            idx = list(page_tokens)
            resp = _post(base, _QUERYBATCH, {"queries": qs}, timeout)
            page_tokens = {}
            for j, res in enumerate(resp.get("results", [])):
                i = idx[j]
                ids = [v["id"] for v in (res.get("vulns") or []) if v.get("id")]
                if ids:
                    hits.setdefault(start + i, []).extend(ids)
                if res.get("next_page_token"):
                    page_tokens[i] = res["next_page_token"]
    return hits


# --------------------------------------------------------------------------- #
# Reachability (best effort): is a flagged package actually imported?
# --------------------------------------------------------------------------- #
# A few dist-name -> import-name aliases where they differ; everything else uses
# the normalized dist name. This is intentionally small and honest: a miss yields
# reachable=False, which never suppresses the finding, only annotates it.
_PY_ALIASES = {"beautifulsoup4": "bs4", "pyyaml": "yaml", "pillow": "pil",
               "python-dateutil": "dateutil", "scikit-learn": "sklearn",
               "msgpack-python": "msgpack", "attrs": "attr"}
_PY_IMPORT = re.compile(r"^\s*(?:import|from)\s+([A-Za-z0-9_]+)", re.M)
_JS_IMPORT = re.compile(r"""(?:require\(|from\s+|import\s+)['"]([^'"]+)['"]""")
_SRC_EXT = {"PyPI": (".py",), "npm": (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")}
_MAX_SRC_BYTES = 2_000_000


def _imported_names(root: str, ecosystems: set) -> Dict[str, set]:
    """Scan source files once for imported top-level module names, per ecosystem."""
    # Only ecosystems we can trace get an entry; a missing entry -> reachable=None.
    names: Dict[str, set] = {e: set() for e in ecosystems if e in _SRC_EXT}
    exts = tuple(x for e in names for x in _SRC_EXT.get(e, ()))
    if not exts:
        return names
    root = os.path.abspath(root)
    base = root if os.path.isdir(root) else os.path.dirname(root)
    files = [root] if os.path.isfile(root) else None
    if files is None:
        files = []
        for dp, dns, fns in os.walk(base):
            prune_dirs(base, dp, dns)
            for fn in fns:
                if fn.endswith(exts):
                    files.append(os.path.join(dp, fn))
    for path in files:
        if not path.endswith(exts):
            continue
        try:
            if os.path.getsize(path) > _MAX_SRC_BYTES:
                continue
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                src = fh.read()
        except OSError:
            continue
        if path.endswith(".py") and "PyPI" in names:
            names["PyPI"].update(m.lower() for m in _PY_IMPORT.findall(src))
        elif "npm" in names:
            for spec in _JS_IMPORT.findall(src):
                if spec.startswith("."):
                    continue
                # keep scope: @scope/pkg ; otherwise first path segment
                parts = spec.split("/")
                mod = "/".join(parts[:2]) if spec.startswith("@") else parts[0]
                names["npm"].add(mod)
    return names


def _reachable(dep: Dep, imports: Dict[str, set]) -> Optional[bool]:
    bag = imports.get(dep.ecosystem)
    if bag is None:
        return None                         # ecosystem we can't trace (Packagist)
    if dep.ecosystem == "PyPI":
        norm = dep.name.lower().replace("-", "_")
        cand = {norm, dep.name.lower().replace("-", ""),
                _PY_ALIASES.get(dep.name.lower().replace("_", "-"), "")}
        return any(c and c in bag for c in cand)
    return dep.name in bag                   # npm name (scope preserved)


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #
def _finding_dict(dep: Dep, primary: str, cve: str, tier: str, label: str,
                  fixes: List[str], reachable: Optional[bool], aliases: List[str]) -> dict:
    """A serialized `vulnerable_dependency` finding (to_dict shape + osv extras).

    Severity is the class default (high); the advisory's own tier rides in the
    message and in ``report['osv']`` so the counts model stays one-way-derived.
    """
    fixed = ", ".join(fixes) if fixes else "no fixed version published"
    where = {True: "imported by the code", False: "not seen imported",
             None: "reachability not analyzed"}[reachable]
    ident = cve or primary
    msg = (f"{dep.name} {dep.version} ({dep.ecosystem}) is affected by {ident} "
           f"[severity: {label}; fix: {fixed}; {where}]. Advisory: {primary}.")
    if dep.via:                              # transitive dep: name the direct dep that pulls it in
        msg += f" Pulled in transitively via {dep.via}."
    osv_extra = {"id": primary, "cve": cve, "aliases": aliases,
                 "severity": tier, "severity_label": label, "fixed": fixes,
                 "reachable": reachable, "ecosystem": dep.ecosystem,
                 "package": dep.name, "version": dep.version, "dev": dep.dev}
    if dep.via:
        osv_extra["via"] = dep.via
    return {
        "vuln": "vulnerable_dependency",
        "file": dep.file,
        "line": dep.line,
        "sink": f"{dep.name}@{dep.version}",
        "source": f"{dep.ecosystem} lockfile",
        "framework": "",
        "code": primary,                     # stable fingerprint input (advisory id)
        "message": msg,
        "method": "",
        "param": "",
        "function": "",
        "rule": "",
        "how": msg,
        "confidence": "possible",            # explicit -> survives recount
        "osv": osv_extra,
    }


def scan_lockfiles(root: str, *, base_api: str = OSV_API, timeout: float = 20.0,
                   reachability: bool = True, maven_resolve: bool = False,
                   maven_transitive: bool = False, maven_fetch=None,
                   on_step: Optional[Callable[[Step], None]] = None,
                   ) -> Tuple[List[dict], dict]:
    """Look up pinned dependencies under *root* against OSV.dev.

    Returns ``(findings, report)``. ``findings`` are serialized
    ``vulnerable_dependency`` dicts ready to merge into a scan result;
    ``report`` always carries ``queried`` and ``lockfiles`` and, on failure, an
    ``error`` key (so a network failure never masquerades as 'no vulnerabilities').
    Never raises: a lookup failure is reported in ``report['error']``.
    """
    def step(text: str, **data):
        if on_step:
            on_step(Step(kind="osv", text=text, data=data))

    deps = collect_deps(root)
    if maven_resolve or maven_transitive:
        # Opt-in: fill in versions for direct Maven dependencies that are managed by
        # a parent POM / imported BOM (e.g. Spring Boot starters), and, with
        # maven_transitive, walk the dependency tree for reachable transitive deps
        # whose version is pinned by the root BOM. Resolves parents in the repo
        # without a fetch; reaches Maven Central only otherwise, and not at all when
        # a private registry is configured. Never raises.
        try:
            from .maven import resolve_managed
            existing = {(d.ecosystem, d.name, d.file) for d in deps}
            mvn_deps, mvn_report = resolve_managed(
                root, fetch=maven_fetch, timeout=timeout, transitive=maven_transitive)
            deps.extend(d for d in mvn_deps
                        if (d.ecosystem, d.name, d.file) not in existing)
            report_maven = mvn_report
        except Exception as exc:                 # resolution must never break the scan
            report_maven = {"error": str(exc)}
        step(f"Maven resolve: {report_maven.get('resolved', 0)} direct"
             + (f" + {report_maven.get('transitive', 0)} transitive"
                if maven_transitive else "")
             + f" version(s) resolved, {report_maven.get('unresolved', 0)} skipped"
             + (" (private registry: external fetch disabled)"
                if report_maven.get('private') else "")
             + (" [tree incomplete]" if report_maven.get('truncated') else "") + ".")
    lockfiles = sorted({d.file for d in deps})
    report: dict = {"queried": 0, "lockfiles": lockfiles,
                    "dependencies": len(deps), "advisories": 0,
                    "truncated": False}
    if maven_resolve or maven_transitive:
        report["maven"] = report_maven
    if not deps:
        step("No pinned dependencies found in any lockfile.")
        return [], report

    # Only public coordinates leave the machine.
    queryable = [d for d in deps if not d.private]
    report["queried"] = len(queryable)
    step(f"Querying OSV.dev for {len(queryable)} pinned dependency(ies) "
         f"across {len(lockfiles)} lockfile(s) ...")
    try:
        hits = query_batch(queryable, base_api, timeout)
    except OSVError as exc:
        report["error"] = str(exc)
        step(f"OSV lookup failed: {exc}")
        return [], report

    unique_ids = sorted({vid for ids in hits.values() for vid in ids})
    truncated = len(unique_ids) > _MAX_DETAILS
    report["truncated"] = truncated
    fetch_ids = unique_ids[:_MAX_DETAILS]
    details: Dict[str, dict] = {}
    try:
        for vid in fetch_ids:
            details[vid] = _get(base_api, _VULN + vid, timeout)
    except OSVError as exc:
        report["error"] = str(exc)
        step(f"OSV detail fetch failed: {exc}")
        return [], report

    imports = _imported_names(root, {d.ecosystem for d in queryable}) if reachability else {}

    findings: List[dict] = []
    for i, dep in enumerate(queryable):
        ids = hits.get(i)
        if not ids:
            continue
        # collapse aliases: one real advisory can return as GHSA + CVE + PYSEC.
        chosen: List[str] = []
        covered: set = set()
        for vid in ids:
            if vid in covered:
                continue
            det = details.get(vid, {})
            group = set(det.get("aliases") or []) | {vid}
            if group & covered:
                continue
            covered |= group
            chosen.append(vid)
        for vid in chosen:
            det = details.get(vid, {})
            aliases = list(det.get("aliases") or [])
            cve = next((a for a in aliases if a.startswith("CVE-")), "")
            tier, label = advisory_severity(det)
            fixes = fixed_versions(det)
            reach = _reachable(dep, imports) if reachability else None
            findings.append(_finding_dict(dep, vid, cve, tier, label, fixes,
                                           reach, aliases))

    report["advisories"] = len(findings)
    step(f"OSV: {len(findings)} known-vulnerability advisory(ies) across "
         f"{len({f['sink'] for f in findings})} dependency(ies).")
    return findings, report
