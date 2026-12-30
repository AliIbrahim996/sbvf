"""Opt-in slopsquat / hallucinated-dependency detection (OWASP 2025 A03).

AI coding assistants routinely invent plausible-looking package names, and
attackers register those names to catch the hallucination (and ordinary typos) —
"slopsquatting". This module reads a project's **declared** dependency manifests
(``package.json``, ``requirements*.txt``, ``composer.json``, ``pyproject.toml``) and
checks each public package name against its registry (npm, PyPI, Packagist):

* ``hallucinated_dependency`` (CWE-1357, high): the exact name returns **404** on
  the public registry — it does not exist, so the manifest points at an open
  supply-chain slot. Only a definitive 404 counts; a timeout / 5xx / connection
  error is recorded as *unknown* and never reported as a finding.
* ``suspicious_dependency`` (CWE-1357, medium): the name exists, was **first
  published recently** (within ~90 days), and is **one character away** from a
  bundled popular-package name (and is not itself on that list) — the signature of
  a typosquat. Heuristic, so it is rated medium and never fails the exit gate.

Design constraints (deliberate):

* **Declared names only**, never source imports: an import name is not a package
  name (``yaml`` -> PyPI ``PyYAML``), and importing would leak internal module
  names off the machine.
* **Only public coordinates leave the host**: the bare, normalized package name is
  sent to ``pypi.org`` / ``registry.npmjs.org`` / ``repo.packagist.org`` and nothing
  else. Scoped npm names (``@scope/pkg``), VCS/URL/file/workspace specs, a project's
  own name / ``[tool.uv.sources]`` / path-or-git Poetry deps, any ``requirements``
  file or ``pyproject.toml`` that configures a non-public index (pip
  ``--index-url``; uv / Poetry / PDM custom indexes; ``PIP_*`` / ``UV_*`` env), and
  any ``composer.json`` with a custom ``repositories`` source are **skipped, never
  queried**. A custom index makes the *whole* ecosystem private, tree-wide.
* ``pyproject.toml`` is read for PEP 621 ``dependencies`` + ``optional-dependencies``,
  ``[build-system].requires`` and PEP 735 ``[dependency-groups]``;
  ``[tool.poetry.dependencies]`` tables (non-PEP-621) are not parsed.
* A name already present in a committed **lockfile** (``package-lock.json``,
  ``poetry.lock``, ``composer.lock``, ``uv.lock``) resolved at install time, so it
  exists — those are skipped (not re-queried).

The registry fetch and the clock are **injected** (``fetch`` / ``now``) so tests
run fully offline and the recency window is deterministic. Stdlib only.
"""
from __future__ import annotations

import json
import os
import re
import tomllib
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from .detect import prune_dirs
from .model import Step
from .osv import (iter_lockfiles, parse_composer_lock, parse_package_lock,
                  parse_poetry_lock)
from .supply_chain import (_REQ_RE, _find_line, _requirement_kind,
                           iter_manifests, looks_like_requirements)

PYPI_BASE = "https://pypi.org"
NPM_BASE = "https://registry.npmjs.org"
PACKAGIST_BASE = "https://repo.packagist.org"
_PUBLIC_NPM = "registry.npmjs.org"
# Exact public hosts — a substring test would pass wpackagist.org / mypypi.org etc.
_PUBLIC_PACKAGIST_HOSTS = frozenset(
    {"packagist.org", "repo.packagist.org", "www.packagist.org"})
_PUBLIC_PYPI_HOSTS = frozenset(
    {"pypi.org", "www.pypi.org", "pythonhosted.org", "files.pythonhosted.org"})

_UA = "sbvf-slopsquat/1.0"          # generic client name; never the operator's identity
_RECENT_DAYS = 90                   # "recently first published" window for a typosquat
_MIN_NAME_LEN = 5                   # below this, distance-1 neighbours are noise (six, ...)
_DATA = os.path.join(os.path.dirname(__file__), "data")

# npm alias spec: "npm:real-name@^1.2.3" -> the real registry package is real-name.
_NPM_ALIAS = re.compile(r"^npm:((?:@[^/]+/)?[^@]+)(?:@.*)?$")
# requirement line -> leading package name (before any version op / extras / marker).
_REQ_NAME = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")
# a requirements line that is a bare option / include / editable / hash.
_REQ_OPTION = re.compile(r"^-")
# a non-registry spec we must not treat as a public name.
_NONREGISTRY = ("://", "git+", "git:", "file:", "link:", "workspace:", "github:",
                "http:", "https:", "ssh:", "portal:", "patch:")


# --------------------------------------------------------------------------- #
# Name normalization
# --------------------------------------------------------------------------- #
def normalize_pypi(name: str) -> str:
    """PEP 503 normalized name (lowercase, runs of -_. collapsed to a single -)."""
    return re.sub(r"[-_.]+", "-", name).strip().lower()


def normalize_npm(name: str) -> str:
    return name.strip().lower()


def normalize_packagist(name: str) -> str:
    """Packagist names are case-insensitive ``vendor/package``."""
    return name.strip().lower()


# --------------------------------------------------------------------------- #
# Declared dependency extraction (names only; registry ecosystems only)
# --------------------------------------------------------------------------- #
@dataclass
class Declared:
    ecosystem: str                 # "PyPI" | "npm" | "Packagist"
    name: str                      # raw declared (or alias-resolved) name
    norm: str                      # normalized name used for queries / comparison
    file: str                      # manifest path, relative to the scanned root
    line: int = 1


_JSON_DEP_KEYS = ("dependencies", "devDependencies", "peerDependencies",
                  "optionalDependencies")


def _is_registry_npm_spec(spec: str) -> bool:
    """A npm spec that resolves from the public registry (a semver range / tag)."""
    s = spec.strip().lower()
    if not s:
        return True                 # "" behaves like "*": still a registry name
    if any(tok in s for tok in _NONREGISTRY):
        return False
    if s.startswith((".", "/", "~/")):   # local path
        return False
    # bare "user/repo" github shorthand (no scheme) -> not a registry name
    if "/" in s and not s.startswith("@") and re.match(r"^[\w.-]+/[\w.-]+", s):
        return False
    return True


def extract_package_json(rel: str, raw: str) -> List[Declared]:
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return []
    if not isinstance(data, dict):
        return []
    out: List[Declared] = []
    seen: set = set()
    used: set = set()
    for key in _JSON_DEP_KEYS:
        deps = data.get(key)
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            if not isinstance(name, str) or not isinstance(spec, str):
                continue
            target = name
            m = _NPM_ALIAS.match(spec.strip())
            if m:                              # "foo": "npm:real@1" -> query real
                target = m.group(1)
            elif not _is_registry_npm_spec(spec):
                continue                       # VCS / URL / file / workspace / github
            if target.startswith("@"):         # scoped -> private, never queried
                continue
            norm = normalize_npm(target)
            if not norm or norm in seen:
                continue
            seen.add(norm)
            out.append(Declared("npm", target, norm, rel,
                                _find_line(raw, f'"{name}"', used)))
    return out


_COMPOSER_DEP_KEYS = ("require", "require-dev")


def _url_host(url: str) -> str:
    """The lowercased hostname of *url* (scheme optional), or '' if unparseable."""
    url = (url or "").strip()
    if not url:
        return ""
    try:
        return (urlsplit(url if "://" in url else "https://" + url).hostname or "").lower()
    except ValueError:
        return ""


def _is_public_packagist_host(url: str) -> bool:
    """True only for the real public Packagist hosts (exact hostname, not a
    substring — ``wpackagist.org`` and the like are NOT public Packagist)."""
    return _url_host(url) in _PUBLIC_PACKAGIST_HOSTS


def _is_public_pypi_host(url: str) -> bool:
    """True only for the real public PyPI hosts (exact hostname — ``mypypi.org``
    and the like are NOT public PyPI)."""
    return _url_host(url) in _PUBLIC_PYPI_HOSTS


def _composer_private(data: dict) -> bool:
    """True if a composer.json configures any source other than public Packagist,
    so declared names may be internal and must not be queried. Conservative, like
    the requirements private-index check: the ONLY repository entry that keeps the
    ecosystem public is an explicit ``{"type": "composer"}`` pointing at a public
    Packagist host; anything else (``packagist.org`` disabled, a ``package`` /
    ``vcs`` / ``git*`` / ``path`` / ``artifact`` repo, a composer repo on another
    host, or an unexpected shape) skips the whole ecosystem."""
    repos = data.get("repositories")
    if isinstance(repos, dict):
        entries = []
        for key, val in repos.items():
            if val is False:                     # {"packagist.org": false}
                return True
            entries.append(val)
    elif isinstance(repos, list):
        entries = repos
    else:
        return False
    for e in entries:
        if not isinstance(e, dict):              # unexpected shape -> be safe
            return True
        if e.get("packagist.org") is False or e.get("packagist") is False:
            return True
        if str(e.get("type", "")).lower() == "composer" \
                and _is_public_packagist_host(str(e.get("url", ""))):
            continue                             # the public default, listed
        return True                              # any other repo -> private
    return False


def extract_composer_json(rel: str, raw: str) -> List[Declared]:
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return []
    if not isinstance(data, dict):
        return []
    out: List[Declared] = []
    seen: set = set()
    used: set = set()
    for key in _COMPOSER_DEP_KEYS:
        deps = data.get(key)
        if not isinstance(deps, dict):
            continue
        for name in deps:
            # Packagist names are vendor/package; platform reqs (php, ext-*, lib-*)
            # and the composer-*-api pseudo-packages have no slash -> skip. A
            # `*-implementation` name is a virtual package (provided, not published)
            # and 404s on Packagist, so it is skipped, never flagged as missing.
            if not isinstance(name, str) or "/" not in name \
                    or normalize_packagist(name).endswith("-implementation"):
                continue
            norm = normalize_packagist(name)
            if not norm or norm in seen:
                continue
            seen.add(norm)
            out.append(Declared("Packagist", name, norm, rel,
                                _find_line(raw, f'"{name}"', used)))
    return out


def _pep508_name(spec: str) -> Optional[str]:
    """The leading distribution name of a PEP 508 / requirement string, or None if
    it is not a public-registry name (a bare option, a VCS/URL/file spec, or a
    ``name @ url`` direct reference). Shared by the requirements and pyproject
    readers. *spec* must already have any inline comment removed."""
    s = spec.strip()
    if not s or s.startswith("#") or _REQ_OPTION.match(s):
        return None
    if any(tok in s.lower() for tok in _NONREGISTRY):        # VCS / URL / file
        return None
    req = s.split(";", 1)[0].strip()                         # drop env marker
    if "@" in req:                                           # name @ url direct ref
        return None
    m = _REQ_NAME.match(req)
    return m.group(1) if m else None


def _requirements_private(raw: str) -> bool:
    """True if the file points pip at a non-public index (so names are not public)."""
    for line in raw.splitlines():
        s = line.strip().lower()
        if s.startswith(("--index-url", "-i ", "--extra-index-url")):
            # any custom index means we cannot tell which names are public -> skip all
            url = s.split("=", 1)[-1] if "=" in s else s.split(None, 1)[-1] if " " in s else ""
            if not _is_public_pypi_host(url):
                return True
    return False


def extract_requirements(rel: str, raw: str) -> List[Declared]:
    if _requirements_private(raw) or not looks_like_requirements(raw):
        return []
    out: List[Declared] = []
    seen: set = set()
    for ln, line in enumerate(raw.splitlines(), 1):
        if _requirement_kind(line) != "requirement":        # skip prose in a mixed file
            continue
        s = re.split(r"\s+#", line.strip(), 1)[0].strip()   # drop inline comment
        name = _pep508_name(s)
        if not name:
            continue
        norm = normalize_pypi(name)
        if not norm or norm in seen:
            continue
        seen.add(norm)
        out.append(Declared("PyPI", name, norm, rel, ln))
    return out


# --------------------------------------------------------------------------- #
# pyproject.toml (PEP 621 / PEP 735 / build-system) — declared PyPI names only
# --------------------------------------------------------------------------- #
def _iter_named(root: str, filename: str) -> List[str]:
    """Absolute paths of every file called *filename* under *root* (skips vendor
    dirs). Used for pyproject.toml, uv.toml and uv.lock — none of which may go
    through :func:`supply_chain.iter_manifests` (its default A06 pass would misparse
    them as requirements files)."""
    if os.path.isfile(root):
        return [root] if os.path.basename(root) == filename else []
    root = os.path.abspath(root)
    found: List[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        prune_dirs(root, dirpath, dirnames)
        if filename in filenames:
            found.append(os.path.join(dirpath, filename))
    return sorted(found)


def _iter_pyproject(root: str) -> List[str]:
    return _iter_named(root, "pyproject.toml")


def _spec_line(raw: str, spec: str, name: str) -> int:
    """Line of the quoted requirement *spec* (``"requests>=2"``), falling back to the
    bare *name*. Matching the full quoted spec avoids a one-line array collapsing
    every name onto the same line, and avoids ``name = "flask-helper"`` false hits."""
    for quoted in (f'"{spec}"', f"'{spec}'"):
        for ln, line in enumerate(raw.splitlines(), 1):
            if quoted in line:
                return ln
    return _find_line(raw, name)


def _toml_str_list(value) -> List[str]:
    """The string items of *value* when it is a list, else []."""
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def extract_pyproject(rel: str, raw: str) -> List[Declared]:
    """Declared PyPI names from a PEP 621 ``pyproject.toml``: ``[project]``
    ``dependencies`` + ``optional-dependencies``, ``[build-system].requires``, and
    PEP 735 ``[dependency-groups]`` (skipping ``{include-group = ...}`` entries).

    ``[tool.poetry.dependencies]`` (non-PEP-621 Poetry tables) is NOT parsed here.
    Pure; never raises (``scan_declared`` promises that)."""
    try:
        data = tomllib.loads(raw)
    except (tomllib.TOMLDecodeError, ValueError, TypeError):
        return []
    if not isinstance(data, dict):
        return []
    specs: List[str] = []
    project = data.get("project")
    if isinstance(project, dict):
        specs += _toml_str_list(project.get("dependencies"))
        opt = project.get("optional-dependencies")
        if isinstance(opt, dict):
            for group in opt.values():
                specs += _toml_str_list(group)
    build = data.get("build-system")
    if isinstance(build, dict):
        specs += _toml_str_list(build.get("requires"))
    groups = data.get("dependency-groups")
    if isinstance(groups, dict):
        for group in groups.values():
            specs += _toml_str_list(group)   # {include-group=..} dicts are not str

    out: List[Declared] = []
    seen: set = set()
    for spec in specs:
        name = _pep508_name(spec)
        if not name:
            continue
        norm = normalize_pypi(name)
        if not norm or norm in seen:
            continue
        seen.add(norm)
        out.append(Declared("PyPI", name, norm, rel, _spec_line(raw, spec, name)))
    return out


def _project_local_names(data: dict) -> set:
    """Normalized PyPI names in *data* that are NOT public-registry names and must
    never be queried: the project's own name (self-referential extras / monorepo
    siblings), ``[tool.uv.sources]`` keys (workspace/path/git/url/index deps that
    appear as bare names in ``dependencies``), and ``[tool.poetry.dependencies]``
    entries pinned to a ``path`` / ``git`` / ``url`` / ``source``."""
    local: set = set()
    project = data.get("project")
    if isinstance(project, dict) and isinstance(project.get("name"), str):
        local.add(normalize_pypi(project["name"]))
    tool = data.get("tool")
    if not isinstance(tool, dict):
        return local
    uv = tool.get("uv")
    if isinstance(uv, dict) and isinstance(uv.get("sources"), dict):
        for key in uv["sources"]:
            if isinstance(key, str):
                local.add(normalize_pypi(key))
    poetry = tool.get("poetry")
    if isinstance(poetry, dict) and isinstance(poetry.get("dependencies"), dict):
        for name, spec in poetry["dependencies"].items():
            if isinstance(name, str) and isinstance(spec, dict) and any(
                    k in spec for k in ("path", "git", "url", "source")):
                local.add(normalize_pypi(name))
    return local


def _local_names(root: str) -> set:
    """Tree-wide set of normalized PyPI names that resolve locally/privately
    (:func:`_project_local_names`) across every pyproject.toml under *root*."""
    local: set = set()
    for path in _iter_pyproject(root):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                data = tomllib.loads(fh.read())
        except (OSError, tomllib.TOMLDecodeError, ValueError):
            continue
        if isinstance(data, dict):
            local |= _project_local_names(data)
    return local


def _uv_private(uv: dict) -> bool:
    """True if a uv config table — ``[tool.uv]`` in pyproject.toml or the top level
    of a ``uv.toml`` — points PyPI at a non-public index. ``index-url`` /
    ``extra-index-url`` / ``find-links`` may each be a string or a list; an
    ``[[tool.uv.index]]`` entry marked ``explicit = true`` does not count (only names
    pinned to it use it, and those are in :func:`_project_local_names`)."""
    if not isinstance(uv, dict):
        return False
    for key in ("index-url", "extra-index-url", "find-links"):
        val = uv.get(key)
        for u in ([val] if isinstance(val, str) else _toml_str_list(val)):
            if u and not _is_public_pypi_host(u):
                return True
    idx = uv.get("index")
    if isinstance(idx, list):
        for e in idx:
            if isinstance(e, dict) and not e.get("explicit"):
                u = e.get("url")
                if isinstance(u, str) and u and not _is_public_pypi_host(u):
                    return True
    return False


def _pyproject_private(data: dict) -> bool:
    """True if a pyproject.toml configures a non-public PyPI index/source, so the
    declared names may be internal. An index/source marked uv ``explicit = true`` or
    Poetry ``priority = "explicit"`` does NOT count (only names pinned to it use it,
    and those are already in :func:`_project_local_names`). A Poetry source with no
    ``url`` is the implicit public PyPI."""
    tool = data.get("tool")
    if not isinstance(tool, dict):
        return False
    if _uv_private(tool.get("uv")):
        return True
    poetry = tool.get("poetry")
    if isinstance(poetry, dict) and isinstance(poetry.get("source"), list):
        for s in poetry["source"]:
            if not isinstance(s, dict) or str(s.get("priority", "")).lower() == "explicit":
                continue
            u = s.get("url")
            if isinstance(u, str) and u and not _is_public_pypi_host(u):
                return True
    pdm = tool.get("pdm")
    if isinstance(pdm, dict) and isinstance(pdm.get("source"), list):
        for s in pdm["source"]:
            if isinstance(s, dict):
                u = s.get("url")
                if isinstance(u, str) and u and not _is_public_pypi_host(u):
                    return True
    return False


def collect_declared(root: str) -> List[Declared]:
    """Declared public PyPI/npm/Packagist dependencies across a project's manifests."""
    root = os.path.abspath(root)
    base = root if os.path.isdir(root) else os.path.dirname(root)
    out: List[Declared] = []
    for path in iter_manifests(root):
        fname = os.path.basename(path)
        rel = os.path.relpath(path, base).replace("\\", "/")
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                raw = fh.read()
        except OSError:
            continue
        if fname == "package.json":
            out.extend(extract_package_json(rel, raw))
        elif fname == "composer.json":
            out.extend(extract_composer_json(rel, raw))
        else:                                   # requirements*.txt
            out.extend(extract_requirements(rel, raw))
    for path in _iter_pyproject(root):          # PEP 621 pyproject.toml (PyPI)
        rel = os.path.relpath(path, base).replace("\\", "/")
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                out.extend(extract_pyproject(rel, fh.read()))
        except OSError:
            continue
    return out


def resolved_names(root: str) -> set:
    """(ecosystem, normalized name) pairs already pinned in a real lockfile.

    Only true lockfiles (package-lock.json, poetry.lock, composer.lock, uv.lock) are
    read — never requirements.txt, whose ``==`` pins are exactly the hand-written
    names we want to verify. A name present here resolved at install time, so it
    exists. Reuses :func:`sbvf.sast.osv.iter_lockfiles` (which prunes vendor dirs)
    plus a separate uv.lock walk (uv.lock is not in osv's lockfile set).
    """
    found: set = set()
    for path in iter_lockfiles(root):
        fname = os.path.basename(path)
        if fname not in ("package-lock.json", "poetry.lock", "composer.lock"):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                raw = fh.read()
        except OSError:
            continue
        if fname == "package-lock.json":
            for d in parse_package_lock(fname, raw):
                found.add(("npm", normalize_npm(d.name)))
        elif fname == "composer.lock":
            for d in parse_composer_lock(fname, raw):
                found.add(("Packagist", normalize_packagist(d.name)))
        else:
            for d in parse_poetry_lock(fname, raw):
                found.add(("PyPI", normalize_pypi(d.name)))
    found |= _uv_lock_names(root)
    return found


def _uv_lock_names(root: str) -> set:
    """(``PyPI``, normalized name) for every ``[[package]]`` in any ``uv.lock`` under
    *root*. Best-effort: a uv.lock whose shape differs just yields fewer names (more
    queries), never a wrong finding. Kept out of ``osv._LOCKFILES`` so ``--osv`` is
    unchanged."""
    found: set = set()
    for path in _iter_named(root, "uv.lock"):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                data = tomllib.loads(fh.read())
        except (OSError, tomllib.TOMLDecodeError, ValueError):
            continue
        pkgs = data.get("package") if isinstance(data, dict) else None
        if isinstance(pkgs, list):
            for p in pkgs:
                if isinstance(p, dict) and isinstance(p.get("name"), str):
                    found.add(("PyPI", normalize_pypi(p["name"])))
    return found


def _points_public(url: str, public) -> bool:
    url = (url or "").lower()
    if isinstance(public, str):
        public = (public,)
    return any(p in url for p in public)


def private_ecosystems(root: str) -> set:
    """Ecosystems whose declared names must NOT be queried because the project is
    configured to install from a non-public registry (so names may be internal).

    Checks project-local config (``.npmrc`` ``registry=``; ``pip.conf`` / ``pip.ini``
    ``index-url``) and the environment (``npm_config_registry``, ``PIP_INDEX_URL``,
    ``PIP_EXTRA_INDEX_URL``). A custom registry means we cannot tell which names are
    public, so the whole ecosystem is skipped.
    """
    root = os.path.abspath(root)
    base = root if os.path.isdir(root) else os.path.dirname(root)
    private: set = set()

    # --- npm ---
    reg = os.environ.get("npm_config_registry", "")
    if reg and not _points_public(reg, _PUBLIC_NPM):
        private.add("npm")
    npmrc = os.path.join(base, ".npmrc")
    if os.path.isfile(npmrc):
        try:
            with open(npmrc, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    s = line.strip()
                    if s.startswith("registry=") and not _points_public(
                            s.split("=", 1)[1], _PUBLIC_NPM):
                        private.add("npm")
        except OSError:
            pass

    # --- PyPI ---
    # env: pip + uv index variables (current and legacy uv names). UV_INDEX /
    # UV_EXTRA_INDEX_URL are space-separated lists; UV_FIND_LINKS is comma-separated.
    for var in ("PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "UV_DEFAULT_INDEX",
                "UV_INDEX", "UV_INDEX_URL", "UV_EXTRA_INDEX_URL", "UV_FIND_LINKS"):
        val = os.environ.get(var, "")
        parts = val.replace(",", " ").split()
        if any(u and not _is_public_pypi_host(u) for u in parts):
            private.add("PyPI")
    for cfg in ("pip.conf", "pip.ini"):
        path = os.path.join(base, cfg)
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    s = line.strip().lower()
                    if (s.startswith("index-url") or s.startswith("extra-index-url")) \
                            and "=" in s and not _is_public_pypi_host(s.split("=", 1)[1]):
                        private.add("PyPI")
        except OSError:
            pass
    # any requirements file with a private index, any pyproject.toml configuring a
    # non-public uv/poetry/pdm index, or any uv.toml with a non-public index makes the
    # WHOLE ecosystem private (Composer-style, and matching the ecosystem-wide claim)
    # — not just that one file.
    if "PyPI" not in private:
        for path in iter_manifests(root):
            if not _REQ_RE.search(os.path.basename(path)):
                continue
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    if _requirements_private(fh.read()):
                        private.add("PyPI")
                        break
            except OSError:
                continue
    if "PyPI" not in private:
        for path in _iter_pyproject(root):
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    data = tomllib.loads(fh.read())
            except (OSError, tomllib.TOMLDecodeError, ValueError):
                continue
            if isinstance(data, dict) and _pyproject_private(data):
                private.add("PyPI")
                break
    if "PyPI" not in private:
        for path in _iter_named(root, "uv.toml"):      # uv.toml keys are top-level
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    data = tomllib.loads(fh.read())
            except (OSError, tomllib.TOMLDecodeError, ValueError):
                continue
            if isinstance(data, dict) and _uv_private(data):
                private.add("PyPI")
                break

    # --- Packagist ---
    # Composer honours `repositories` from any composer.json in the tree; if ANY
    # configures a non-Packagist source, declared PHP names may be internal, so the
    # whole ecosystem is skipped (not just that one file's names).
    for path in iter_manifests(root):
        if os.path.basename(path) != "composer.json":
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                data = json.loads(fh.read())
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and _composer_private(data):
            private.add("Packagist")
            break
    return private


# --------------------------------------------------------------------------- #
# Popular-name reference lists + one-edit distance
# --------------------------------------------------------------------------- #
_POPULAR: Dict[str, set] = {}


def _load_popular(ecosystem: str) -> set:
    if ecosystem in _POPULAR:
        return _POPULAR[ecosystem]
    fname = {"PyPI": "popular_pypi.txt", "npm": "popular_npm.txt",
             "Packagist": "popular_packagist.txt"}.get(ecosystem)
    names: set = set()
    if fname:
        try:
            with open(os.path.join(_DATA, fname), "r", encoding="utf-8") as fh:
                for line in fh:
                    s = line.strip()
                    if s and not s.startswith("#"):
                        names.add(s.lower())
        except OSError:
            pass
    _POPULAR[ecosystem] = names
    return names


def within_one_edit(a: str, b: str) -> bool:
    """True if *a* and *b* are one typo apart (Damerau-Levenshtein distance 1).

    Counts a single insertion, deletion, substitution, or adjacent transposition —
    the last because character swaps (``reqeusts`` vs ``requests``) are among the
    most common typos and are a classic typosquat, yet plain Levenshtein scores
    them as distance 2.
    """
    if a == b:
        return False
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        diff = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
        if len(diff) == 1:                       # one substitution
            return True
        if len(diff) == 2 and diff[1] == diff[0] + 1:   # adjacent transposition
            i, j = diff
            return a[i] == b[j] and a[j] == b[i]
        return False
    # lengths differ by one: the shorter must embed in the longer with one gap
    if la > lb:
        a, b = b, a                              # a is now the shorter
    i = j = 0
    skipped = False
    while i < len(a) and j < len(b):
        if a[i] == b[j]:
            i += 1
            j += 1
        elif skipped:
            return False
        else:
            skipped = True                       # consume the extra char in b
            j += 1
    return True


def nearest_popular(ecosystem: str, norm: str) -> Optional[str]:
    """A popular package name one edit from *norm* (and != norm), or None."""
    if len(norm) < _MIN_NAME_LEN:
        return None
    popular = _load_popular(ecosystem)
    if norm in popular:
        return None                              # it *is* the popular package
    for name in popular:
        if within_one_edit(norm, name):
            return name
    return None


# --------------------------------------------------------------------------- #
# Registry status (injectable; default talks to PyPI / npm)
# --------------------------------------------------------------------------- #
@dataclass
class RegistryStatus:
    state: str                                   # "exists" | "missing" | "unknown"
    first_release: Optional[datetime] = None     # UTC, for the recency heuristic
    detail: str = ""


def _parse_iso(ts: str) -> Optional[datetime]:
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _http_json(url: str, timeout: float) -> Tuple[str, Optional[dict], str]:
    """(state, body, detail). state is exists/missing/unknown. 404 -> missing;
    any other HTTP code, URL error or timeout -> unknown (never 'missing')."""
    req = urllib.request.Request(url, headers={"User-Agent": _UA}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return "exists", json.loads(resp.read().decode("utf-8")), ""
    except urllib.error.HTTPError as exc:        # subclass of URLError -> check first
        if exc.code == 404:
            return "missing", None, "404"
        return "unknown", None, f"HTTP {exc.code}"
    except (urllib.error.URLError, OSError, ValueError, TimeoutError) as exc:
        return "unknown", None, str(exc)


def registry_status(ecosystem: str, norm: str, *, timeout: float = 15.0,
                    pypi_base: str = PYPI_BASE, npm_base: str = NPM_BASE,
                    packagist_base: str = PACKAGIST_BASE,
                    ) -> RegistryStatus:
    """Live default fetch. Sends only the bare normalized name to the registry.

    The base URLs are parameters so tests can point at a local stand-in server.
    """
    if ecosystem == "PyPI":
        state, body, detail = _http_json(
            f"{pypi_base.rstrip('/')}/pypi/{norm}/json", timeout)
        first = None
        if state == "exists" and isinstance(body, dict):
            times = []
            for files in (body.get("releases") or {}).values():
                for f in files or []:
                    dt = _parse_iso(str(f.get("upload_time_iso_8601", "")))
                    if dt:
                        times.append(dt)
            first = min(times) if times else None
        return RegistryStatus(state, first, detail)
    if ecosystem == "npm":
        state, body, detail = _http_json(f"{npm_base.rstrip('/')}/{norm}", timeout)
        first = None
        if state == "exists" and isinstance(body, dict):
            first = _parse_iso(str((body.get("time") or {}).get("created", "")))
        return RegistryStatus(state, first, detail)
    if ecosystem == "Packagist":
        # Packagist metadata API v2: /p2/<vendor>/<package>.json -> 404 when absent.
        # first_release is the earliest version `time`, which is the tagged-release
        # date, not the Packagist registration date (the latter needs a second host,
        # packagist.org/packages/<name>.json, and a second request per package). A
        # typosquat forked from a real repo can therefore inherit old tags and evade
        # the recency filter; the 404 hallucination check does not depend on this.
        state, body, detail = _http_json(
            f"{packagist_base.rstrip('/')}/p2/{norm}.json", timeout)
        first = None
        if state == "exists" and isinstance(body, dict):
            times = []
            for versions in (body.get("packages") or {}).values():
                for v in versions or []:
                    dt = _parse_iso(str((v or {}).get("time", "")))
                    if dt:
                        times.append(dt)
            first = min(times) if times else None
        return RegistryStatus(state, first, detail)
    return RegistryStatus("unknown", None, f"unsupported ecosystem {ecosystem}")


# --------------------------------------------------------------------------- #
# Finding dicts (serialized to_dict shape + a 'slopsquat' detail block)
# --------------------------------------------------------------------------- #
def _finding(dep: Declared, vuln: str, message: str, extra: dict) -> dict:
    # code is a stable fingerprint input: ecosystem + normalized name only, with no
    # line number or date, so a baseline keyed on it does not churn.
    return {
        "vuln": vuln,
        "file": dep.file,
        "line": dep.line,
        "sink": f"{dep.name} ({dep.ecosystem})"[:80],
        "source": "dependency manifest",
        "framework": "",
        "code": f"{dep.ecosystem}:{dep.norm}",
        "message": message,
        "method": "",
        "param": "",
        "function": "",
        "rule": "A03-slopsquat",
        "how": message,
        "confidence": "possible",               # explicit -> survives recount
        "slopsquat": extra,
    }


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #
def scan_declared(root: str, *,
                  fetch: Optional[Callable[[str, str], RegistryStatus]] = None,
                  now: Optional[datetime] = None,
                  on_step: Optional[Callable[[Step], None]] = None,
                  ) -> Tuple[List[dict], dict]:
    """Check declared PyPI/npm dependencies under *root* for slopsquat signals.

    Returns ``(findings, report)``. ``fetch(ecosystem, norm) -> RegistryStatus`` and
    ``now`` are injected for offline, deterministic tests; the defaults talk to the
    real registries and use the real UTC clock. Never raises: a registry failure is
    recorded as *unknown* in the report, never reported as a missing package.
    """
    _raw_fetch = fetch or (lambda eco, norm: registry_status(eco, norm))
    _cache: Dict[Tuple[str, str], RegistryStatus] = {}

    def fetch(eco, norm):                            # memoize: a name repeated across
        key = (eco, norm)                            # manifests is queried only once
        if key not in _cache:
            _cache[key] = _raw_fetch(eco, norm)
        return _cache[key]

    now = now or datetime.now(timezone.utc)

    def step(text: str, **data):
        if on_step:
            on_step(Step(kind="slopsquat", text=text, data=data))

    declared = collect_declared(root)
    resolved = resolved_names(root)
    private = private_ecosystems(root)
    local = _local_names(root)                        # PyPI names that resolve locally
    manifests = sorted({d.file for d in declared})
    report: dict = {"manifests": manifests, "declared": len(declared),
                    "resolved": 0, "skipped": 0, "queried": 0, "missing": 0,
                    "suspicious": 0, "unknown": 0, "unknown_names": [],
                    "private_ecosystems": sorted(private)}
    if not declared:
        step("No declared PyPI/npm/Packagist dependencies found in any manifest.")
        return [], report
    if private:
        step(f"Skipping {', '.join(sorted(private))}: project is configured for a "
             f"private registry, so names are not queried.")

    findings: List[dict] = []
    for dep in declared:
        if dep.ecosystem in private:             # private registry -> never queried
            report["skipped"] += 1
            continue
        if dep.ecosystem == "PyPI" and dep.norm in local:
            report["skipped"] += 1               # resolves locally (self / workspace /
            continue                             # path / git / url) -> not a registry name
        if (dep.ecosystem, dep.norm) in resolved:
            report["resolved"] += 1              # pinned in a lockfile -> exists
            continue
        report["queried"] += 1
        status = fetch(dep.ecosystem, dep.norm)
        if status.state == "missing":
            report["missing"] += 1
            msg = (f"{dep.name} ({dep.ecosystem}) is declared in {dep.file} but does "
                   f"not exist on the public registry (404). A nonexistent dependency "
                   f"name is an open supply-chain slot — verify the name and remove or "
                   f"correct it before an attacker registers it (slopsquatting).")
            findings.append(_finding(dep, "hallucinated_dependency", msg,
                                     {"registry": "404", "ecosystem": dep.ecosystem,
                                      "package": dep.norm}))
            step(f"MISSING: {dep.name} ({dep.ecosystem}) -> 404 on registry.")
            continue
        if status.state == "unknown":
            report["unknown"] += 1
            report["unknown_names"].append(f"{dep.ecosystem}:{dep.norm}")
            continue
        # exists: typosquat heuristic
        neighbour = nearest_popular(dep.ecosystem, dep.norm)
        recent = (status.first_release is not None
                  and (now - status.first_release).days <= _RECENT_DAYS)
        if neighbour and recent:
            report["suspicious"] += 1
            age = (now - status.first_release).days
            msg = (f"{dep.name} ({dep.ecosystem}) is one character from the popular "
                   f"package '{neighbour}' and was first published {age} day(s) ago — "
                   f"the signature of a typosquat. Confirm this is the package you "
                   f"intended before trusting it.")
            findings.append(_finding(dep, "suspicious_dependency", msg,
                                     {"neighbour": neighbour, "ecosystem": dep.ecosystem,
                                      "package": dep.norm,
                                      "first_release": status.first_release.isoformat(),
                                      "age_days": age}))
            step(f"SUSPICIOUS: {dep.name} ~ '{neighbour}' ({dep.ecosystem}), "
                 f"first published {age}d ago.")

    step(f"Slopsquat: {report['missing']} missing, {report['suspicious']} suspicious "
         f"of {report['queried']} queried ({report['resolved']} already in a lockfile, "
         f"{report['unknown']} unknown).")
    return findings, report
