"""Import injection points from an OpenAPI / Swagger / Postman specification.

This feeds the **dynamic** scan: instead of ``--endpoints`` or source-based route
recovery, point SBVF at an ``openapi.json`` / Swagger 2 document or a Postman v2.1
collection and get back a list of :class:`~sbvf.external.ExternalEndpoint` to
confirm against a running app. That makes live confirmation work for any stack,
including ones where route recovery is unsupported (Laravel, Yii, ...).

Design notes:
  * **Pure + offline.** Parses an already-loaded JSON document; stdlib only (no
    pyyaml -- ``.yaml``/``.yml`` is rejected with a clear message). No network.
  * **The spec's host is ignored.** Only the request *path* is used, resolved
    against the ``--base`` the user gives; a spec that points at a production URL
    never becomes a remote scan (the ``allow_remote`` gate stays meaningful).
  * **Tight, type-driven class expansion.** A string parameter is probed for
    ``xss``/``sqli``; an integer for ``sqli``; redirect-looking names add
    ``open_redirect``; ``command_injection``/``ssti`` only on name hints or when
    ``all_classes`` is set. Identity/page classes (idor, rbac, missing_auth,
    clickjacking) are never emitted here -- they need context this import lacks.
  * **Not drivable -> skipped with a reason**, never silently dropped: JSON
    request bodies (the oracle only form-encodes), header/cookie params, booleans,
    and state-changing methods (PUT/PATCH/DELETE).

Returns ``(endpoints, skipped)`` -- the same shape as ``sbvf.sast.bridge``.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import List, Optional, Tuple

from .external import ExternalEndpoint
from .sast.bridge import DYNAMIC_VULNS

# Only these HTTP methods are driven; the rest are state-changing (idorscan's rule).
_DRIVABLE_METHODS = {"GET", "POST"}
# model-key vuln classes this importer is allowed to emit (identity/page classes
# such as idor/rbac/missing_auth/clickjacking need context a spec does not carry).
_IMPORTABLE = {"xss", "sqli", "open_redirect", "command_injection", "ssti"}

_REDIRECT_NAMES = re.compile(
    r"(?:^|[_-])(url|uri|redirect|redirect_uri|redirecturl|next|return|returnurl|"
    r"returnto|to|dest|destination|continue|callback|goto)$", re.I)
_CMD_NAMES = re.compile(
    r"(?:^|[_-])(cmd|command|exec|ping|host|hostname|ip|addr|address|domain)$", re.I)
_TEMPLATE_NAMES = re.compile(
    r"(?:^|[_-])(template|tpl|tmpl|view|render|preview|format)$", re.I)

# Must equal oracles.Oracle.PATH_SENTINEL; guarded by a test so drift is caught.
PATH_SENTINEL = "__SBVF__"


@dataclass
class _Param:
    name: str
    where: str          # "query" | "path" | "body" (form) -- injectable sites only
    typ: str = "string"
    required: bool = False
    sample: str = ""


# --------------------------------------------------------------------------- #
# public entry points
# --------------------------------------------------------------------------- #
def load_spec(path: str, all_classes: bool = False
              ) -> Tuple[List[ExternalEndpoint], List[dict]]:
    """Load *path* (OpenAPI/Swagger/Postman JSON) and return (endpoints, skipped).

    Raises ``ValueError`` for YAML (unsupported -- stdlib only) or an
    unrecognised document shape, and the underlying error for bad JSON."""
    ext = os.path.splitext(path)[1].lower()
    if ext in (".yaml", ".yml"):
        raise ValueError(
            f"{path}: YAML specs are not supported (SBVF core is dependency-free). "
            "Convert it to JSON first, e.g. `python -c \"import sys,yaml,json; "
            "json.dump(yaml.safe_load(open(sys.argv[1])), sys.stdout)\" spec.yaml > spec.json`.")
    with open(path, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    return load_doc(doc, all_classes)


def load_doc(doc: dict, all_classes: bool = False
             ) -> Tuple[List[ExternalEndpoint], List[dict]]:
    """Dispatch an already-parsed document by shape."""
    if not isinstance(doc, dict):
        raise ValueError("specification must be a JSON object")
    if "openapi" in doc or "swagger" in doc:
        return load_openapi(doc, all_classes)
    if "info" in doc and "item" in doc:
        return load_postman(doc, all_classes)
    raise ValueError(
        "unrecognised spec: expected an OpenAPI ('openapi'/'swagger' key) or "
        "Postman collection ('info'+'item') document")


# --------------------------------------------------------------------------- #
# class expansion
# --------------------------------------------------------------------------- #
def candidate_classes(name: str, typ: str, all_classes: bool = False) -> List[str]:
    """The dynamic vuln classes to probe for a parameter, by type and name.

    Kept intentionally tight: a spec says nothing about which class is *actually*
    vulnerable, so blindly probing every class on every param explodes the request
    budget and invites false positives. Only classes in :data:`DYNAMIC_VULNS` and
    in the importable allow-list survive."""
    name = name or ""
    typ = (typ or "string").lower()
    numeric = typ in ("integer", "number")
    out: List[str] = ["sqli"] if numeric else ["xss", "sqli"]
    if _REDIRECT_NAMES.search(name):
        out.append("open_redirect")
    if all_classes or _CMD_NAMES.search(name):
        out.append("command_injection")
    if all_classes or _TEMPLATE_NAMES.search(name):
        out.append("ssti")
    seen, result = set(), []
    for c in out:
        if c in _IMPORTABLE and c in DYNAMIC_VULNS and c not in seen:
            seen.add(c)
            result.append(c)
    return result


# --------------------------------------------------------------------------- #
# shared endpoint assembly
# --------------------------------------------------------------------------- #
def _typed_sample(typ: str) -> str:
    return {"integer": "1", "number": "1", "boolean": "true"}.get((typ or "").lower(), "test")


def _param_sample(p: _Param) -> str:
    return p.sample or _typed_sample(p.typ)


def _emit(path: str, http_method: str, params: List[_Param],
          endpoints: List[ExternalEndpoint], skipped: List[dict],
          *, source: str, all_classes: bool, seen: set) -> None:
    """Turn one operation's injectable params into ExternalEndpoints.

    ``params`` holds only injectable sites (query/path/form); the caller has
    already routed header/cookie/body-JSON params to *skipped*."""
    http_method = (http_method or "GET").upper()
    if http_method not in _DRIVABLE_METHODS:
        for p in params:
            skipped.append({"path": path, "param": p.name, "method": http_method,
                            "reason": f"{http_method} is state-changing; not driven"})
        return

    path_params = [p for p in params if p.where == "path"]

    for p in params:
        if p.typ and p.typ.lower() == "boolean":
            skipped.append({"path": path, "param": p.name, "method": http_method,
                            "reason": "boolean parameter not meaningfully injectable"})
            continue
        # A query parameter can only be injected as a GET query string: the oracle
        # sends a POST as a form body, so it cannot carry a query-string payload on
        # a non-GET route. Rather than silently downgrade POST->GET (a 405 would read
        # as "not vulnerable"), skip it with a reason.
        if p.where == "query" and http_method != "GET":
            skipped.append({"path": path, "param": p.name, "method": http_method,
                            "reason": "query parameter on a non-GET route not drivable "
                                      "(oracle cannot POST a query string)"})
            continue

        classes = candidate_classes(p.name, p.typ, all_classes)
        if not classes:
            skipped.append({"path": path, "param": p.name, "method": http_method,
                            "reason": f"no importable class for type '{p.typ}'"})
            continue

        # Injection site and the concrete method the oracle can drive.
        if p.where == "path":
            where = "path"
            em_method = "GET" if http_method == "GET" else "POST"
            path_template = _fill_path(path, inject=p.name, path_params=path_params)
            req_path = path
        elif p.where == "body":
            where, em_method, path_template = "body", "POST", None
            req_path = _fill_path(path, inject=None, path_params=path_params)
        else:  # query on a GET route
            where, em_method, path_template = "query", "GET", None
            req_path = _fill_path(path, inject=None, path_params=path_params)

        # Required siblings become fixed `extra` so probes clear validators instead
        # of measuring a 400. (Path params are baked into the path/template above.)
        extra = {q.name: _param_sample(q)
                 for q in params
                 if q is not p and q.where in ("query", "body") and q.required}
        extra = extra or None

        for vuln in classes:
            key = (req_path, path_template, p.name, vuln, where, em_method)
            if key in seen:
                continue
            seen.add(key)
            endpoints.append(ExternalEndpoint(
                path=req_path, param=p.name, vuln=vuln, label="spec",
                note=f"{vuln} at {http_method} {path} (param '{p.name}', from {source})",
                extra=dict(extra) if extra else None,
                method=em_method, where=where, path_template=path_template))


def _fill_path(path: str, inject: Optional[str], path_params: List[_Param]) -> str:
    """Resolve ``{braces}`` in *path*: the injected param becomes the sentinel,
    every other path param its sample value. Returns the concrete path (when
    ``inject`` is None) or the path_template (when a path param is injected)."""
    def sub(m):
        name = m.group(1)
        if name == inject:
            return PATH_SENTINEL
        sample = next((_param_sample(pp) for pp in path_params if pp.name == name), "1")
        return sample
    return re.sub(r"\{([^}]+)\}", sub, path)


# --------------------------------------------------------------------------- #
# OpenAPI 3 / Swagger 2
# --------------------------------------------------------------------------- #
class _Resolver:
    """Resolves local ``$ref`` (``#/...``) with a cycle guard; refuses remote refs."""

    def __init__(self, doc: dict):
        self.doc = doc

    def resolve(self, node, _seen: Optional[frozenset] = None):
        _seen = _seen or frozenset()
        if isinstance(node, dict) and "$ref" in node:
            ref = node["$ref"]
            if not isinstance(ref, str) or not ref.startswith("#/"):
                raise ValueError(f"remote or non-local $ref not supported: {ref!r}")
            if ref in _seen:
                return {}  # cycle -> stop
            target = self.doc
            for part in ref[2:].split("/"):
                part = part.replace("~1", "/").replace("~0", "~")
                if not isinstance(target, dict) or part not in target:
                    return {}
                target = target[part]
            return self.resolve(target, _seen | {ref})
        return node


def _schema_type(schema: dict, resolver: _Resolver) -> str:
    schema = resolver.resolve(schema or {})
    t = schema.get("type")
    if isinstance(t, list):
        t = next((x for x in t if x != "null"), "string")
    return t or "string"


def _schema_sample(schema: dict, resolver: _Resolver) -> str:
    schema = resolver.resolve(schema or {})
    for k in ("example", "default"):
        if k in schema and schema[k] is not None:
            return str(schema[k])
    enum = schema.get("enum")
    if isinstance(enum, list) and enum:
        return str(enum[0])
    return ""


def load_openapi(doc: dict, all_classes: bool = False
                 ) -> Tuple[List[ExternalEndpoint], List[dict]]:
    resolver = _Resolver(doc)
    base = _openapi_base_path(doc)
    endpoints: List[ExternalEndpoint] = []
    skipped: List[dict] = []
    seen: set = set()

    paths = doc.get("paths") or {}
    if not isinstance(paths, dict):
        return endpoints, skipped

    for raw_path, item in paths.items():
        item = resolver.resolve(item or {})
        if not isinstance(item, dict):
            continue
        shared = item.get("parameters") or []
        for method, op in item.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete"):
                continue
            op = resolver.resolve(op or {})
            if not isinstance(op, dict):
                continue
            full_path = _join(base, raw_path)
            params, local_skip = _openapi_params(
                op, shared, resolver, full_path, method.upper())
            skipped.extend(local_skip)
            _emit(full_path, method.upper(), params, endpoints, skipped,
                  source="openapi", all_classes=all_classes, seen=seen)
    return endpoints, skipped


def _openapi_params(op: dict, shared: list, resolver: _Resolver,
                    full_path: str, http_method: str) -> Tuple[List[_Param], List[dict]]:
    """Merge path-item + operation parameters (operation wins per (name, in)),
    add request-body params, and route non-injectable sites to skipped."""
    merged = {}
    for raw in list(shared) + list(op.get("parameters") or []):
        raw = resolver.resolve(raw or {})
        if not isinstance(raw, dict) or "name" not in raw:
            continue
        merged[(raw["name"], raw.get("in", "query"))] = raw

    params: List[_Param] = []
    skipped: List[dict] = []
    for (name, loc), raw in merged.items():
        loc = (loc or "query").lower()
        if loc in ("header", "cookie"):
            skipped.append({"path": full_path, "param": name, "method": http_method,
                            "reason": f"{loc} parameter not injectable by the HTTP oracle"})
            continue
        if loc == "body":  # Swagger 2 whole-body param (JSON) -> not drivable
            skipped.append({"path": full_path, "param": name, "method": http_method,
                            "reason": "JSON request body not yet drivable (oracle form-encodes)"})
            continue
        schema = raw.get("schema", raw)  # Swagger 2 keeps type on the param itself
        where = "path" if loc == "path" else ("body" if loc == "formdata" else "query")
        params.append(_Param(name=name, where=where,
                             typ=_schema_type(schema, resolver),
                             required=bool(raw.get("required", loc == "path")),
                             sample=_schema_sample(schema, resolver)))

    # OpenAPI 3 requestBody
    body = resolver.resolve(op.get("requestBody") or {})
    if isinstance(body, dict) and body.get("content"):
        content = body["content"]
        form = content.get("application/x-www-form-urlencoded")
        if form:
            schema = resolver.resolve(form.get("schema") or {})
            required = set(schema.get("required") or [])
            for pname, pschema in (schema.get("properties") or {}).items():
                params.append(_Param(name=pname, where="body",
                                     typ=_schema_type(pschema, resolver),
                                     required=pname in required,
                                     sample=_schema_sample(pschema, resolver)))
        else:  # json / multipart / other -> not drivable
            kinds = ", ".join(sorted(content)) or "unknown"
            skipped.append({"path": full_path, "param": "(request body)",
                            "method": http_method,
                            "reason": f"request body ({kinds}) not yet drivable "
                                      "(oracle form-encodes)"})
    return params, skipped


def _openapi_base_path(doc: dict) -> str:
    if "swagger" in doc:  # 2.0
        return (doc.get("basePath") or "").rstrip("/")
    servers = doc.get("servers") or []
    if servers and isinstance(servers, list) and isinstance(servers[0], dict):
        url = servers[0].get("url", "")
        # Substitute server variables ({basePath} -> its default) so the path is
        # concrete rather than a template.
        for name, spec in (servers[0].get("variables") or {}).items():
            if isinstance(spec, dict) and spec.get("default") is not None:
                url = url.replace("{" + name + "}", str(spec["default"]))
        # host is deliberately ignored -- keep only the path component
        m = re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://[^/]+(/.*)?$", url)
        path = (m.group(1) if m else url) or ""
        return path.rstrip("/")
    return ""


# --------------------------------------------------------------------------- #
# Postman v2.1
# --------------------------------------------------------------------------- #
def load_postman(doc: dict, all_classes: bool = False
                 ) -> Tuple[List[ExternalEndpoint], List[dict]]:
    endpoints: List[ExternalEndpoint] = []
    skipped: List[dict] = []
    seen: set = set()
    variables = _postman_vars(doc.get("variable") or [])

    def walk(items):
        for it in items or []:
            if not isinstance(it, dict):
                continue
            if "item" in it:                 # folder -> recurse
                walk(it["item"])
                continue
            req = it.get("request")
            if not isinstance(req, dict):
                continue
            _postman_request(req, variables, endpoints, skipped, seen, all_classes)

    walk(doc.get("item") or [])
    return endpoints, skipped


def _postman_vars(var_list) -> dict:
    out = {}
    for v in var_list or []:
        if isinstance(v, dict) and "key" in v:
            out[v["key"]] = str(v.get("value", ""))
    return out


def _subst_vars(text: str, variables: dict) -> str:
    return re.sub(r"\{\{(\w+)\}\}", lambda m: variables.get(m.group(1), m.group(0)), text or "")


def _postman_request(req: dict, variables: dict, endpoints, skipped, seen,
                     all_classes: bool = False) -> None:
    method = (req.get("method") or "GET").upper()
    url = req.get("url")
    path, query_names, path_vars = _postman_url(url, variables)
    if path is None:
        return
    if "{{" in path:  # an unresolved {{var}} would corrupt the path -> don't guess
        skipped.append({"path": path, "param": "(url)", "method": method,
                        "reason": "unresolved Postman variable in URL "
                                  "(define it in the collection's variable[])"})
        return

    params: List[_Param] = []
    for qn in query_names:
        params.append(_Param(name=qn, where="query", typ="string", required=False))
    # Postman path variables: ``:id`` segments; url.variable[] supplies their values.
    for seg in re.findall(r":(\w+)", path):
        params.append(_Param(name=seg, where="path", typ="string", required=True,
                             sample=path_vars.get(seg, "")))
    path = re.sub(r":(\w+)", r"{\1}", path)  # normalise :id -> {id} for _fill_path

    body = req.get("body") or {}
    mode = body.get("mode")
    if mode == "urlencoded":
        for kv in body.get("urlencoded") or []:
            if isinstance(kv, dict) and kv.get("key"):
                params.append(_Param(name=kv["key"], where="body", typ="string",
                                     required=True, sample=str(kv.get("value", ""))))
    elif mode == "formdata":
        for kv in body.get("formdata") or []:
            if isinstance(kv, dict) and kv.get("key") and kv.get("type", "text") == "text":
                params.append(_Param(name=kv["key"], where="body", typ="string",
                                     required=True, sample=str(kv.get("value", ""))))
    elif mode in ("raw", "graphql", "file"):
        skipped.append({"path": path, "param": "(request body)", "method": method,
                        "reason": f"{mode} request body not yet drivable (oracle form-encodes)"})

    _emit(path, method, params, endpoints, skipped,
          source="postman", all_classes=all_classes, seen=seen)


def _postman_url(url, variables: dict) -> Tuple[Optional[str], List[str], dict]:
    """Return (path, query_param_names, path_var_values). The host is discarded.

    ``path_var_values`` comes from Postman's ``url.variable[]`` (the values it binds
    to ``:id``-style segments) so a probe hits ``/users/42``, not ``/users/test``."""
    path_vars = {}
    if isinstance(url, str):
        raw = _subst_vars(url, variables)
        path, names = _path_from_raw(raw)
        return path, names, path_vars
    if not isinstance(url, dict):
        return None, [], path_vars
    for v in url.get("variable") or []:
        if isinstance(v, dict) and v.get("key") and v.get("value") not in (None, ""):
            path_vars[v["key"]] = str(v["value"])
    # Prefer the structured form.
    segs = url.get("path")
    if isinstance(segs, list):
        parts = [_subst_vars(str(s), variables) for s in segs]
        path = "/" + "/".join(p.strip("/") for p in parts if p != "")
    else:
        raw = _subst_vars(url.get("raw", ""), variables)
        path, _ = _path_from_raw(raw)
        if path is None:
            return None, [], path_vars
    names = []
    for q in url.get("query") or []:
        if isinstance(q, dict) and q.get("key") and not q.get("disabled"):
            names.append(q["key"])
    return path or "/", names, path_vars


def _path_from_raw(raw: str) -> Tuple[Optional[str], List[str]]:
    raw = (raw or "").strip()
    if not raw:
        return None, []
    # Strip a leading scheme://host (host ignored); keep path + query.
    m = re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://[^/]+(/[^\s]*)?$", raw)
    if m:
        rest = m.group(1) or "/"
    elif raw.startswith("{{"):
        # Host kept in a Postman variable, e.g. "{{baseUrl}}/users/1": drop the
        # leading {{var}} token (whatever precedes the first '/').
        slash = raw.find("/")
        rest = raw[slash:] if slash != -1 else "/"
    else:
        rest = raw
    path, _, qs = rest.partition("?")
    names = [kv.split("=", 1)[0] for kv in qs.split("&") if kv and not kv.startswith("=")]
    return (path or "/"), names


def _join(base: str, path: str) -> str:
    base = (base or "").rstrip("/")
    if not path.startswith("/"):
        path = "/" + path
    return (base + path) or "/"
