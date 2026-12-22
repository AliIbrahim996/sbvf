/* Provenra live demo — Pyodide worker.
 *
 * Runs the real stdlib-only static scanner (sbvf.sast.scan_path) in a Web Worker
 * so the page stays responsive while the ~6 MB WebAssembly runtime loads. Both
 * the runtime and the engine zip are fetched from our own origin (see
 * scripts/build-site.sh) — never a CDN.
 */
"use strict";

let pyodide = null;

function post(type, extra) {
  self.postMessage(Object.assign({ type: type }, extra || {}));
}

self.onmessage = async (e) => {
  const msg = e.data || {};
  try {
    if (msg.type === "init") {
      if (!pyodide) {
        post("status", { msg: "Loading WebAssembly runtime…" });
        importScripts(msg.pyodideURL + "pyodide.js");
        pyodide = await loadPyodide({ indexURL: msg.pyodideURL });

        post("status", { msg: "Loading the scanner…" });
        const resp = await fetch(msg.zipURL);
        if (!resp.ok) throw new Error("could not load the engine (" + resp.status + ")");
        pyodide.FS.writeFile("/sbvf.zip", new Uint8Array(await resp.arrayBuffer()));

        pyodide.runPython(`
import os, sys, zipfile
# PHP has no tree-sitter wheel in Pyodide; the lexer path is the one that runs.
os.environ["SBVF_PHP_PARSER"] = "lexer"
zipfile.ZipFile("/sbvf.zip").extractall("/pkg")
if "/pkg" not in sys.path:
    sys.path.insert(0, "/pkg")
import sbvf.sast  # warm the import so the first scan is fast
`);
      }
      post("ready");
      return;
    }

    if (msg.type === "scan") {
      if (!pyodide) throw new Error("engine not initialised");
      post("status", { msg: "Scanning…" });
      pyodide.globals.set("DEMO_CODE", msg.code);
      pyodide.globals.set("DEMO_EXT", msg.ext);
      const out = pyodide.runPython(`
import json, os, shutil
_d = "/scan"
shutil.rmtree(_d, ignore_errors=True)
os.makedirs(_d, exist_ok=True)
with open(os.path.join(_d, "app." + DEMO_EXT), "w", encoding="utf-8") as _fh:
    _fh.write(DEMO_CODE)
from sbvf.sast import scan_path
_res = scan_path(_d)
for _f in _res["findings"]:
    _f["file"] = os.path.basename(_f["file"])   # hide the sandbox path
json.dumps({
    "findings": _res["findings"],
    "counts": _res["counts"],
    "files_scanned": _res["files_scanned"],
    "frameworks": _res["frameworks"],
})
`);
      post("result", { data: JSON.parse(out) });
      return;
    }
  } catch (err) {
    post("error", { message: String((err && err.message) || err) });
  }
};
