/* Provenra live demo — controller.
 *
 * Loads the curated samples, drives the Pyodide worker, and renders findings.
 * SECURITY: findings echo the user's own code back, so every value from the
 * scanner is inserted with textContent / createTextNode — never innerHTML.
 */
(function () {
  "use strict";

  var root = document.getElementById("try");
  if (!root) return;

  var codeEl = document.getElementById("demoCode");
  var fileEl = document.getElementById("demoFile");
  var runBtn = document.getElementById("demoRun");
  var statusEl = document.getElementById("demoStatus");
  var progressEl = document.getElementById("demoProgress");
  var findingsEl = document.getElementById("demoFindings");
  var emptyEl = document.getElementById("demoEmpty");
  var langWrap = document.querySelector(".demoLangWrap");
  var langSel = document.getElementById("demoLang");
  var tabs = Array.prototype.slice.call(root.querySelectorAll(".sampleTab"));

  var SAMPLES = {
    py: { file: "sample.py", ext: "py" },
    js: { file: "sample.js", ext: "js" },
    php: { file: "sample.php", ext: "php" }
  };
  var EXT_NAME = { py: "snippet.py", js: "snippet.js", ts: "snippet.ts", php: "snippet.php" };
  var reduceMotion = matchMedia("(prefers-reduced-motion: reduce)").matches;

  var worker = null;
  var ready = false;
  var scanning = false;
  var used = false;          // one scan per visit (soft)
  var proofData = null;      // recorded prove.json
  var current = "py";

  try { used = sessionStorage.getItem("provenra-demo-used") === "1"; } catch (e) {}

  // ---- samples -----------------------------------------------------------
  function setStatus(t) { statusEl.textContent = t; }

  function loadSample(key) {
    current = key;
    tabs.forEach(function (t) {
      var on = t.dataset.sample === key;
      t.classList.toggle("active", on);
      t.setAttribute("aria-selected", on ? "true" : "false");
    });
    if (key === "paste") {
      langWrap.hidden = false;
      fileEl.textContent = EXT_NAME[langSel.value] || "snippet.py";
      codeEl.value = "";
      codeEl.focus();
      return;
    }
    langWrap.hidden = true;
    var s = SAMPLES[key];
    fileEl.textContent = s.file;
    codeEl.value = "// loading…";
    fetch("demo-samples/" + s.file).then(function (r) { return r.text(); })
      .then(function (txt) { if (current === key) codeEl.value = txt.replace(/\s+$/, "") + "\n"; })
      .catch(function () { if (current === key) codeEl.value = ""; });
  }

  tabs.forEach(function (t) {
    t.addEventListener("click", function () { loadSample(t.dataset.sample); });
  });
  if (langSel) langSel.addEventListener("change", function () {
    fileEl.textContent = EXT_NAME[langSel.value] || "snippet.txt";
  });

  function currentExt() {
    if (current === "paste") return langSel.value || "py";
    return SAMPLES[current].ext;
  }

  // ---- worker ------------------------------------------------------------
  function ensureWorker() {
    if (worker) return;
    worker = new Worker("js/demo-worker.js");
    worker.onmessage = function (e) {
      var m = e.data || {};
      if (m.type === "status") { setStatus(m.msg); }
      else if (m.type === "ready") { ready = true; doScan(); }
      else if (m.type === "result") { onResult(m.data); }
      else if (m.type === "error") { onError(m.message); }
    };
    worker.onerror = function (ev) { onError(ev.message || "worker failed to load"); };
  }

  function startRun() {
    if (scanning) return;
    if (used) { setStatus("One scan per visit — reload to run again."); return; }
    var code = codeEl.value.trim();
    if (!code) { setStatus("Nothing to scan — add some code."); return; }
    scanning = true;
    runBtn.disabled = true;
    emptyEl.hidden = true;
    findingsEl.textContent = "";
    progressEl.hidden = false;
    setStatus("Starting the engine…");
    ensureWorker();
    if (ready) { doScan(); }
    else {
      worker.postMessage({
        type: "init",
        pyodideURL: new URL("vendor/pyodide/", document.baseURI).href,
        zipURL: new URL("demo/sbvf.zip", document.baseURI).href
      });
    }
  }

  function doScan() {
    worker.postMessage({ type: "scan", code: codeEl.value, ext: currentExt() });
  }

  function onError(message) {
    scanning = false;
    runBtn.disabled = false;
    progressEl.hidden = true;
    setStatus("Error: " + message);
  }

  function onResult(data) {
    scanning = false;
    used = true;
    try { sessionStorage.setItem("provenra-demo-used", "1"); } catch (e) {}
    progressEl.hidden = true;
    runBtn.disabled = true;
    runBtn.textContent = "Scan complete";
    var n = data.findings.length;
    setStatus(n === 0
      ? "Clean — no tainted paths found."
      : n + (n === 1 ? " finding" : " findings") + " in " + data.files_scanned + " file.");
    render(data.findings);
  }

  // ---- rendering (XSS-safe: textContent only) ----------------------------
  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }

  function badge(text, cls) { return el("span", "demoBadge " + cls, text); }

  function render(findings) {
    findingsEl.textContent = "";
    if (!findings.length) {
      var ok = el("li", "demoClean");
      ok.appendChild(el("b", null, "No vulnerabilities found."));
      ok.appendChild(el("span", null, " The engine traced the inputs and none reached a dangerous sink."));
      findingsEl.appendChild(ok);
      return;
    }
    findings.forEach(function (f) {
      var li = el("li", "demoFinding sev-" + (f.severity || "medium"));

      var head = el("div", "demoFHead");
      head.appendChild(el("span", "demoFTitle", f.title || f.vuln));
      head.appendChild(badge((f.severity || "medium").toUpperCase(), "sev-" + (f.severity || "medium")));
      head.appendChild(badge((f.confidence || "possible").toUpperCase(), "conf-" + (f.confidence || "possible")));
      if (f.cwe) head.appendChild(el("span", "demoCwe", f.cwe));
      li.appendChild(head);

      var flow = el("div", "demoFlow");
      flow.appendChild(el("code", "demoLoc", f.file + ":" + f.line));
      var taint = el("div", "demoTaint");
      taint.appendChild(el("span", "tSrc", f.source || "input"));
      taint.appendChild(el("span", "tArrow", "→"));
      taint.appendChild(el("span", "tSink", f.sink || "sink"));
      flow.appendChild(taint);
      li.appendChild(flow);

      if (f.code) {
        var pre = el("pre", "demoCodeLine");
        pre.appendChild(el("code", null, f.code.trim()));
        li.appendChild(pre);
      }
      if (f.message) li.appendChild(el("p", "demoMsg", f.message));
      if (f.impact) {
        var imp = el("p", "demoImpact");
        imp.appendChild(el("b", null, "Impact. "));
        imp.appendChild(document.createTextNode(f.impact));
        li.appendChild(imp);
      }

      // Dynamic "prove" — only for classes we have a real recorded exploit for.
      var proof = proofFor(f.vuln);
      if (proof) li.appendChild(proveBlock(proof, f));

      findingsEl.appendChild(li);
    });
  }

  function proofFor(vuln) {
    if (!proofData) return null;
    var p = proofData[vuln];
    return (p && p.confirmed) ? p : null;
  }

  function proveBlock(proof, finding) {
    var wrap = el("div", "demoProve");
    var btn = el("button", "demoProveBtn", "▶  Watch SBVF prove it");
    btn.type = "button";
    var panel = el("div", "demoProvePanel");
    panel.hidden = true;
    btn.addEventListener("click", function () {
      if (!panel.hidden) { panel.hidden = true; btn.textContent = "▶  Watch SBVF prove it"; return; }
      panel.hidden = false;
      btn.textContent = "▾  Hide the proof";
      playProof(panel, proof);
    });
    wrap.appendChild(btn);
    wrap.appendChild(panel);
    return wrap;
  }

  function playProof(panel, proof) {
    panel.textContent = "";
    var note = el("p", "demoProveNote",
      "Recorded from a real search-based run against the SBVF testbed — the dynamic phase the browser can't run on your pasted code. Payload, HTTP status and evidence are the actual values SBVF produced.");
    panel.appendChild(note);

    var steps = [
      { k: "search", t: "Search (" + proof.algorithm + ") evolves candidate payloads against the live endpoint " + proof.endpoint + " …" },
      { k: "hit", t: "Winning payload:  " + proof.payload },
      { k: "send", t: proof.proof.curl },
      { k: "resp", t: "HTTP " + proof.proof.status + "  ·  baseline " + proof.proof.baseline + "  →  " + proof.proof.length + " bytes" },
      { k: "why", t: proof.proof.why },
      { k: "evid", t: proof.proof.evidence },
      { k: "verdict", t: "EXPLOITED — confirmed in " + proof.proof.elapsed_ms + " ms" }
    ];
    var list = el("div", "demoProveSteps");
    panel.appendChild(list);
    var i = 0;
    function next() {
      if (i >= steps.length) return;
      var s = steps[i++];
      var row = el("div", "demoProveStep pk-" + s.k);
      if (s.k === "send" || s.k === "evid") {
        var pre = el("pre", "demoProveCode");
        pre.appendChild(el("code", null, s.t));
        row.appendChild(pre);
      } else {
        row.appendChild(el("span", null, s.t));
      }
      list.appendChild(row);
      requestAnimationFrame(function () { row.classList.add("in"); });
      if (!reduceMotion) setTimeout(next, s.k === "verdict" ? 0 : 520);
      else next();
    }
    next();
  }

  // ---- init --------------------------------------------------------------
  runBtn.addEventListener("click", startRun);
  loadSample("py");
  fetch("demo/prove.json").then(function (r) { return r.json(); })
    .then(function (d) { proofData = d; }).catch(function () {});
  if (used) setStatus("One scan per visit — reload to run again.");
})();
