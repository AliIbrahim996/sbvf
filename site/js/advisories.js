/* Provenra public advisory board.
 *
 * Loads a deploy-time snapshot (data/advisories.json) from our OWN origin — the
 * page never calls an external host at runtime. Advisory text comes from the
 * GitHub Advisory Database, so it is treated as untrusted: every value is written
 * with textContent / created nodes, never innerHTML. */
(function () {
  "use strict";

  var listEl = document.getElementById("advList");
  var metaEl = document.getElementById("advMeta");
  var searchEl = document.getElementById("advSearch");
  var ecoEl = document.getElementById("advEco");
  var sevEl = document.getElementById("advSev");

  var state = { eco: "all", sev: "all", q: "" };
  var all = [];
  var docMeta = {};

  // Default order: most severe first (critical before high), then newest first
  // within each — so the newest critical advisories sit at the very top.
  // Friendly names for the ecosystem codes (the raw code is the OSV ecosystem
  // and the filter value; most people don't know "Packagist" means PHP).
  var ECO_LABEL = { PyPI: "Python", npm: "JavaScript", Packagist: "PHP", Maven: "Java" };
  var ECO_FULL = { PyPI: "Python (PyPI)", npm: "JavaScript (npm)",
                   Packagist: "PHP (Composer)", Maven: "Java (Maven)" };
  function ecoLabel(e) { return ECO_LABEL[e] || e; }

  var SEV_RANK = { critical: 0, high: 1 };
  function bySeverityThenNewest(a, b) {
    var sa = SEV_RANK[a.severity], sb = SEV_RANK[b.severity];
    if (sa == null) sa = 2;
    if (sb == null) sb = 2;
    if (sa !== sb) return sa - sb;
    return String(b.published || "").localeCompare(String(a.published || ""));
  }

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }

  function fmtDate(iso) {
    if (!iso) return "";
    var d = new Date(iso);
    return isNaN(d) ? String(iso).slice(0, 10) : d.toISOString().slice(0, 10);
  }

  function matches(a) {
    if (state.eco !== "all" && a.ecosystem !== state.eco) return false;
    if (state.sev !== "all" && a.severity !== state.sev) return false;
    if (state.q) {
      var hay = (a.package + " " + (a.ghsa || "") + " " + (a.cve || "") + " " +
                 (a.summary || "")).toLowerCase();
      if (hay.indexOf(state.q) === -1) return false;
    }
    return true;
  }

  function card(a) {
    var c = el("article", "advCard sev-" + (a.severity === "critical" ? "critical" : "high"));

    c.appendChild(el("span", "advSev", a.severity === "critical" ? "Critical" : "High"));

    var top = el("div", "advTop");
    top.appendChild(el("span", "advPkg", a.package));
    top.appendChild(el("span", "advEco", ecoLabel(a.ecosystem)));
    c.appendChild(top);

    if (a.summary) {
      // The summary is the big tap target: when there's a GHSA id it links to
      // the advisory so the whole line navigates, not just the id below.
      if (a.ghsa) {
        var sLink = el("a", "advSummary", a.summary);
        sLink.href = "https://github.com/advisories/" + encodeURIComponent(a.ghsa);
        sLink.target = "_blank";
        sLink.rel = "noopener noreferrer";
        c.appendChild(sLink);
      } else {
        c.appendChild(el("p", "advSummary", a.summary));
      }
    }

    var ids = el("div", "advIds");
    if (a.ghsa) {
      var link = el("a", null, a.ghsa);
      link.href = "https://github.com/advisories/" + encodeURIComponent(a.ghsa);
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      ids.appendChild(link);
    }
    if (a.cve && a.cve !== a.ghsa) ids.appendChild(el("span", "cve", a.cve));
    c.appendChild(ids);

    var side = el("div", "advSide");
    if (a.fixed && a.fixed.length) {
      side.appendChild(el("span", "advFix", "Fixed in " + a.fixed.join(", ")));
    } else {
      side.appendChild(el("span", "advFix none", "No fix published"));
    }
    if (a.published) side.appendChild(el("span", "advDate", fmtDate(a.published)));
    c.appendChild(side);

    return c;
  }

  function writeMeta(rows) {
    var withFix = rows.filter(function (a) { return a.fixed && a.fixed.length; }).length;
    var ecos = (docMeta.ecosystems || []).map(function (e) {
      return ECO_FULL[e] || e;
    }).join(", ");
    metaEl.textContent = "";
    metaEl.appendChild(document.createTextNode(
      "Showing " + rows.length + " of " + all.length +
      " recent high/critical advisories" + (ecos ? " across " + ecos : "") +
      " · " + withFix + " shown with a published fix · "));
    metaEl.appendChild(el("b", null, docMeta.source || "GitHub Advisory Database"));
    metaEl.appendChild(document.createTextNode(
      docMeta.generated ? " snapshot " + fmtDate(docMeta.generated) +
        " (refreshed on each deploy)." : "."));
  }

  function render() {
    var rows = all.filter(matches);
    writeMeta(rows);
    listEl.textContent = "";
    if (!rows.length) {
      var empty = el("div", "advEmpty",
        all.length ? "No advisories match these filters."
                   : "No advisory data is available in this build.");
      listEl.appendChild(empty);
      return;
    }
    var frag = document.createDocumentFragment();
    rows.forEach(function (a) { frag.appendChild(card(a)); });
    listEl.appendChild(frag);
  }

  function groupHandler(container, key) {
    container.addEventListener("click", function (e) {
      var btn = e.target.closest(".advChip");
      if (!btn || !container.contains(btn)) return;
      state[key] = btn.getAttribute(key === "eco" ? "data-eco" : "data-sev");
      container.querySelectorAll(".advChip").forEach(function (b) {
        b.setAttribute("aria-pressed", String(b === btn));
      });
      render();
    });
  }

  function init(doc) {
    all = (doc.advisories || []).slice().sort(bySeverityThenNewest);
    docMeta = { ecosystems: doc.ecosystems, generated: doc.generated, source: doc.source };
    render();
    groupHandler(ecoEl, "eco");
    groupHandler(sevEl, "sev");
    searchEl.addEventListener("input", function () {
      state.q = searchEl.value.trim().toLowerCase();
      render();
    });
  }

  fetch("data/advisories.json", { cache: "no-cache" })
    .then(function (r) { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); })
    .then(init)
    .catch(function () {
      metaEl.textContent = "Could not load the advisory snapshot for this build.";
      listEl.textContent = "";
      listEl.appendChild(el("div", "advEmpty",
        "No advisory data is available right now. Please try again later."));
    });
})();
