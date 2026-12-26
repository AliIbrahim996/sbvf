#!/usr/bin/env python3
"""Fetch a snapshot of recent high/critical advisories for the ecosystems SBVF
scans (PyPI, npm, Packagist) from the GitHub Advisory Database, at DEPLOY time.

The public advisory board (site/advisories.html) loads the JSON this writes from
our own origin, so the page never calls an external host at runtime. It is run by
scripts/build-site.sh; the committed snapshot at site/data/advisories.json is the
fallback served when the fetch is skipped (local build) or the network/API is
unavailable.

Only public advisory metadata is requested; no user or project data is sent. A
GITHUB_TOKEN in the environment (the CI token) is used when present to lift the
unauthenticated rate limit, but is not required.
"""
import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

# GitHub Advisory ecosystem id -> the display/OSV ecosystem SBVF scans for.
ECOSYSTEMS = {"pip": "PyPI", "npm": "npm", "composer": "Packagist", "maven": "Maven"}
SEVERITIES = ("critical", "high")
PER_PAGE = 20
API = "https://api.github.com/advisories"


def _get(url):
    req = urllib.request.Request(
        url, headers={"Accept": "application/vnd.github+json",
                      "User-Agent": "provenra-advisory-board"})
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)


def _norm(advisory, eco_id, display):
    """Project a GitHub advisory to the board's flat shape for one ecosystem."""
    package, fixed = "", []
    for v in advisory.get("vulnerabilities") or []:
        pkg = v.get("package") or {}
        if pkg.get("ecosystem") != eco_id:
            continue
        package = package or (pkg.get("name") or "")
        fp = v.get("first_patched_version")
        ident = fp.get("identifier") if isinstance(fp, dict) else fp
        if ident:
            fixed.append(ident)
    return {
        "ghsa": advisory.get("ghsa_id"),
        "cve": advisory.get("cve_id"),
        "summary": (advisory.get("summary") or "").strip(),
        "severity": (advisory.get("severity") or "").lower(),
        "ecosystem": display,
        "package": package,
        "published": advisory.get("published_at"),
        "url": advisory.get("html_url"),
        "fixed": sorted(set(fixed)),
    }


def fetch():
    seen, out = set(), []
    for eco_id, display in ECOSYSTEMS.items():
        for sev in SEVERITIES:
            url = (f"{API}?ecosystem={eco_id}&severity={sev}&type=reviewed"
                   f"&sort=published&direction=desc&per_page={PER_PAGE}")
            for advisory in _get(url):
                ghsa = advisory.get("ghsa_id")
                if not ghsa or ghsa in seen:
                    continue
                if advisory.get("withdrawn_at"):     # never show a retracted advisory
                    continue
                row = _norm(advisory, eco_id, display)
                if not row["package"]:           # skip if no coordinate for this ecosystem
                    continue
                seen.add(ghsa)
                out.append(row)
    out.sort(key=lambda r: r["published"] or "", reverse=True)
    return out


def main(argv):
    out_path = argv[1] if len(argv) > 1 else "site/data/advisories.json"
    advisories = fetch()
    if not advisories:
        raise SystemExit("fetch_advisories: no advisories returned")
    doc = {
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": "GitHub Advisory Database",
        "ecosystems": list(ECOSYSTEMS.values()),
        "severities": list(SEVERITIES),
        "count": len(advisories),
        "advisories": advisories,
    }
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    print(f"fetch_advisories: wrote {len(advisories)} advisories -> {out_path}")


if __name__ == "__main__":
    try:
        main(sys.argv)
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as exc:
        raise SystemExit(f"fetch_advisories: fetch failed ({exc})")
