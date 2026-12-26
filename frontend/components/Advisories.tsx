"use client";

import type { Finding, OsvAdvisory, OsvReport } from "@/lib/types";

/** Per-scan "known-CVE advisories affecting your dependencies" view.
 *
 * Built from the UNFILTERED findings array (vulnerable_dependency findings are
 * confidence:"possible" and would be hidden by the confidence filter). Advisories
 * are grouped by package@version — one upgrade usually clears several — and sorted
 * by the advisory's OWN severity tier (finding.severity is always the class default).
 */

const RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };
const sevRank = (s: string) => RANK[(s || "").toLowerCase()] ?? 0;
const sevClass = (s: string) => {
  const t = (s || "").toLowerCase();
  return t && RANK[t] ? `sev-${t}` : "sev-unknown";
};

interface Group {
  key: string;
  pkg: string;
  version: string;
  ecosystem: string;
  dev: boolean;
  reachable: boolean | null;
  advisories: OsvAdvisory[];
  worst: number;
}

function group(advisories: OsvAdvisory[]): Group[] {
  const map = new Map<string, Group>();
  for (const a of advisories) {
    const key = `${a.ecosystem}:${a.package}@${a.version}`;
    let g = map.get(key);
    if (!g) {
      g = {
        key, pkg: a.package, version: a.version, ecosystem: a.ecosystem,
        dev: a.dev, reachable: a.reachable, advisories: [], worst: 0,
      };
      map.set(key, g);
    }
    g.advisories.push(a);
    g.worst = Math.max(g.worst, sevRank(a.severity));
    if (a.reachable === true) g.reachable = true;   // any reachable sighting wins
  }
  const groups = [...map.values()];
  for (const g of groups) g.advisories.sort((x, y) => sevRank(y.severity) - sevRank(x.severity));
  groups.sort((x, y) => y.worst - x.worst || x.pkg.localeCompare(y.pkg));
  return groups;
}

function reachLabel(r: boolean | null): { text: string; cls: string } {
  if (r === true) return { text: "imported by the code", cls: "reach-yes" };
  if (r === false) return { text: "not seen imported", cls: "reach-no" };
  return { text: "reachability not analyzed", cls: "reach-na" };
}

export function Advisories({ findings, report }: { findings: Finding[]; report?: OsvReport }) {
  const advisories = findings
    .filter((f) => f.vuln === "vulnerable_dependency" && f.osv)
    .map((f) => f.osv as OsvAdvisory);

  // Render nothing unless the known-CVE check actually ran (report present) or it
  // produced advisories — so the section never clutters an ordinary scan.
  if (!report && advisories.length === 0) return null;

  const groups = group(advisories);
  const withFix = advisories.filter((a) => a.fixed.length > 0).length;
  const summary =
    `${advisories.length} ${advisories.length === 1 ? "advisory" : "advisories"} · ` +
    `${groups.length} ${groups.length === 1 ? "package" : "packages"} · ${withFix} with a fix`;

  // No pinned dependencies to check is not an all-clear: say so distinctly, so an
  // empty panel is never read as "scanned and clean".
  const noDeps = !!report && !report.error && (report.dependencies ?? 0) === 0;

  return (
    <div className="card">
      <div className="card-head">
        <h2>Dependency advisories</h2>
        {advisories.length > 0 && <span className="count">{summary}</span>}
      </div>

      {report?.error ? (
        <div className="empty">
          The known-CVE lookup failed ({report.error}). No advisory data in this scan —
          this is not the same as “no advisories”. Re-run the check when the network is available.
        </div>
      ) : noDeps ? (
        <div className="empty">
          No dependency lockfiles with pinned versions were found, so no known-CVE
          check could run — this is not an all-clear.
        </div>
      ) : advisories.length === 0 ? (
        <div className="empty">
          No known advisories for the pinned dependencies
          {typeof report?.dependencies === "number"
            ? ` (${report.dependencies} checked across ${report.lockfiles.length} lockfile${report.lockfiles.length === 1 ? "" : "s"}).`
            : "."}
        </div>
      ) : (
        <>
          <p className="hint">
            Published advisories (OSV.dev) affecting versions pinned in this project’s lockfiles,
            grouped by package. <b className="k-fix">Fixed in</b> shows the version to upgrade to.
            {report?.truncated && " The dependency list was large and was truncated, so some packages were not checked."}
          </p>
          <div className="advisories">
            {groups.map((g) => {
              const reach = reachLabel(g.reachable);
              return (
                <div className="adv-group" key={g.key}>
                  <div className="adv-pkg">
                    <code className="adv-name">{g.pkg}@{g.version}</code>
                    <span className="chip">{g.ecosystem}</span>
                    {g.dev && <span className="chip">dev</span>}
                    <span className={`chip ${reach.cls}`}>{reach.text}</span>
                  </div>
                  <ul className="adv-list">
                    {g.advisories.map((a) => (
                      <li className="adv-row" key={a.id}>
                        <span className={`sev ${sevClass(a.severity)}`}>
                          {(a.severity || "unknown").toUpperCase()}
                        </span>
                        <a className="adv-id" href={`https://osv.dev/vulnerability/${encodeURIComponent(a.id)}`}
                           target="_blank" rel="noopener noreferrer">{a.id}</a>
                        {a.cve && a.cve !== a.id && <span className="adv-cve">{a.cve}</span>}
                        <span className="spacer" />
                        <span className={`adv-fix ${a.fixed.length ? "has-fix" : "no-fix"}`}>
                          {a.fixed.length ? `Fixed in ${a.fixed.join(", ")}` : "No fix published"}
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              );
            })}
          </div>
        </>
      )}
    </div>
  );
}
