"use client";

import type { Finding } from "@/lib/types";
import catalog from "@/lib/ai-risk-catalog.json";

/** AI-risk profile panel — a reporting LENS over the scan's findings (no detection).
 *
 * Mirrors the CLI `--ai-profile` lens (sbvf/sast/ai_risk.py). It groups the
 * findings whose class is AI-specific (hallucinated / typo-squatted dependencies)
 * or one that peer-reviewed studies report as frequent in AI-generated code, under
 * two tiers. The catalog (membership, tier, rationale) lives in
 * `lib/ai-risk-catalog.json`; `tests/test_ai_risk.py` asserts it matches the Python
 * catalog so the two never drift.
 *
 * Built from the UNFILTERED findings array (slopsquat findings are
 * confidence:"possible" and would be hidden by the confidence filter). SBVF cannot
 * know who wrote a line, so this reports PATTERNS, never authorship; no percentages
 * are shown, and an empty tier is explicitly "not proof".
 */

type Tier = { label: string; note: string };
type ClassMeta = { tier: string; why: string };
const CATALOG = catalog as {
  tierOrder: string[];
  tiers: Record<string, Tier>;
  classes: Record<string, ClassMeta>;
};

const SEV_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
const sevClass = (s: string) => (s && SEV_RANK[s] !== undefined ? `sev-${s}` : "sev-unknown");

/** Confidence label, mirroring model.confidence_of for findings that omit it. */
function confidenceOf(f: Finding): string {
  if (f.dynamic?.confirmed) return "proven";
  if (f.confidence) return f.confidence;
  return f.rule ? "possible" : "likely";
}

interface ClassRow {
  vuln: string;
  tier: string;
  why: string;
  title: string;
  cwe: string;
  count: number;
  bySeverity: Record<string, number>;
  byConfidence: Record<string, number>;
}

function profile(findings: Finding[]): Map<string, ClassRow> {
  const rows = new Map<string, ClassRow>();
  for (const f of findings) {
    const meta = CATALOG.classes[f.vuln];
    if (!meta) continue;
    let r = rows.get(f.vuln);
    if (!r) {
      r = {
        vuln: f.vuln, tier: meta.tier, why: meta.why,
        title: f.title || f.vuln, cwe: f.cwe || "",
        count: 0, bySeverity: {}, byConfidence: {},
      };
      rows.set(f.vuln, r);
    }
    r.count += 1;
    r.bySeverity[f.severity] = (r.bySeverity[f.severity] || 0) + 1;
    const c = confidenceOf(f);
    r.byConfidence[c] = (r.byConfidence[c] || 0) + 1;
  }
  return rows;
}

function sevSummary(bySeverity: Record<string, number>): string {
  return ["critical", "high", "medium", "low"]
    .filter((s) => bySeverity[s])
    .map((s) => `${bySeverity[s]} ${s}`)
    .join(", ");
}

function confSummary(byConfidence: Record<string, number>): string {
  return ["proven", "likely", "possible"]
    .filter((c) => byConfidence[c])
    .map((c) => `${byConfidence[c]} ${c}`)
    .join(" · ");
}

const EMPTY_NOTE: Record<string, string> = {
  "ai-specific":
    "No hallucinated or typo-squatted dependencies were flagged. This tier only " +
    "populates when the dependency-hallucination check runs — enable it before " +
    "scanning. An empty tier is not proof the dependencies are safe.",
  "study-cited":
    "None of the tracked patterns were found in this scan. This is not proof the " +
    "code is free of AI-introduced issues.",
};

export function AiRisk({ findings }: { findings: Finding[] }) {
  const rows = profile(findings);
  const total = [...rows.values()].reduce((n, r) => n + r.count, 0);

  // Stay quiet on scans with no AI-risk-relevant signal at all (like Advisories),
  // so ordinary clean scans aren't cluttered. The CLI/HTML --ai-profile lens is
  // where the explicit "nothing found / not proof" always shows.
  if (total === 0) return null;

  return (
    <div className="card">
      <div className="card-head">
        <h2>AI-risk profile</h2>
        <span className="count">
          {total} {total === 1 ? "finding" : "findings"} in tracked classes
        </span>
      </div>
      <p className="hint">
        Patterns commonly introduced by AI coding assistants. SBVF cannot know who
        wrote any line — a finding here is <b>not</b> evidence the code was AI-written,
        and no percentages are implied.
      </p>

      {CATALOG.tierOrder.map((tierKey) => {
        const tier = CATALOG.tiers[tierKey];
        const tierRows = [...rows.values()]
          .filter((r) => r.tier === tierKey)
          .sort((a, b) =>
            (SEV_RANK[Object.keys(a.bySeverity).sort((x, y) => SEV_RANK[x] - SEV_RANK[y])[0]] ?? 9) -
            (SEV_RANK[Object.keys(b.bySeverity).sort((x, y) => SEV_RANK[x] - SEV_RANK[y])[0]] ?? 9) ||
            b.count - a.count || a.vuln.localeCompare(b.vuln));
        const tierTotal = tierRows.reduce((n, r) => n + r.count, 0);

        return (
          <div className="airisk-tier" key={tierKey}>
            <div className="airisk-tier-head">
              <h3>{tier.label}</h3>
              {tierTotal > 0 && <span className="chip">{tierTotal}</span>}
            </div>
            <p className="airisk-note">{tier.note}</p>
            {tierRows.length === 0 ? (
              <div className="empty">{EMPTY_NOTE[tierKey]}</div>
            ) : (
              <ul className="airisk-list">
                {tierRows.map((r) => (
                  <li className="airisk-row" key={r.vuln}>
                    <div className="airisk-row-head">
                      <span className="airisk-title">{r.title}</span>
                      {r.cwe && <span className="chip">{r.cwe}</span>}
                      <span className="spacer" />
                      <span className={`sev ${sevClass(Object.keys(r.bySeverity)
                        .sort((x, y) => SEV_RANK[x] - SEV_RANK[y])[0] || "")}`}>
                        {r.count}
                      </span>
                    </div>
                    <div className="airisk-meta">
                      {sevSummary(r.bySeverity)}
                      {confSummary(r.byConfidence) && <span className="dim"> · {confSummary(r.byConfidence)}</span>}
                    </div>
                    <p className="airisk-why">{r.why}</p>
                  </li>
                ))}
              </ul>
            )}
          </div>
        );
      })}
    </div>
  );
}
