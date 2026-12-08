"use client";
import { useState } from "react";
import {
  CONFIDENCE_HELP,
  CONFIDENCE_LABEL,
  CONFIDENCE_LEVELS,
  DEFAULT_CONFIDENCE,
  confidenceCounts,
  confidenceOf,
} from "@/lib/confidence";
import type { Confidence, Finding } from "@/lib/types";

/** State for the confidence filter: proven + likely on by default. */
export function useConfidenceFilter() {
  const [active, setActive] = useState<Set<Confidence>>(new Set(DEFAULT_CONFIDENCE));
  const toggle = (level: Confidence) =>
    setActive((prev) => {
      const next = new Set(prev);
      if (next.has(level)) next.delete(level);
      else next.add(level);
      return next;
    });
  const visible = (f: Finding) => active.has(confidenceOf(f));
  return { active, toggle, visible };
}

/** Toggle chips (Proven / Likely / Possible) with counts. Nothing is hidden silently:
 *  the line under the chips says how many findings the filter is hiding. */
export function ConfidenceFilter({
  findings,
  active,
  onToggle,
}: {
  findings: Finding[];
  active: Set<Confidence>;
  onToggle: (level: Confidence) => void;
}) {
  if (findings.length === 0) return null;
  const counts = confidenceCounts(findings);
  const shown = findings.filter((f) => active.has(confidenceOf(f))).length;
  const hidden = findings.length - shown;
  return (
    <div className="conf-filter" role="group" aria-label="Filter findings by confidence">
      <div className="conf-chips">
        {CONFIDENCE_LEVELS.map((level) => (
          <button
            key={level}
            type="button"
            className={`conf-chip conf-${level}${active.has(level) ? " on" : ""}`}
            aria-pressed={active.has(level)}
            title={CONFIDENCE_HELP[level]}
            onClick={() => onToggle(level)}
          >
            {CONFIDENCE_LABEL[level]} <b>{counts[level]}</b>
          </button>
        ))}
      </div>
      <p className="conf-note">
        Showing {shown} of {findings.length}
        {hidden > 0 ? ` — ${hidden} hidden by the filter.` : "."}
      </p>
    </div>
  );
}
