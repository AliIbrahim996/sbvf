import type { Confidence, Finding } from "@/lib/types";

export const CONFIDENCE_LEVELS: Confidence[] = ["proven", "likely", "possible"];

export const CONFIDENCE_LABEL: Record<Confidence, string> = {
  proven: "Proven",
  likely: "Likely",
  possible: "Possible",
};

export const CONFIDENCE_HELP: Record<Confidence, string> = {
  proven: "Reproduced against the running app.",
  likely: "A source-to-sink flow was traced in the code.",
  possible: "A pattern or heuristic match; verify before acting.",
};

/** The levels shown by default: noise-free first scan = proven + likely. */
export const DEFAULT_CONFIDENCE: Confidence[] = ["proven", "likely"];

/** Confidence of a finding. Mirrors the backend rule (sbvf/sast/model.py
 *  confidence_of) so a finding without an explicit label still gets the right one. */
export function confidenceOf(f: Finding): Confidence {
  if (f.dynamic?.confirmed) return "proven"; // evidence always wins
  if (f.confidence && CONFIDENCE_LEVELS.includes(f.confidence)) return f.confidence;
  return f.rule ? "possible" : "likely";
}

export function confidenceCounts(findings: Finding[]): Record<Confidence, number> {
  const out: Record<Confidence, number> = { proven: 0, likely: 0, possible: 0 };
  for (const f of findings) out[confidenceOf(f)] += 1;
  return out;
}
