import type { Finding } from "@/lib/types";
import { confidenceOf } from "@/lib/confidence";

/** The scan's third-party ("vendored") file → reason map. */
export type VendoredMap = Record<string, string>;

/** Ordering rank, mirroring the backend (sbvf/sast/vendored.py group_rank):
 *  0 proven (anywhere), 1 first-party, 2 third-party (bundled library). */
export function groupRank(f: Finding, vendored: VendoredMap): number {
  if (confidenceOf(f) === "proven") return 0;
  return vendored[f.file] ? 2 : 1;
}

/** The scope LABEL is file membership, not rank — so a finding confirmed live
 *  inside a library still reads as third-party code (but is ordered first). */
export function vendoredReason(f: Finding, vendored: VendoredMap | undefined): string {
  return vendored ? vendored[f.file] || "" : "";
}

/** A compact "9 high, 3 medium" tally (worst first) for a group header. */
export function severityTally(findings: Finding[]): string {
  const order = ["critical", "high", "medium", "low"] as const;
  const counts: Record<string, number> = {};
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  const parts = order.filter((s) => counts[s]).map((s) => `${counts[s]} ${s}`);
  return parts.join(", ") || `${findings.length}`;
}

/** Split an already-ordered list of original indices into first-party (proven +
 *  first-party, kept first) and third-party (bundled libraries, grouped last),
 *  preserving the incoming order within each bucket. Works on indices so the
 *  caller's assessment/rank maps (keyed by original index) stay valid. */
export function partitionIndices(
  order: number[],
  findings: Finding[],
  vendored: VendoredMap,
): { first: number[]; third: number[] } {
  const first: number[] = [];
  const third: number[] = [];
  for (const i of order) {
    if (groupRank(findings[i], vendored) === 2) third.push(i);
    else first.push(i);
  }
  return { first, third };
}
