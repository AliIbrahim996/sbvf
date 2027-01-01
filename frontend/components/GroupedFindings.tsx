import type { ReactNode } from "react";
import type { Finding } from "@/lib/types";
import { partitionIndices, severityTally, type VendoredMap } from "@/lib/vendored";

/** Render an ordered list of findings (by original index) with third-party
 *  ("vendored") library findings grouped last inside a collapsible section —
 *  first-party and proven findings stay in the main list. Nothing is hidden.
 *
 *  `order` is the already-filtered, already-ordered list of ORIGINAL indices, so
 *  the caller's assessment/rank maps (keyed by original index) stay valid.
 *  `renderCard(origIdx, pos)` draws one card; `pos` is its overall position so a
 *  `defaultOpen={pos === 0}` caller opens only the very first card shown.
 *
 *  With no classification (no/empty `vendored`), it renders a flat list exactly
 *  as before — older scans were never classified, so nothing is labelled. */
export function GroupedFindings({
  order,
  findings,
  vendored,
  renderCard,
}: {
  order: number[];
  findings: Finding[];
  vendored: VendoredMap | undefined;
  renderCard: (origIdx: number, pos: number) => ReactNode;
}) {
  const map = vendored || {};
  if (Object.keys(map).length === 0) {
    return <>{order.map((i, pos) => renderCard(i, pos))}</>;
  }

  const { first, third } = partitionIndices(order, findings, map);
  if (third.length === 0) {
    return <>{first.map((i, pos) => renderCard(i, pos))}</>;
  }

  const thirdFindings = third.map((i) => findings[i]);
  const files = new Set(third.map((i) => findings[i].file)).size;
  return (
    <>
      {first.map((i, pos) => renderCard(i, pos))}
      {/* open by default only when there is nothing first-party to look at first */}
      <details className="tp-group" open={first.length === 0}>
        <summary className="tp-summary">
          <span className="tp-pill">Third-party code</span>
          <span className="tp-text">
            {third.length} finding{third.length === 1 ? "" : "s"} in {files} bundled library
            {files === 1 ? " file" : " files"} ({severityTally(thirdFindings)}) — fix by
            updating the library, not your code
          </span>
        </summary>
        <div className="tp-body">
          {third.map((i, pos) => renderCard(i, first.length + pos))}
        </div>
      </details>
    </>
  );
}
