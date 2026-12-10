"use client";
import { useState } from "react";
import type { Finding, ProofPack } from "@/lib/types";

const IconProof = () => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
    <path d="M9 12l2 2 4-4" />
    <path d="M12 3 4 6v6c0 4.4 3.4 7.6 8 9 4.6-1.4 8-4.6 8-9V6l-8-3Z" />
  </svg>
);

function CopyButton({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setDone(true);
      setTimeout(() => setDone(false), 1500);
    } catch {
      /* clipboard blocked: the command is still selectable in the box */
    }
  }
  return (
    <button type="button" className="btn btn-ghost btn-sm proof-copy" onClick={copy}>
      {done ? "Copied" : "Copy curl"}
    </button>
  );
}

function fmtWhen(ts: string) {
  try {
    return new Date(ts).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium" });
  } catch {
    return ts;
  }
}

/** Proof of exploit for a live-confirmed finding: the request as curl, the status,
 *  why it proves the bug, the response excerpt and when it was reproduced.
 *  Everything renders as text (React escapes it), never as HTML: the evidence is the
 *  target's own response and may contain the attack payload. */
export function ProofPanel({ finding }: { finding: Finding }) {
  const proofs: ProofPack[] = (finding.dynamic?.checks || [])
    .map((c) => c.proof)
    .filter((p): p is ProofPack => !!p);
  if (!finding.dynamic?.confirmed || proofs.length === 0) return null;
  return (
    <section className="panel proof">
      <div className="eyebrow proofhead">
        <IconProof /> Proof of exploit
      </div>
      {proofs.map((p, i) => (
        <div className="proof-item" key={i}>
          <p className="proof-why">{p.why}</p>
          <div className="proof-meta">
            <span>HTTP <b>{p.status}</b></span>
            <span>{p.elapsed_ms} ms</span>
            {p.baseline_ms != null && <span>baseline {p.baseline_ms} ms</span>}
            {p.baseline && <span>baseline HTTP {p.baseline.status}, {p.baseline.length} bytes vs {p.length} bytes</span>}
            {p.location && <span>Location: <code>{p.location}</code></span>}
            {p.expected && <span>computed result <code>{p.expected}</code> in the response</span>}
            <span title={p.timestamp}>reproduced {fmtWhen(p.timestamp)}</span>
          </div>
          <div className="proof-cmd">
            <pre>{p.curl}</pre>
            <CopyButton text={p.curl} />
          </div>
          {p.evidence && (
            <>
              <div className="proof-label">Response excerpt</div>
              <pre className="proof-evidence">{p.evidence}</pre>
            </>
          )}
        </div>
      ))}
      <p className="proof-note">
        Cookie and credential values are shown as &lt;redacted&gt;; add your own session to
        replay. The command is POSIX shell syntax.
      </p>
    </section>
  );
}
