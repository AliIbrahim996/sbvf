// Shape of a Finding as returned by the Python SAST API (model.Finding.to_dict).
/** How sure we are a finding is real: proven (reproduced live), likely (a traced
 *  source-to-sink flow) or possible (a pattern or heuristic match). */
export type Confidence = "proven" | "likely" | "possible";

export interface Finding {
  vuln: string;
  file: string;
  line: number;
  sink: string;
  source: string;
  framework: string;
  code: string;
  message: string;
  severity: "critical" | "high" | "medium" | "low";
  confidence?: Confidence;
  cwe: string;
  title: string;
  location: string;
  param?: string;
  method?: string;
  function?: string;
  rule?: string;
  how_in?: string;
  impact?: string;
  fix?: string[];
  owner?: string;
  exposure?: string[];
  action?: string;
  dynamic?: DynamicConfirmation;
  osv?: OsvAdvisory;          // only on vulnerable_dependency findings
}

/** OSV advisory detail attached to a `vulnerable_dependency` finding (sbvf/sast/osv.py).
 *  `severity` is the advisory's own tier (not the finding's class-default severity);
 *  `fixed` lists the published fixed versions; `reachable` is true/false/null. */
export interface OsvAdvisory {
  id: string;                 // primary advisory id (GHSA-…, PYSEC-…, …)
  cve: string;                // CVE alias, or ""
  aliases: string[];
  severity: string;           // "critical" | "high" | "medium" | "low" | ""
  severity_label: string;     // human label (e.g. a CVSS score or ecosystem tier)
  fixed: string[];            // published fixed versions ([] = none published)
  reachable: boolean | null;  // imported by the code? (null = not analyzed)
  ecosystem: string;
  package: string;
  version: string;
  dev: boolean;
}

/** Scan-level OSV lookup report (sbvf/sast/osv.py `scan_lockfiles`). Present only
 *  when the known-CVE check ran; `error` set when the lookup itself failed. */
export interface OsvReport {
  queried: number;
  lockfiles: string[];
  dependencies?: number;
  advisories?: number;
  truncated?: boolean;
  error?: string;
}

/** Result of live-confirming a finding against a running app (optional). */
/** Evidence that a live probe reproduced a finding (sbvf/proof.py). The curl line
 *  is POSIX shell, every argument quoted, with cookie/credential values redacted. */
export interface ProofPack {
  curl: string;
  method: string;
  url: string;
  status: number;
  why: string;
  evidence: string;
  elapsed_ms: number;
  timestamp: string;
  location?: string;
  baseline_ms?: number;
  baseline?: { status: number; length: number };
  length?: number;
  expected?: string;  // SSTI: the computed result found in the response
}

export interface DynamicCheck {
  vuln: string;
  path: string;
  param: string;
  method: string;
  where: string;
  algorithm: string;
  evals: number | null;
  payload: string;
  proof?: ProofPack;
}
export interface DynamicConfirmation {
  confirmed: boolean;
  checks: DynamicCheck[];
}

export interface ScanResult {
  root: string;
  frameworks: Record<string, string>;
  files_scanned: number;
  findings: Finding[];
  counts: { by_vuln: Record<string, number>; by_severity: Record<string, number> };
  osv?: OsvReport;            // scan-level known-CVE lookup report, when requested
  /** Map of third-party ("vendored") file → reason, for the files that carry
   *  findings (sbvf/sast/vendored.py). Absent/empty when nothing was classified. */
  vendored_files?: Record<string, string>;
}

export interface ScanStep {
  kind: string;
  text: string;
  data?: Record<string, unknown>;
}

// Row returned by GET /api/scans (list view).
export interface ScanSummary {
  id: number;
  created_at: string;
  root: string;
  scan_type: string;
  frameworks: Record<string, string>;
  files_scanned: number;
  counts: { by_vuln?: Record<string, number>; by_severity?: Record<string, number> };
  status: string;
  duration_ms?: number | null;
  findings_count: number;
}

// Full scan returned by GET /api/scans/{id} (extends ScanResult with metadata).
export interface StoredScan extends ScanResult {
  id: number;
  created_at: string;
  scan_type: string;
  status: string;
  duration_ms?: number | null;
  error?: string | null;
}

// Row returned by GET /api/activity.
export interface ActivityEntry {
  id: number;
  created_at: string;
  scan_id: number | null;
  entity_type: string;
  entity_id: number | null;
  action: string;
  actor: string;
  details: Record<string, unknown>;
}

// ---- AI-agents layer (Phase 2) ----
export interface Assessment {
  finding_idx: number;
  is_false_positive: boolean | null;
  confidence: number | null;
  rationale: string;
  remediation_summary: string | null;
  remediation: string | null;
  provider?: string;
  model?: string;
  agents?: string[];
}

export interface RankItem {
  idx: number;
  risk_score: number;
  reason: string;
}

export interface Prioritization {
  summary: string;
  ranking: RankItem[];
  provider?: string;
  model?: string;
  created_at?: string;
}

export interface ScanAi {
  assessments: Assessment[];
  prioritization: Prioritization | null;
}

export interface AiStatus {
  enabled: boolean;
  providers: string[];
}

export interface AskSource {
  scan_id: number | null;
  location: string;
  severity?: string;
  cwe?: string;
}

export interface AskResponse {
  ok: boolean;
  answer: string;
  sources: AskSource[];
  provider?: string;
  model?: string;
  message?: string;
}

export interface ChatMessage {
  id: number;
  created_at: string;
  scan_id: number | null;
  role: "user" | "assistant";
  content: string;
  provider?: string;
  model?: string;
  details?: { sources?: AskSource[] } & Record<string, unknown>;
}

// ---- Multi-user auth (optional; active only when the backend runs with SBVF_AUTH) ----
export interface AuthUser {
  id: number;
  username: string;
  role: "admin" | "user";
  created_at?: string | null;
  last_login_at?: string | null;
}

// Shape of GET /api/auth/me.
export interface AuthMe {
  authenticated: boolean;
  auth_enabled: boolean;
  user?: AuthUser | null;
}

export const SAMPLES: { value: string; label: string }[] = [
  { value: "php_native", label: "PHP · native" },
  { value: "php_yii", label: "PHP · Yii" },
  { value: "php_laravel", label: "PHP · Laravel" },
  { value: "python_native", label: "Python · native" },
  { value: "python_fastapi", label: "Python · FastAPI" },
  { value: "python_django", label: "Python · Django" },
  { value: "node_express", label: "Node.js · Express" },
  { value: "node_nestjs", label: "Node.js · NestJS" },
  { value: "idor_django", label: "IDOR · Django (A01)" },
  { value: "crypto_py", label: "Crypto failures · Python (A04)" },
  { value: "misconfig_py", label: "Security misconfig · Python (A02)" },
  { value: "deser_py", label: "Insecure deserialization · Python (A08)" },
  { value: "errors_py", label: "Mishandling exceptions · Python (A10)" },
  { value: "supplychain", label: "Supply chain · manifests (A03)" },
];
