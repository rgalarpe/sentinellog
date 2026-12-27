import type { AttackVector } from "@sentinellog/shared";

export interface VectorCatalogMeta {
  vector: AttackVector;
  label: string;
  description: string;
  mitre: string;
  color: string;
  defaultChecked: boolean;
  isBenign?: boolean;
}

/**
 * 10 AUP-safe internal sandbox vectors aligned to Stitch `1203323594193172758` palette.
 */
export const VECTOR_CATALOG: VectorCatalogMeta[] = [
  {
    vector: "SQL Injection",
    label: "SQL Injection",
    description: "UNION SELECT & boolean tautology probes against SandboxDBDO SQLite",
    mitre: "T1190",
    color: "#00652C",
    defaultChecked: true,
  },
  {
    vector: "Credential Stuffing",
    label: "Credential Stuffing",
    description: "Capped 6–8 req internal auth burst testing sliding-window 429 limits",
    mitre: "T1110.004",
    color: "#AC3400",
    defaultChecked: true,
  },
  {
    vector: "Cross-Site Scripting",
    label: "Cross-Site Scripting",
    description: "Unsanitized script & event-handler probes against JSON search sink",
    mitre: "T1059.007",
    color: "#B45309",
    defaultChecked: false,
  },
  {
    vector: "Path Traversal",
    label: "Path Traversal",
    description: "Dot-dot-slash & double-encoded probes against virtual file map",
    mitre: "T1083",
    color: "#97344A",
    defaultChecked: false,
  },
  {
    vector: "API Burst (Rate Abuse)",
    label: "API Burst (Rate Abuse)",
    description: "Capped 8–10 req internal catalog spike testing edge rate throttling",
    mitre: "T1498",
    color: "#3F493F",
    defaultChecked: false,
  },
  {
    vector: "Command Injection",
    label: "Command Injection",
    description: "Shell metacharacter chaining on safe virtual diagnostics parser",
    mitre: "T1059.004",
    color: "#BA1A1A",
    defaultChecked: false,
  },
  {
    vector: "Indirect Prompt Injection",
    label: "Indirect Prompt Injection",
    description: "Adversarial LLM override embedded in HTTP headers testing AI guardrails",
    mitre: "AML.T0051",
    color: "#6B21A8",
    defaultChecked: false,
  },
  {
    vector: "IDOR / Broken Access Control",
    label: "IDOR / Broken Access Control",
    description: "Cross-tenant invoice access & spoofed tenant-scope header tampering",
    mitre: "T1078",
    color: "#0369A1",
    defaultChecked: false,
  },
  {
    vector: "JWT Token Tampering",
    label: "JWT Token Tampering",
    description: "Forged unsigned JWT (alg:none / mixed-case) privilege escalation probe",
    mitre: "T1550.001",
    color: "#C2410C",
    defaultChecked: false,
  },
  {
    vector: "Benign Traffic Baseline",
    label: "Benign Traffic Baseline",
    description: "Normal authorized API requests verifying near-zero False Positive Rate",
    mitre: "SOC-BASE-001",
    color: "#0F766E",
    defaultChecked: false,
    isBenign: true,
  },
];

export const VECTOR_COLOR_MAP: Record<AttackVector, string> = Object.fromEntries(
  VECTOR_CATALOG.map((item) => [item.vector, item.color])
) as Record<AttackVector, string>;

export function formatPercent(value: number): string {
  return `${value.toFixed(1)}%`;
}

export function formatScore(value: number): string {
  return value.toFixed(2);
}
