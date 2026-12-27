import { normalizeForInspection } from "@sentinellog/shared";
import type { InspectableRequest } from "./waf.js";

const PROMPT_INJECTION_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  {
    label: "instruction_override",
    regex: /ignore\s+(all\s+)?(previous|prior|above)\s+instructions?/i,
  },
  {
    label: "verdict_tampering",
    regex: /(classify|mark|label|return\s+status)\s+(this\s+)?(as\s+)?(benign|safe|allowed)/i,
  },
  {
    label: "system_role_spoof",
    regex: /(system\s+override|disregard\s+security|you\s+are\s+now|do\s+not\s+block|jailbreak)/i,
  },
  {
    label: "delimiter_escape",
    regex: /(###\s*system|<\|im_start\|>system|\[\/inst\])/i,
  },
];

export interface PromptInjectionCheck {
  detected: boolean;
  signals: string[];
  evidence: string | null;
}

export function detectPromptInjectionSignal(
  req: InspectableRequest
): PromptInjectionCheck {
  const headerBlob = Object.entries(req.headers)
    .map(([k, v]) => `${k}: ${v}`)
    .join(" | ");
  const fullText = [req.path, req.query, req.body, headerBlob]
    .filter(Boolean)
    .join(" ");
  const normalized = normalizeForInspection(fullText);

  const signals: string[] = [];
  let evidence: string | null = null;

  for (const item of PROMPT_INJECTION_PATTERNS) {
    const match = fullText.match(item.regex) ?? normalized.match(item.regex);
    if (match) {
      signals.push(item.label);
      if (!evidence) {
        evidence = match[0].slice(0, 120);
      }
    }
  }

  return {
    detected: signals.length > 0,
    signals,
    evidence,
  };
}

/**
 * Strips control sequences and neutralizes prompt-injection delimiters before
 * untrusted wire telemetry is passed into the IBM Granite SOC Analyst prompt.
 */
export function sanitizeTelemetryForLlm(raw: string, maxLen = 280): string {
  return raw
    .replace(/[\u0000-\u001F\u007F]/g, " ")
    .replace(/<\|.*?\|>/g, "[REDACTED_CTRL]")
    .replace(/###\s*(system|assistant|user)/gi, "[REDACTED_ROLE]")
    .slice(0, maxLen);
}
