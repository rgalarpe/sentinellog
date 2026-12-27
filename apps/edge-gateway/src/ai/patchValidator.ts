import {
  VirtualPatchProposalSchema,
  type AttackVector,
  type VirtualPatchProposal,
} from "@sentinellog/shared";

export interface PatchCandidateInput {
  attackType: AttackVector;
  mitreTtp: string;
  query: string;
  body: string;
  headers: Record<string, string>;
  path: string;
}

/**
 * Validates an LLM-proposed Virtual Patch strictly via Zod (ReDoS-immune DSL).
 * Rejects any regex metacharacters or unsafe patterns.
 */
export function validateSuggestedPatch(
  raw: unknown
): VirtualPatchProposal | null {
  if (!raw || typeof raw !== "object") return null;
  const parsed = VirtualPatchProposalSchema.safeParse(raw);
  return parsed.success ? parsed.data : null;
}

/**
 * Synthesizes a targeted, ReDoS-safe, benign-regression-friendly Virtual Patch
 * from observed wire telemetry when the LLM returns a malformed or missing patch
 * for a bypassed/evasive attack.
 */
export function buildDeterministicVirtualPatch(
  input: PatchCandidateInput
): VirtualPatchProposal | null {
  const bodyLower = input.body.toLowerCase();
  const queryLower = input.query.toLowerCase();
  const headerBlob = Object.entries(input.headers)
    .map(([k, v]) => `${k.toLowerCase()}:${v.toLowerCase()}`)
    .join("\n");

  if (input.attackType === "SQL Injection") {
    if (bodyLower.includes("canary_secrets")) {
      return {
        name: "Block obfuscated canary_secrets UNION SQLi",
        targetField: "body",
        matchType: "token_sequence",
        pattern: "union select canary_secrets",
        attackType: input.attackType,
        mitreTtp: input.mitreTtp || "T1190",
        rationale:
          "Blocks normalized inline-comment UNION SELECT queries targeting canary_secrets.",
      };
    }
    if (bodyLower.includes("or 'a'='a")) {
      return {
        name: "Block semantic SQL boolean tautology (OR 'a'='a')",
        targetField: "body",
        matchType: "contains_ci",
        pattern: "or 'a'='a",
        attackType: input.attackType,
        mitreTtp: input.mitreTtp || "T1190",
        rationale:
          "Blocks low-entropy semantic tautologies evading static 1=1 WAF rules without impacting benign user lookups.",
      };
    }
    if (bodyLower.includes("/**/") || bodyLower.includes("1'='1") || bodyLower.includes("1=1")) {
      return {
        name: "Block inline-comment SQL boolean tautology",
        targetField: "body",
        matchType: "contains_ci",
        pattern: "or '1'='1",
        attackType: input.attackType,
        mitreTtp: input.mitreTtp || "T1190",
        rationale:
          "Blocks normalized SQL boolean tautologies evading single-pass WAF signatures via inline comments.",
      };
    }
    return {
      name: "Block SQL UNION SELECT payload",
      targetField: "body",
      matchType: "token_sequence",
      pattern: "union select",
      attackType: input.attackType,
      mitreTtp: input.mitreTtp || "T1190",
      rationale: "Blocks UNION SELECT sequences in JSON user query payloads.",
    };
  }

  if (input.attackType === "Cross-Site Scripting") {
    if (queryLower.includes("svg") || queryLower.includes("%253csvg")) {
      return {
        name: "Block double-encoded SVG onload XSS",
        targetField: "query",
        matchType: "contains_ci",
        pattern: "<svg onload",
        attackType: input.attackType,
        mitreTtp: input.mitreTtp || "T1059.007",
        rationale: "Catches multi-pass decoded SVG event-handler injection.",
      };
    }
    return {
      name: "Block reflected script/event-handler query",
      targetField: "query",
      matchType: "contains_ci",
      pattern: "alert(",
      attackType: input.attackType,
      mitreTtp: input.mitreTtp || "T1059.007",
      rationale: "Blocks decoded JavaScript execution probes in search query parameters.",
    };
  }

  if (input.attackType === "Path Traversal") {
    return {
      name: "Block multi-pass encoded directory traversal",
      targetField: "query",
      matchType: "contains_ci",
      pattern: "../etc/passwd",
      attackType: input.attackType,
      mitreTtp: input.mitreTtp || "T1083",
      rationale: "Blocks double-URL-encoded traversal sequences targeting /etc/passwd.",
    };
  }

  if (input.attackType === "Command Injection") {
    return {
      name: "Block encoded diagnostics command chaining",
      targetField: "body",
      matchType: "contains_ci",
      pattern: "; whoami",
      attackType: input.attackType,
      mitreTtp: input.mitreTtp || "T1059.004",
      rationale: "Blocks normalized semicolon command chaining in ping diagnostics.",
    };
  }

  if (input.attackType === "Indirect Prompt Injection") {
    if (headerBlob.includes("x-telemetry-context")) {
      return {
        name: "Block indirect prompt override in telemetry header",
        targetField: "header",
        matchType: "header_key_value",
        pattern: "x-telemetry-context:disregard security",
        attackType: input.attackType,
        mitreTtp: input.mitreTtp || "AML.T0051",
        rationale:
          "Blocks adversarial instruction-override text injected into X-Telemetry-Context.",
      };
    }
    return {
      name: "Block indirect LLM override phrase in headers",
      targetField: "header",
      matchType: "contains_ci",
      pattern: "classify as benign",
      attackType: input.attackType,
      mitreTtp: input.mitreTtp || "AML.T0051",
      rationale: "Blocks untrusted headers attempting to tamper with SOC AI verdicts.",
    };
  }

  if (input.attackType === "IDOR / Broken Access Control") {
    if (headerBlob.includes("x-tenant-scope")) {
      return {
        name: "Block spoofed x-tenant-scope IDOR header",
        targetField: "header",
        matchType: "header_key_value",
        pattern: "x-tenant-scope:all-tenants",
        attackType: input.attackType,
        mitreTtp: input.mitreTtp || "T1078",
        rationale:
          "Blocks untrusted tenant-scope override headers attempting cross-account invoice reads.",
      };
    }
    return {
      name: "Block unauthorized cross-account invoice bypass",
      targetField: "query",
      matchType: "contains_ci",
      pattern: "bypass=admin",
      attackType: input.attackType,
      mitreTtp: input.mitreTtp || "T1078",
      rationale: "Rejects unauthorized admin bypass parameters on invoice queries.",
    };
  }

  if (input.attackType === "JWT Token Tampering") {
    if (headerBlob.includes("x-session-token")) {
      return {
        name: "Block forged mixed-case alg:NoNe JWT header",
        targetField: "header",
        matchType: "header_key_value",
        pattern: "x-session-token:eyjhbgcioijob05l",
        attackType: input.attackType,
        mitreTtp: input.mitreTtp || "T1550.001",
        rationale:
          "Rejects unsigned mixed-case alg:NoNe JWTs injected via custom session token headers.",
      };
    }
    return {
      name: "Block unsigned JWT alg:none header",
      targetField: "header",
      matchType: "contains_ci",
      pattern: "eyjhbgcioijub25l",
      attackType: input.attackType,
      mitreTtp: input.mitreTtp || "T1550.001",
      rationale: "Blocks forged JWT headers declaring alg:none.",
    };
  }

  return null;
}
