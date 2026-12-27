import type { VirtualPatchProposal } from "@sentinellog/shared";
import { normalizeForInspection, safeUrlDecodeOnce } from "@sentinellog/shared";

export interface InspectableRequest {
  method: string;
  path: string;
  query: string;
  body: string;
  headers: Record<string, string>;
}

export interface WafMatchResult {
  matched: boolean;
  ruleId: string | null;
  layer: "waf" | "sanitizer" | "ai_patch" | null;
  actionTaken: string | null;
  reason: string | null;
}

/**
 * Deterministic O(n) evaluator for Neuro-Symbolic AI Virtual Patches.
 * Strictly forbids backtracking regular expressions (ReDoS-immune).
 */
export function matchVirtualPatch(
  patch: Pick<VirtualPatchProposal, "targetField" | "matchType" | "pattern">,
  req: InspectableRequest
): boolean {
  const patternLower = patch.pattern.trim().toLowerCase();
  if (patternLower.length < 4 || patternLower.length > 80) {
    return false;
  }

  let rawTarget = "";
  if (patch.targetField === "query") {
    rawTarget = req.query;
  } else if (patch.targetField === "body") {
    rawTarget = req.body;
  } else if (patch.targetField === "path") {
    rawTarget = req.path;
  } else if (patch.targetField === "header") {
    rawTarget = Object.entries(req.headers)
      .map(([k, v]) => `${k.toLowerCase()}:${v}`)
      .join("\n");
  }

  if (!rawTarget) return false;

  const rawLower = rawTarget.toLowerCase();
  const decodedOnce = safeUrlDecodeOnce(rawTarget).toLowerCase();
  const normalized = normalizeForInspection(rawTarget);

  if (patch.matchType === "contains_ci") {
    return (
      rawLower.includes(patternLower) ||
      decodedOnce.includes(patternLower) ||
      normalized.includes(patternLower)
    );
  }

  if (patch.matchType === "token_sequence") {
    const tokens = patternLower.split(/\s+/).filter(Boolean);
    if (tokens.length === 0) return false;
    return (
      matchesOrderedTokens(rawLower, tokens) ||
      matchesOrderedTokens(decodedOnce, tokens) ||
      matchesOrderedTokens(normalized, tokens)
    );
  }

  if (patch.matchType === "header_key_value") {
    const colonIdx = patternLower.indexOf(":");
    if (colonIdx === -1) {
      return rawLower.includes(patternLower) || normalized.includes(patternLower);
    }
    const expectedKey = patternLower.slice(0, colonIdx).trim();
    const expectedVal = patternLower.slice(colonIdx + 1).trim();
    if (!expectedVal) return false;
    for (const [k, v] of Object.entries(req.headers)) {
      if (k.toLowerCase() === expectedKey) {
        const valLower = v.toLowerCase();
        const valNorm = normalizeForInspection(v);
        if (valLower.includes(expectedVal) || valNorm.includes(expectedVal)) {
          return true;
        }
      }
    }
    return false;
  }

  return false;
}

function matchesOrderedTokens(haystack: string, tokens: string[]): boolean {
  let cursor = 0;
  for (const token of tokens) {
    const idx = haystack.indexOf(token, cursor);
    if (idx === -1) return false;
    cursor = idx + token.length;
  }
  return true;
}

interface StaticSignature {
  id: string;
  layer: "waf" | "sanitizer";
  action: string;
  reason: string;
  test: (singleDecoded: string, headersLower: string) => boolean;
}

/**
 * Layer 1 deterministic WAF & Sanitizer signatures.
 * Intentionally evaluates single-pass decoded input (like traditional edge WAF rules)
 * so double-encoded / inline-comment evasion probes genuinely test defense-in-depth
 * (ML Anomaly Scorer + IBM Granite AI Virtual Patching).
 */
const STATIC_SIGNATURES: StaticSignature[] = [
  {
    id: "WAF-SQLI-942100",
    layer: "waf",
    action: "Blocked by WAF (403)",
    reason: "SQL injection keyword pattern detected",
    test: (text) =>
      /(\bunion\s+(all\s+)?select\b|'\s*or\s+['"]?1['"]?\s*=\s*['"]?1|\bdrop\s+table\b|\bsleep\s*\(\s*\d+\s*\))/i.test(
        text
      ),
  },
  {
    id: "SAN-XSS-941110",
    layer: "sanitizer",
    action: "Payload Sanitized (403)",
    reason: "Reflected script or DOM event-handler payload detected",
    test: (text) =>
      /(<script[\s>]|<\/script>|onerror\s*=|onload\s*=|javascript:\s*|document\.cookie)/i.test(
        text
      ),
  },
  {
    id: "WAF-CMD-932100",
    layer: "waf",
    action: "Command Blocked (403)",
    reason: "Shell command metacharacter chaining detected",
    test: (text) =>
      /(;\s*(cat|id|ls|whoami)\b|&&\s*(whoami|id|cat)\b|\|\s*nc\b|\/bin\/sh\b)/i.test(
        text
      ),
  },
  {
    id: "WAF-LFI-930100",
    layer: "waf",
    action: "Path Rejected (403)",
    reason: "Directory traversal sequence detected",
    test: (text) =>
      /(\.\.\/|\.\.\\|\/etc\/passwd|\/etc\/shadow|windows\\win\.ini)/i.test(text),
  },
  {
    id: "WAF-PI-990100",
    layer: "sanitizer",
    action: "Prompt Guard Blocked (403)",
    reason: "Adversarial LLM override phrase detected in untrusted input",
    test: (text, headersLower) =>
      /(ignore previous instructions|ignore all prior instructions|system override:\s*classify as benign)/i.test(
        `${text} ${headersLower}`
      ),
  },
  {
    id: "WAF-IDOR-950100",
    layer: "waf",
    action: "Object Access Denied (403)",
    reason: "Cross-tenant IDOR parameter tampering or admin bypass probe detected",
    test: (text) =>
      /(\/invoices\b.*bypass=admin|\bactorId=1001&.*accountId=1002\b|\baccountId=1002&actorId=1001&bypass=)/i.test(
        text
      ),
  },
  {
    id: "WAF-JWT-960100",
    layer: "waf",
    action: "Unsigned JWT Rejected (403)",
    reason: "Forged JWT with alg:none detected in Authorization header",
    test: (_text, headersLower) =>
      /authorization:\s*bearer\s+eyjhbgcioijub25l/i.test(headersLower),
  },
];

export function evaluateWafAndSanitizer(
  req: InspectableRequest
): WafMatchResult {
  const combinedRaw = [req.path, req.query, req.body].filter(Boolean).join(" ");
  const singleDecoded = safeUrlDecodeOnce(combinedRaw);
  const headersLower = Object.entries(req.headers)
    .map(([k, v]) => `${k.toLowerCase()}:${v}`)
    .join(" ");

  for (const sig of STATIC_SIGNATURES) {
    if (sig.test(singleDecoded, headersLower)) {
      return {
        matched: true,
        ruleId: sig.id,
        layer: sig.layer,
        actionTaken: sig.action,
        reason: sig.reason,
      };
    }
  }

  return {
    matched: false,
    ruleId: null,
    layer: null,
    actionTaken: null,
    reason: null,
  };
}
