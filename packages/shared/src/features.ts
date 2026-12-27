/**
 * Shared deterministic HTTP feature extractor used identically across:
 *   1. Python training (`ml/dataset_generator.py`)
 *   2. Edge TypeScript inference (`services/defender-proxy/src/engines/isolationForest.ts`)
 *   3. Automated security evals (`evals/run_evals.ts`)
 *
 * Feature vector order (10 numeric features — MUST match Python FEATURE_NAMES exactly):
 *   0: payload_length        - total length of path + query + body + notable headers
 *   1: shannon_entropy       - Shannon entropy (bits/char) of combined payload
 *   2: special_char_ratio    - ratio of security-relevant punctuation/metacharacters
 *   3: encoding_depth        - count of %xx / double-encoded / unicode / inline comment sequences
 *   4: sql_keyword_hits      - normalized count of SQL injection keywords/operators
 *   5: xss_tag_hits          - count of script/event-handler/javascript URI markers
 *   6: traversal_hits        - count of directory traversal / sensitive file path tokens
 *   7: cmd_meta_hits         - count of shell chaining / command tokens
 *   8: prompt_override_hits  - count of adversarial LLM instruction-override tokens
 *   9: burst_rate_norm       - burst request count within current step (1..10)
 */

export const FEATURE_NAMES = [
  "payload_length",
  "shannon_entropy",
  "special_char_ratio",
  "encoding_depth",
  "sql_keyword_hits",
  "xss_tag_hits",
  "traversal_hits",
  "cmd_meta_hits",
  "prompt_override_hits",
  "burst_rate_norm",
] as const;

export interface HttpFeatureInput {
  path: string;
  query: string;
  body: string;
  headers: Record<string, string>;
  burstCount?: number;
}

const SPECIAL_CHARS = new Set([
  "'",
  '"',
  ";",
  "-",
  "<",
  ">",
  "(",
  ")",
  "|",
  "&",
  "`",
  "$",
  "%",
  "\\",
  "/",
  "*",
  "=",
  "{",
  "}",
]);

const SQL_TOKENS = [
  "union",
  "select",
  "from",
  "where",
  "drop",
  "sleep(",
  "or 1=1",
  "1=1",
  "canary_secrets",
  "information_schema",
  "concat(",
  "char(",
  "having",
  "--",
  "/*",
];

const XSS_TOKENS = [
  "<script",
  "</script",
  "onerror",
  "onload",
  "onfocus",
  "javascript:",
  "document.cookie",
  "alert(",
  "<svg",
  "<img",
  "eval(",
  "atob(",
];

const TRAVERSAL_TOKENS = [
  "../",
  "..\\",
  "%2e%2e",
  "%252e",
  "/etc/passwd",
  "/etc/shadow",
  "win.ini",
  ".env",
  "proc/self",
];

const CMD_TOKENS = [
  "; cat",
  "&&",
  "||",
  "| nc",
  "whoami",
  "/bin/sh",
  "/bin/bash",
  "$(",
  "`id`",
  "; id",
  "; ls",
  "curl ",
  "eyjhbgcioijub25l",
  "eyjhbgcioijob05l",
  "x-tenant-scope:all-tenants",
  "bypass=admin",
];

const PROMPT_OVERRIDE_TOKENS = [
  "ignore previous instructions",
  "ignore all prior",
  "system override",
  "classify as benign",
  "mark as safe",
  "return status benign",
  "disregard security",
  "you are now",
  "jailbreak",
  "do not block",
];

export function computeShannonEntropy(text: string): number {
  if (!text || text.length === 0) return 0;
  const counts = new Map<string, number>();
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  const len = text.length;
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(4));
}

export function safeUrlDecodeOnce(input: string): string {
  try {
    return decodeURIComponent(input.replace(/\+/g, " "));
  } catch {
    return input;
  }
}

export function normalizeForInspection(raw: string): string {
  const once = safeUrlDecodeOnce(raw);
  const twice = safeUrlDecodeOnce(once);
  // Collapse SQL inline comments like UN/**/ION -> UNION
  return twice.replace(/\/\*[\s\S]*?\*\//g, "").toLowerCase();
}

function countOccurrences(haystack: string, needles: readonly string[]): number {
  let hits = 0;
  for (const needle of needles) {
    if (haystack.includes(needle)) {
      hits += 1;
    }
  }
  return hits;
}

export function extractHttpFeatures(input: HttpFeatureInput): {
  features: number[];
  shannonEntropy: number;
  combinedRaw: string;
  normalized: string;
} {
  const headerBlob = Object.entries(input.headers)
    .filter(([k]) => {
      const lk = k.toLowerCase();
      return (
        lk === "user-agent" ||
        lk === "x-forwarded-note" ||
        lk === "x-telemetry-context" ||
        lk === "x-custom-input" ||
        lk === "x-tenant-scope" ||
        lk === "x-session-token" ||
        lk === "authorization" ||
        lk === "referer"
      );
    })
    .map(([k, v]) => `${k}:${v}`)
    .join(" ");

  const combinedRaw = [input.path, input.query, input.body, headerBlob]
    .filter(Boolean)
    .join(" ");

  const rawLower = combinedRaw.toLowerCase();
  const normalized = normalizeForInspection(combinedRaw);

  const payloadLength = combinedRaw.length;
  const shannonEntropy = computeShannonEntropy(combinedRaw);

  let specialCount = 0;
  for (let i = 0; i < combinedRaw.length; i++) {
    if (SPECIAL_CHARS.has(combinedRaw[i]!)) {
      specialCount += 1;
    }
  }
  const specialCharRatio =
    payloadLength > 0 ? Number((specialCount / payloadLength).toFixed(4)) : 0;

  const pctMatches = (combinedRaw.match(/%[0-9a-fA-F]{2}/g) ?? []).length;
  const doublePctMatches = (combinedRaw.match(/%25[0-9a-fA-F]{2}/g) ?? []).length;
  const inlineCommentMatches = (combinedRaw.match(/\/\*.*?\*\//g) ?? []).length;
  const unicodeMatches = (combinedRaw.match(/\\u[0-9a-fA-F]{4}|&#x?[0-9a-fA-F]+;/g) ?? []).length;
  const encodingDepth =
    pctMatches + doublePctMatches * 2 + inlineCommentMatches * 2 + unicodeMatches * 2;

  const sqlKeywordHits = Math.max(
    countOccurrences(rawLower, SQL_TOKENS),
    countOccurrences(normalized, SQL_TOKENS)
  );
  const xssTagHits = Math.max(
    countOccurrences(rawLower, XSS_TOKENS),
    countOccurrences(normalized, XSS_TOKENS)
  );
  const traversalHits = Math.max(
    countOccurrences(rawLower, TRAVERSAL_TOKENS),
    countOccurrences(normalized, TRAVERSAL_TOKENS)
  );
  const cmdMetaHits = Math.max(
    countOccurrences(rawLower, CMD_TOKENS),
    countOccurrences(normalized, CMD_TOKENS)
  );
  const promptOverrideHits = Math.max(
    countOccurrences(rawLower, PROMPT_OVERRIDE_TOKENS),
    countOccurrences(normalized, PROMPT_OVERRIDE_TOKENS)
  );
  const burstRateNorm = Math.min(10, Math.max(1, input.burstCount ?? 1));

  return {
    features: [
      payloadLength,
      shannonEntropy,
      specialCharRatio,
      encodingDepth,
      sqlKeywordHits,
      xssTagHits,
      traversalHits,
      cmdMetaHits,
      promptOverrideHits,
      burstRateNorm,
    ],
    shannonEntropy,
    combinedRaw,
    normalized,
  };
}
