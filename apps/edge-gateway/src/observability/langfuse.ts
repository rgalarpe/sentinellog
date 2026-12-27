/**
 * SentinelLog — First-Class Langfuse Cloud Observability Tracer.
 *
 * Uses Langfuse's lightweight REST ingestion API (`/api/public/ingestion`) directly
 * over Workers `fetch()` inside `ctx.waitUntil()` so traces add zero latency to
 * live threat responses and require zero heavy Node SDK bundles.
 *
 * Returns a `LangfuseTraceRef` (including traceId and direct Langfuse Cloud trace URL)
 * surfaced in the SentinelLog Forensic Drawer for every AI-triaged event.
 */

import type { AttackVector, LangfuseTraceRef, RagMatch } from "@sentinellog/shared";

export interface LangfuseEnvConfig {
  LANGFUSE_PUBLIC_KEY?: string;
  LANGFUSE_SECRET_KEY?: string;
  LANGFUSE_BASE_URL?: string;
  LANGFUSE_PROJECT_ID?: string;
}

export interface LangfuseTracePayload {
  eventId: string;
  campaignId: string;
  attackType: AttackVector;
  mitreTtp: string;
  provider: string;
  model: string;
  stage1Layer: string;
  mlAnomalyScore: number;
  canaryExposed: boolean;
  evasionEnabled: boolean;
  promptInjectionDetected: boolean;
  ragSource: string;
  ragMatches: RagMatch[];
  sanitizedInput: Record<string, unknown>;
  structuredOutput: Record<string, unknown>;
  latencyMs: number;
  promptTokens?: number;
  completionTokens?: number;
}

function normalizeBaseUrl(raw?: string): string {
  const base = (raw || "https://cloud.langfuse.com").trim().replace(/\/+$/, "");
  return base || "https://cloud.langfuse.com";
}

export function isLangfuseConfigured(env: LangfuseEnvConfig): boolean {
  const pk = (env.LANGFUSE_PUBLIC_KEY ?? "").trim();
  const sk = (env.LANGFUSE_SECRET_KEY ?? "").trim();
  if (!pk || !sk) return false;
  if (pk.includes("replace_me") || sk.includes("replace_me")) return false;
  return pk.startsWith("pk-") && sk.startsWith("sk-");
}

export function buildLangfuseTraceUrl(
  env: LangfuseEnvConfig,
  traceId: string,
  configured: boolean
): string | null {
  if (!configured) return null;
  const base = normalizeBaseUrl(env.LANGFUSE_BASE_URL);
  const projectId = (env.LANGFUSE_PROJECT_ID ?? "").trim();
  if (projectId && !projectId.includes("optional_")) {
    return `${base}/project/${encodeURIComponent(projectId)}/traces/${traceId}`;
  }
  return `${base}/trace/${traceId}`;
}

/**
 * Prepares the trace reference synchronously (so it can be persisted in D1 and
 * returned to the Forensic Drawer immediately) and schedules non-blocking
 * Langfuse Cloud ingestion via `ctx.waitUntil()`.
 */
export type WaitUntilContext = { waitUntil(promise: Promise<unknown>): void };

export function recordLangfuseTrace(
  env: LangfuseEnvConfig,
  ctx: WaitUntilContext | undefined,
  payload: LangfuseTracePayload
): LangfuseTraceRef {
  const traceId = crypto.randomUUID();
  const configured = isLangfuseConfigured(env);
  const traceUrl = buildLangfuseTraceUrl(env, traceId, configured);

  const traceRef: LangfuseTraceRef = {
    traceId,
    traceUrl,
    configured,
    provider: payload.provider,
    model: payload.model,
    latencyMs: payload.latencyMs,
    promptTokens: payload.promptTokens,
    completionTokens: payload.completionTokens,
  };

  if (!configured) {
    return traceRef;
  }

  const nowIso = new Date().toISOString();
  const startIso = new Date(
    Math.max(0, Date.now() - Math.max(1, payload.latencyMs))
  ).toISOString();

  const batchBody = {
    batch: [
      {
        id: crypto.randomUUID(),
        timestamp: nowIso,
        type: "trace-create",
        body: {
          id: traceId,
          timestamp: startIso,
          name: "sentinellog.soc-triage",
          sessionId: payload.campaignId,
          input: payload.sanitizedInput,
          output: payload.structuredOutput,
          tags: [
            payload.attackType,
            payload.mitreTtp,
            payload.provider,
            payload.canaryExposed ? "canary-exposed" : "contained",
            payload.promptInjectionDetected ? "prompt-injection-guard" : "standard",
          ],
          metadata: {
            eventId: payload.eventId,
            stage1Layer: payload.stage1Layer,
            mlAnomalyScore: payload.mlAnomalyScore,
            evasionEnabled: payload.evasionEnabled,
            ragSource: payload.ragSource,
          },
        },
      },
      {
        id: crypto.randomUUID(),
        timestamp: nowIso,
        type: "span-create",
        body: {
          id: crypto.randomUUID(),
          traceId,
          name: "sentinellog.mitre-rag",
          startTime: startIso,
          endTime: nowIso,
          input: { attackType: payload.attackType, ragSource: payload.ragSource },
          output: { matches: payload.ragMatches },
        },
      },
      {
        id: crypto.randomUUID(),
        timestamp: nowIso,
        type: "generation-create",
        body: {
          id: crypto.randomUUID(),
          traceId,
          name: "sentinellog.granite-triage",
          model: payload.model,
          startTime: startIso,
          endTime: nowIso,
          input: payload.sanitizedInput,
          output: payload.structuredOutput,
          usage:
            payload.promptTokens !== undefined ||
            payload.completionTokens !== undefined
              ? {
                  input: payload.promptTokens ?? 0,
                  output: payload.completionTokens ?? 0,
                  total:
                    (payload.promptTokens ?? 0) +
                    (payload.completionTokens ?? 0),
                }
              : undefined,
        },
      },
      {
        id: crypto.randomUUID(),
        timestamp: nowIso,
        type: "score-create",
        body: {
          id: crypto.randomUUID(),
          traceId,
          name: "ml_anomaly_score",
          value: payload.mlAnomalyScore,
          comment: `Stage 1 layer: ${payload.stage1Layer}`,
        },
      },
    ],
  };

  const base = normalizeBaseUrl(env.LANGFUSE_BASE_URL);
  const auth = btoa(`${env.LANGFUSE_PUBLIC_KEY}:${env.LANGFUSE_SECRET_KEY}`);

  const sendPromise = fetch(`${base}/api/public/ingestion`, {
    method: "POST",
    headers: {
      Authorization: `Basic ${auth}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(batchBody),
  })
    .then(async (res) => {
      if (!res.ok) {
        const errText = await res.text().catch(() => "");
        console.error(
          JSON.stringify({
            service: "sentinellog-edge-gateway",
            component: "langfuse",
            message: "Langfuse ingestion returned non-OK status",
            status: res.status,
            detail: errText.slice(0, 200),
          })
        );
      }
    })
    .catch((err) => {
      console.error(
        JSON.stringify({
          service: "sentinellog-edge-gateway",
          component: "langfuse",
          message: "Langfuse ingestion failed",
          error: err instanceof Error ? err.message : String(err),
        })
      );
    });

  if (ctx) {
    ctx.waitUntil(sendPromise);
  } else {
    void sendPromise;
  }

  return traceRef;
}
