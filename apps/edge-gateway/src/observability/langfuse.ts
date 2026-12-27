/**
 * SentinelLog — First-Class Langfuse Cloud v4 OpenTelemetry Tracer.
 *
 * Uses Langfuse Cloud's live v4 OpenTelemetry ingestion endpoint
 * (`POST /api/public/otel/v1/traces` with `x-langfuse-ingestion-version: 4`)
 * and `POST /api/public/scores` directly over Workers `fetch()` inside
 * `ctx.waitUntil()` — zero heavy Node SDK bundles, zero response latency impact.
 *
 * Generates standard 32-hex OpenTelemetry trace IDs and returns a
 * `LangfuseTraceRef` (including clickable deep link) surfaced in the
 * SentinelLog Forensic Drawer for every AI-triaged event.
 */

import type {
  AttackEvent,
  AttackVector,
  LangfuseTraceRef,
  RagMatch,
  TraceObservationPreview,
  TracePreviewResponse,
  TraceScorePreview,
} from "@sentinellog/shared";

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

export type WaitUntilContext = { waitUntil(promise: Promise<unknown>): void };

function randomHex(byteCount: number): string {
  const bytes = new Uint8Array(byteCount);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function normalizeBaseUrl(raw?: string): string {
  const base = (raw || "https://cloud.langfuse.com").trim().replace(/\/+$/, "");
  return base || "https://cloud.langfuse.com";
}

function cleanSecret(raw?: string): string {
  const trimmed = (raw ?? "").trim();
  const withoutKeyPrefix = trimmed.replace(/^LANGFUSE_[A-Z_]+=/, "").trim();
  return withoutKeyPrefix.replace(/^['"]|['"]$/g, "").trim();
}

export function isLangfuseConfigured(env: LangfuseEnvConfig): boolean {
  const pk = cleanSecret(env.LANGFUSE_PUBLIC_KEY);
  const sk = cleanSecret(env.LANGFUSE_SECRET_KEY);
  if (pk.length < 16 || sk.length < 20) return false;
  if (pk.includes("replace_me") || sk.includes("replace_me")) return false;
  return sk.startsWith("sk-");
}

export function buildLangfuseTraceUrl(
  env: LangfuseEnvConfig,
  traceId: string,
  configured: boolean
): string | null {
  if (!configured) return null;
  const base = normalizeBaseUrl(env.LANGFUSE_BASE_URL);
  const projectId = cleanSecret(env.LANGFUSE_PROJECT_ID);
  if (projectId && !projectId.includes("optional_")) {
    return `${base}/project/${encodeURIComponent(projectId)}/traces/${traceId}`;
  }
  return `${base}/trace/${traceId}`;
}

type OtlpAttrValue =
  | { stringValue: string }
  | { intValue: string }
  | { doubleValue: number }
  | { boolValue: boolean }
  | { arrayValue: { values: Array<{ stringValue: string }> } };

function strAttr(key: string, value: string): { key: string; value: OtlpAttrValue } {
  return { key, value: { stringValue: value } };
}

function intAttr(key: string, value: number): { key: string; value: OtlpAttrValue } {
  return { key, value: { intValue: String(Math.round(value)) } };
}

function boolAttr(key: string, value: boolean): { key: string; value: OtlpAttrValue } {
  return { key, value: { boolValue: value } };
}

function doubleAttr(key: string, value: number): { key: string; value: OtlpAttrValue } {
  return { key, value: { doubleValue: value } };
}

/**
 * Prepares the OpenTelemetry trace reference synchronously (so it persists in D1
 * and renders in the Forensic Drawer immediately) and dispatches OTLP/HTTP JSON
 * traces + ML anomaly score asynchronously via `ctx.waitUntil()`.
 */
export function recordLangfuseTrace(
  env: LangfuseEnvConfig,
  ctx: WaitUntilContext | undefined,
  payload: LangfuseTracePayload
): LangfuseTraceRef {
  // OpenTelemetry specification requires 16-byte (32 lowercase hex) traceId
  const traceId = randomHex(16);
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

  const rootSpanId = randomHex(8);
  const ragSpanId = randomHex(8);
  const genSpanId = randomHex(8);

  const endMs = Date.now();
  const safeLatency = Math.max(2, payload.latencyMs);
  const startMs = Math.max(0, endMs - safeLatency);
  const ragEndMs = Math.min(endMs, startMs + Math.max(1, Math.round(safeLatency * 0.15)));

  const startNano = (BigInt(startMs) * 1_000_000n).toString();
  const ragEndNano = (BigInt(ragEndMs) * 1_000_000n).toString();
  const endNano = (BigInt(endMs) * 1_000_000n).toString();

  const tags = [
    payload.attackType,
    payload.mitreTtp,
    payload.provider,
    payload.canaryExposed ? "canary-exposed" : "contained",
    payload.promptInjectionDetected ? "prompt-injection-guard" : "standard",
  ];

  const genAttributes = [
    strAttr("langfuse.observation.type", "generation"),
    strAttr("gen_ai.request.model", payload.model),
    strAttr("gen_ai.response.model", payload.model),
    strAttr("langfuse.observation.input", JSON.stringify(payload.sanitizedInput)),
    strAttr("langfuse.observation.output", JSON.stringify(payload.structuredOutput)),
    strAttr("langfuse.observation.metadata.provider", payload.provider),
    boolAttr("langfuse.observation.metadata.prompt_injection", payload.promptInjectionDetected),
  ];

  if (payload.promptTokens !== undefined) {
    genAttributes.push(intAttr("gen_ai.usage.input_tokens", payload.promptTokens));
  }
  if (payload.completionTokens !== undefined) {
    genAttributes.push(intAttr("gen_ai.usage.output_tokens", payload.completionTokens));
  }

  const otlpBody = {
    resourceSpans: [
      {
        resource: {
          attributes: [
            strAttr("service.name", "sentinellog-edge-gateway"),
            strAttr("deployment.environment", "production"),
          ],
        },
        scopeSpans: [
          {
            scope: {
              name: "sentinellog.soc",
              version: "1.0.0",
            },
            spans: [
              {
                traceId,
                spanId: rootSpanId,
                name: "sentinellog.soc-triage",
                kind: 1,
                startTimeUnixNano: startNano,
                endTimeUnixNano: endNano,
                attributes: [
                  strAttr("langfuse.observation.type", "agent"),
                  strAttr("langfuse.trace.name", "sentinellog.soc-triage"),
                  strAttr("session.id", payload.campaignId),
                  {
                    key: "langfuse.trace.tags",
                    value: {
                      arrayValue: {
                        values: tags.map((t) => ({ stringValue: t })),
                      },
                    },
                  },
                  strAttr("langfuse.trace.input", JSON.stringify(payload.sanitizedInput)),
                  strAttr("langfuse.trace.output", JSON.stringify(payload.structuredOutput)),
                  strAttr("langfuse.observation.input", JSON.stringify(payload.sanitizedInput)),
                  strAttr("langfuse.observation.output", JSON.stringify(payload.structuredOutput)),
                  strAttr("langfuse.observation.metadata.event_id", payload.eventId),
                  strAttr("langfuse.observation.metadata.stage1_layer", payload.stage1Layer),
                  strAttr("langfuse.observation.metadata.rag_source", payload.ragSource),
                  doubleAttr("langfuse.observation.metadata.ml_anomaly_score", payload.mlAnomalyScore),
                  boolAttr("langfuse.observation.metadata.evasion_enabled", payload.evasionEnabled),
                ],
              },
              {
                traceId,
                spanId: ragSpanId,
                parentSpanId: rootSpanId,
                name: "sentinellog.mitre-rag",
                kind: 3,
                startTimeUnixNano: startNano,
                endTimeUnixNano: ragEndNano,
                attributes: [
                  strAttr("langfuse.observation.type", "retriever"),
                  strAttr(
                    "langfuse.observation.input",
                    JSON.stringify({
                      attackType: payload.attackType,
                      ragSource: payload.ragSource,
                    })
                  ),
                  strAttr(
                    "langfuse.observation.output",
                    JSON.stringify({ matches: payload.ragMatches })
                  ),
                ],
              },
              {
                traceId,
                spanId: genSpanId,
                parentSpanId: rootSpanId,
                name: "sentinellog.granite-triage",
                kind: 3,
                startTimeUnixNano: ragEndNano,
                endTimeUnixNano: endNano,
                attributes: genAttributes,
              },
            ],
          },
        ],
      },
    ],
  };

  const base = normalizeBaseUrl(env.LANGFUSE_BASE_URL);
  const pk = cleanSecret(env.LANGFUSE_PUBLIC_KEY);
  const sk = cleanSecret(env.LANGFUSE_SECRET_KEY);
  const auth = btoa(`${pk}:${sk}`);

  const sendPromise = Promise.all([
    fetch(`${base}/api/public/otel/v1/traces`, {
      method: "POST",
      headers: {
        Authorization: `Basic ${auth}`,
        "Content-Type": "application/json",
        "x-langfuse-ingestion-version": "4",
      },
      body: JSON.stringify(otlpBody),
    }).then(async (res) => {
      if (!res.ok) {
        const errText = await res.text().catch(() => "");
        console.error(
          JSON.stringify({
            service: "sentinellog-edge-gateway",
            component: "langfuse-otel",
            message: "Langfuse OTLP trace ingestion returned non-OK status",
            status: res.status,
            detail: errText.slice(0, 240),
          })
        );
      }
    }),
    fetch(`${base}/api/public/scores`, {
      method: "POST",
      headers: {
        Authorization: `Basic ${auth}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        traceId,
        name: "ml_anomaly_score",
        value: payload.mlAnomalyScore,
        dataType: "NUMERIC",
        comment: `Stage 1 layer: ${payload.stage1Layer} | MITRE: ${payload.mitreTtp}`,
      }),
    }).then(async (res) => {
      if (!res.ok) {
        const errText = await res.text().catch(() => "");
        console.error(
          JSON.stringify({
            service: "sentinellog-edge-gateway",
            component: "langfuse-scores",
            message: "Langfuse score creation returned non-OK status",
            status: res.status,
            detail: errText.slice(0, 200),
          })
        );
      }
    }),
  ]).catch((err) => {
    console.error(
      JSON.stringify({
        service: "sentinellog-edge-gateway",
        component: "langfuse-otel",
        message: "Langfuse v4 OTLP trace dispatch failed",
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

const TRACE_ID_REGEX = /^[a-f0-9]{32}$/i;

function tryParseJsonValue(val: unknown): unknown {
  if (typeof val !== "string") return val ?? null;
  const trimmed = val.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      return JSON.parse(trimmed);
    } catch {
      return trimmed;
    }
  }
  return trimmed;
}

function buildFallbackTracePreview(
  env: LangfuseEnvConfig,
  traceId: string,
  event: AttackEvent | null
): TracePreviewResponse {
  const configured = isLangfuseConfigured(env);
  const lf = event?.aiAnalysis?.langfuse;
  const ai = event?.aiAnalysis;
  const totalLatencyMs = Math.max(1, lf?.latencyMs ?? event?.latencyMs ?? 12);
  const inputTokens = lf?.promptTokens ?? 0;
  const outputTokens = lf?.completionTokens ?? 0;
  const endIso = new Date().toISOString();
  const startIso = new Date(Date.now() - totalLatencyMs).toISOString();
  const ragEndIso = new Date(
    Date.now() - Math.round(totalLatencyMs * 0.85)
  ).toISOString();

  const observations: TraceObservationPreview[] = event
    ? [
        {
          id: `${traceId.slice(0, 14)}01`,
          parentObservationId: null,
          type: "AGENT",
          name: "sentinellog.soc-triage",
          startTime: startIso,
          endTime: endIso,
          durationMs: totalLatencyMs,
          offsetPct: 0,
          widthPct: 100,
          inputUsage: 0,
          outputUsage: 0,
          totalUsage: 0,
          input: {
            attackType: event.attackType,
            path: event.targetPath,
            mlAnomalyScore: event.mlAnomalyScore,
            canaryExposed: event.canaryExposed,
          },
          output: {
            mitreTtp: ai?.mitreTtp ?? event.mitreTtp,
            severity: ai?.severity ?? "HIGH",
            promptInjectionDetected: ai?.promptInjectionDetected ?? false,
            hasSuggestedPatch: Boolean(ai?.suggestedPatch),
          },
          metadata: {
            event_id: event.id,
            stage1_layer: event.stage1Layer,
            evasion_enabled: event.evasionEnabled,
            ml_anomaly_score: event.mlAnomalyScore,
          },
        },
        {
          id: `${traceId.slice(0, 14)}02`,
          parentObservationId: `${traceId.slice(0, 14)}01`,
          type: "RETRIEVER",
          name: "sentinellog.mitre-rag",
          startTime: startIso,
          endTime: ragEndIso,
          durationMs: Math.max(1, Math.round(totalLatencyMs * 0.15)),
          offsetPct: 0,
          widthPct: 15,
          inputUsage: 0,
          outputUsage: 0,
          totalUsage: 0,
          input: { attackType: event.attackType },
          output: { matches: ai?.ragMatches ?? [] },
          metadata: { rag_source: "vectorize" },
        },
        {
          id: `${traceId.slice(0, 14)}03`,
          parentObservationId: `${traceId.slice(0, 14)}01`,
          type: "GENERATION",
          name: "sentinellog.granite-triage",
          startTime: ragEndIso,
          endTime: endIso,
          durationMs: Math.max(1, Math.round(totalLatencyMs * 0.85)),
          offsetPct: 15,
          widthPct: 85,
          inputUsage: inputTokens,
          outputUsage: outputTokens,
          totalUsage: inputTokens + outputTokens,
          input: {
            attackType: event.attackType,
            path: event.targetPath,
            mlAnomalyScore: event.mlAnomalyScore,
          },
          output: {
            threatSummary: ai?.threatSummary ?? event.actionTaken,
            mitreTtp: ai?.mitreTtp ?? event.mitreTtp,
            suggestedPatch: ai?.suggestedPatch ?? null,
          },
          metadata: {
            provider: lf?.provider ?? event.aiProvider ?? "cf-ibm-granite-4.0",
            model: lf?.model ?? "@cf/ibm-granite/granite-4.0-h-micro",
          },
        },
      ]
    : [];

  return {
    traceId,
    source: "local_event_fallback",
    fetchedAt: new Date().toISOString(),
    langfuseUrl: buildLangfuseTraceUrl(env, traceId, configured),
    projectId: cleanSecret(env.LANGFUSE_PROJECT_ID) || null,
    sessionId: event?.campaignId ?? null,
    environment: "production",
    model: lf?.model ?? "@cf/ibm-granite/granite-4.0-h-micro",
    provider: lf?.provider ?? event?.aiProvider ?? "cf-ibm-granite-4.0",
    totalLatencyMs,
    inputTokens,
    outputTokens,
    totalTokens: inputTokens + outputTokens,
    tags: event
      ? [
          event.attackType,
          ai?.mitreTtp ?? event.mitreTtp ?? "T1190",
          event.canaryExposed ? "canary-exposed" : "contained",
        ]
      : [],
    observations,
    scores: event
      ? [
          {
            id: `local-${event.id}`,
            name: "ml_anomaly_score",
            value: event.mlAnomalyScore,
            comment: `Stage 1 layer: ${event.stage1Layer}`,
          },
        ]
      : [],
  };
}

interface RawLangfuseObservation {
  id: string;
  parentObservationId?: string | null;
  type?: string;
  name?: string;
  startTime?: string;
  endTime?: string | null;
  projectId?: string | null;
  sessionId?: string | null;
  environment?: string | null;
  input?: unknown;
  output?: unknown;
  metadata?: Record<string, unknown> | null;
  inputUsage?: number | null;
  outputUsage?: number | null;
  totalUsage?: number | null;
  isRootObservation?: boolean;
}

/**
 * Server-side read-only proxy fetching real Langfuse Cloud v4 observations &
 * v3 scores for a trace ID so public portfolio visitors can inspect live traces
 * in a modal without hitting a Langfuse login wall or exposing API keys.
 */
export async function fetchLangfuseTracePreview(
  env: LangfuseEnvConfig,
  traceId: string,
  fallbackEvent: AttackEvent | null
): Promise<TracePreviewResponse> {
  const configured = isLangfuseConfigured(env);
  if (!configured || !TRACE_ID_REGEX.test(traceId)) {
    return buildFallbackTracePreview(env, traceId, fallbackEvent);
  }

  const base = normalizeBaseUrl(env.LANGFUSE_BASE_URL);
  const pk = cleanSecret(env.LANGFUSE_PUBLIC_KEY);
  const sk = cleanSecret(env.LANGFUSE_SECRET_KEY);
  const auth = btoa(`${pk}:${sk}`);
  const headers = { Authorization: `Basic ${auth}`, Accept: "application/json" };

  try {
    const [obsRes, scoreRes] = await Promise.all([
      fetch(
        `${base}/api/public/v2/observations?traceId=${encodeURIComponent(
          traceId
        )}&fields=core,basic,usage,io,metadata`,
        { headers }
      ),
      fetch(
        `${base}/api/public/v3/scores?traceId=${encodeURIComponent(traceId)}`,
        { headers }
      ).catch(() => null),
    ]);

    if (!obsRes.ok) {
      return buildFallbackTracePreview(env, traceId, fallbackEvent);
    }

    const obsJson = (await obsRes.json().catch(() => null)) as {
      data?: RawLangfuseObservation[];
    } | null;
    const rawObs = obsJson?.data ?? [];

    if (rawObs.length === 0) {
      return buildFallbackTracePreview(env, traceId, fallbackEvent);
    }

    // Sort root first, then chronologically by startTime
    const sorted = [...rawObs].sort((a, b) => {
      if (a.isRootObservation && !b.isRootObservation) return -1;
      if (!a.isRootObservation && b.isRootObservation) return 1;
      const aTs = a.startTime ? Date.parse(a.startTime) : 0;
      const bTs = b.startTime ? Date.parse(b.startTime) : 0;
      return aTs - bTs;
    });

    const startTimes = sorted
      .map((o) => (o.startTime ? Date.parse(o.startTime) : NaN))
      .filter((n) => Number.isFinite(n));
    const endTimes = sorted
      .map((o) => (o.endTime ? Date.parse(o.endTime) : NaN))
      .filter((n) => Number.isFinite(n));

    const minStart = startTimes.length > 0 ? Math.min(...startTimes) : Date.now();
    const maxEnd =
      endTimes.length > 0 ? Math.max(...endTimes) : minStart + 1;
    const totalWindowMs = Math.max(1, maxEnd - minStart);

    let inputTokens = 0;
    let outputTokens = 0;
    let totalTokens = 0;
    let model = "@cf/ibm-granite/granite-4.0-h-micro";
    let provider = fallbackEvent?.aiProvider ?? "cf-ibm-granite-4.0";
    let tags: string[] = [];
    let sessionId: string | null = fallbackEvent?.campaignId ?? null;
    let projectId: string | null = cleanSecret(env.LANGFUSE_PROJECT_ID) || null;
    let environment = "production";

    const observations: TraceObservationPreview[] = sorted.map((obs) => {
      const sMs = obs.startTime ? Date.parse(obs.startTime) : minStart;
      const eMs = obs.endTime ? Date.parse(obs.endTime) : sMs;
      const durationMs = Math.max(0, Math.round(eMs - sMs));
      const offsetPct = Number(
        Math.min(99, Math.max(0, ((sMs - minStart) / totalWindowMs) * 100)).toFixed(1)
      );
      const widthPct = Number(
        Math.min(
          100 - offsetPct,
          Math.max(2, (durationMs / totalWindowMs) * 100)
        ).toFixed(1)
      );

      const inU = obs.inputUsage ?? 0;
      const outU = obs.outputUsage ?? 0;
      const totU = obs.totalUsage ?? inU + outU;
      inputTokens += inU;
      outputTokens += outU;
      totalTokens += totU;

      const meta = (obs.metadata ?? {}) as Record<string, unknown>;
      if (typeof meta["attributes.gen_ai.request.model"] === "string") {
        model = meta["attributes.gen_ai.request.model"];
      }
      if (typeof meta.provider === "string") {
        provider = meta.provider;
      }
      if (Array.isArray(meta["attributes.langfuse.trace.tags"])) {
        tags = meta["attributes.langfuse.trace.tags"].map(String);
      }
      if (obs.sessionId) sessionId = obs.sessionId;
      if (obs.projectId) projectId = obs.projectId;
      if (obs.environment) environment = obs.environment;

      // Filter internal noisy scope keys from user-facing metadata map
      const cleanMeta: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(meta)) {
        if (
          k.startsWith("scope.") ||
          k === "attributes.langfuse.observation.type" ||
          k === "attributes.langfuse.trace.tags"
        ) {
          continue;
        }
        const label = k
          .replace(/^attributes\./, "")
          .replace(/^resourceAttributes\./, "");
        cleanMeta[label] = v;
      }

      return {
        id: obs.id,
        parentObservationId: obs.parentObservationId ?? null,
        type: obs.type ?? "SPAN",
        name: obs.name ?? obs.id,
        startTime: obs.startTime ?? new Date(minStart).toISOString(),
        endTime: obs.endTime ?? new Date(maxEnd).toISOString(),
        durationMs,
        offsetPct,
        widthPct,
        inputUsage: inU,
        outputUsage: outU,
        totalUsage: totU,
        input: tryParseJsonValue(obs.input),
        output: tryParseJsonValue(obs.output),
        metadata: cleanMeta,
      };
    });

    const scores: TraceScorePreview[] = [];
    if (scoreRes && scoreRes.ok) {
      const scoreJson = (await scoreRes.json().catch(() => null)) as {
        data?: Array<{
          id?: string;
          name?: string;
          value?: number;
          comment?: string | null;
        }>;
      } | null;
      for (const s of scoreJson?.data ?? []) {
        if (typeof s.name === "string" && typeof s.value === "number") {
          scores.push({
            id: s.id ?? crypto.randomUUID(),
            name: s.name,
            value: s.value,
            comment: s.comment ?? null,
          });
        }
      }
    }

    // If score hasn't surfaced in v3/scores yet, pull ml_anomaly_score from root metadata
    if (scores.length === 0) {
      const rootMeta = observations[0]?.metadata ?? {};
      const mlVal = rootMeta.ml_anomaly_score;
      if (typeof mlVal === "number") {
        scores.push({
          id: `meta-ml-${traceId.slice(0, 8)}`,
          name: "ml_anomaly_score",
          value: mlVal,
          comment: `Stage 1 layer: ${String(rootMeta.stage1_layer ?? "unknown")}`,
        });
      }
    }

    return {
      traceId,
      source: "langfuse_live",
      fetchedAt: new Date().toISOString(),
      langfuseUrl: buildLangfuseTraceUrl(env, traceId, configured),
      projectId,
      sessionId,
      environment,
      model,
      provider,
      totalLatencyMs: totalWindowMs,
      inputTokens,
      outputTokens,
      totalTokens,
      tags,
      observations,
      scores,
    };
  } catch (err) {
    console.error(
      JSON.stringify({
        service: "sentinellog-edge-gateway",
        component: "langfuse-preview",
        message: "Failed to fetch live Langfuse observations; returning snapshot",
        error: err instanceof Error ? err.message : String(err),
      })
    );
    return buildFallbackTracePreview(env, traceId, fallbackEvent);
  }
}
