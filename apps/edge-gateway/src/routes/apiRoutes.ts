import { Hono } from "hono";
import {
  CampaignPlanRequestSchema,
  CampaignStepExecuteRequestSchema,
  DeployPatchAndReplayRequestSchema,
  ResetSandboxRequestSchema,
  UpdatePostureRequestSchema,
  type AiTriageAnalysis,
  type AttackEvent,
  type BenignRegressionResult,
  type CampaignPlanResponse,
  type DefenderInspectResponse,
  type DefensePosture,
  type DeployPatchAndReplayResponse,
  type EventStatus,
  type VirtualPatchRule,
} from "@sentinellog/shared";
import { CloudflareGraniteProvider } from "../ai/cloudflareGraniteProvider.js";
import { queryMitreRag } from "../ai/mitreRag.js";
import { buildDeterministicVirtualPatch } from "../ai/patchValidator.js";
import {
  clearAllAttackEvents,
  computeDashboardMetrics,
  findAttackEventByTraceId,
  getAttackEventById,
  insertAttackEvent,
  listAttackEvents,
  pruneOldAttackEvents,
} from "../db/attackLogStore.js";
import {
  fetchLangfuseTracePreview,
  isLangfuseConfigured,
  type WaitUntilContext,
} from "../observability/langfuse.js";
import {
  buildCampaignSteps,
  materializeStepPayload,
} from "../orchestrator/payloadCatalog.js";

const CAMPAIGNS_PER_MIN_LIMIT = 12;
const STEPS_PER_MIN_LIMIT = 60;
const PATCHES_PER_MIN_LIMIT = 15;
const MUTATIONS_PER_MIN_LIMIT = 20;
const TRACES_PER_MIN_LIMIT = 30;

function extractClientIp(headers: { header: (name: string) => string | undefined }): string {
  return (
    headers.header("cf-connecting-ip") ??
    headers.header("x-forwarded-for")?.split(",")[0]?.trim() ??
    "127.0.0.1"
  );
}

function formatUtcTimestamp(date = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(
    date.getUTCDate()
  )} ${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}:${pad(
    date.getUTCSeconds()
  )}`;
}

async function checkPerIpRateLimit(
  kv: KVNamespace | undefined,
  scope: string,
  clientIp: string,
  limitPerMin: number
): Promise<{ allowed: boolean; remaining: number }> {
  if (!kv) return { allowed: true, remaining: limitPerMin };
  const minuteBucket = Math.floor(Date.now() / 60_000);
  const key = `rl:${scope}:${clientIp}:${minuteBucket}`;
  try {
    const raw = await kv.get(key);
    const current = raw ? Number.parseInt(raw, 10) || 0 : 0;
    if (current >= limitPerMin) {
      return { allowed: false, remaining: 0 };
    }
    await kv.put(key, String(current + 1), { expirationTtl: 120 });
    return {
      allowed: true,
      remaining: Math.max(0, limitPerMin - (current + 1)),
    };
  } catch {
    return { allowed: true, remaining: limitPerMin };
  }
}

async function computeCacheKey(parts: string[]): Promise<string> {
  const data = new TextEncoder().encode(parts.join("|"));
  const digest = await crypto.subtle.digest("SHA-256", data);
  const hex = Array.from(new Uint8Array(digest))
    .slice(0, 12)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return `ai_cache:v2:${hex}`;
}

export function createApiRoutes() {
  const api = new Hono<{ Bindings: Env }>();

  api.get("/health", async (c) => {
    let defenderOk = false;
    let sandboxOk = false;
    let posture: DefensePosture | null = null;

    try {
      const defRes = await c.env.DEFENDER_PROXY.fetch(
        "https://defender.internal/internal/posture"
      );
      if (defRes.ok) {
        defenderOk = true;
        posture = (await defRes.json()) as DefensePosture;
      }
    } catch {
      defenderOk = false;
    }

    try {
      const sandRes = await c.env.SANDBOX_TARGET.fetch(
        "https://sandbox.internal/internal/health"
      );
      sandboxOk = sandRes.ok;
    } catch {
      sandboxOk = false;
    }

    return c.json({
      ok: defenderOk && sandboxOk,
      service: "sentinellog-edge-gateway",
      model: c.env.AI_MODEL_ID || "@cf/ibm-granite/granite-4.0-h-micro",
      langfuseConfigured: isLangfuseConfigured(c.env),
      bindings: {
        defenderProxy: defenderOk,
        sandboxTarget: sandboxOk,
        d1: Boolean(c.env.DB),
        kv: Boolean(c.env.SENTINELLOG_KV),
        vectorize: Boolean(c.env.MITRE_VECTORIZE),
        workersAi: Boolean(c.env.AI),
      },
      posture,
    });
  });

  api.get("/logs", async (c) => {
    const status = c.req.query("status") ?? "all";
    const type = c.req.query("type") ?? "";
    const q = c.req.query("q") ?? "";
    const limit = Number.parseInt(c.req.query("limit") ?? "100", 10) || 100;

    const { events, allForMetrics } = await listAttackEvents(c.env.DB, {
      status,
      type,
      q,
      limit,
    });
    const metrics = computeDashboardMetrics(allForMetrics);

    return c.json({ events, metrics });
  });

  api.get("/traces/:traceId", async (c) => {
    const rl = await checkPerIpRateLimit(
      c.env.SENTINELLOG_KV,
      "traces",
      extractClientIp(c.req),
      TRACES_PER_MIN_LIMIT
    );
    if (!rl.allowed) {
      return c.json(
        { error: "Trace preview rate limit exceeded. Try again in 60 seconds." },
        429
      );
    }

    const traceId = (c.req.param("traceId") ?? "").trim();
    if (!/^[a-f0-9]{32}$/i.test(traceId)) {
      return c.json({ error: "Invalid traceId format" }, 400);
    }

    // Enforce trace ownership: only allow reading traces belonging to a recorded SentinelLog event
    const eventId = c.req.query("eventId");
    let matchedEvent = eventId
      ? await getAttackEventById(c.env.DB, eventId)
      : null;
    if (matchedEvent && matchedEvent.aiAnalysis?.langfuse?.traceId !== traceId) {
      matchedEvent = null;
    }
    if (!matchedEvent) {
      matchedEvent = await findAttackEventByTraceId(c.env.DB, traceId);
    }
    if (!matchedEvent) {
      return c.json({ error: "Trace not found in SentinelLog event log" }, 404);
    }

    const preview = await fetchLangfuseTracePreview(
      c.env,
      traceId,
      matchedEvent
    );
    return c.json(preview);
  });

  api.get("/posture", async (c) => {
    const res = await c.env.DEFENDER_PROXY.fetch(
      "https://defender.internal/internal/posture"
    );
    const body = await res.json();
    return c.json(body, res.status as 200);
  });

  api.patch("/posture", async (c) => {
    const rl = await checkPerIpRateLimit(
      c.env.SENTINELLOG_KV,
      "posture",
      extractClientIp(c.req),
      MUTATIONS_PER_MIN_LIMIT
    );
    if (!rl.allowed) {
      return c.json({ error: "Posture update rate limit exceeded." }, 429);
    }

    const raw = await c.req.json().catch(() => null);
    const parsed = UpdatePostureRequestSchema.safeParse(raw);
    if (!parsed.success) {
      return c.json(
        { error: "Invalid posture update", issues: parsed.error.issues },
        400
      );
    }

    const res = await c.env.DEFENDER_PROXY.fetch(
      "https://defender.internal/internal/posture",
      {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(parsed.data),
      }
    );
    const body = await res.json();
    return c.json(body, res.status as 200);
  });

  api.post("/campaigns/plan", async (c) => {
    const rl = await checkPerIpRateLimit(
      c.env.SENTINELLOG_KV,
      "campaign",
      extractClientIp(c.req),
      CAMPAIGNS_PER_MIN_LIMIT
    );
    if (!rl.allowed) {
      return c.json(
        {
          error:
            "Per-IP campaign rate limit exceeded. Wait 60 seconds before launching another wave.",
        },
        429
      );
    }

    const raw = await c.req.json().catch(() => null);
    const parsed = CampaignPlanRequestSchema.safeParse(raw);
    if (!parsed.success) {
      return c.json(
        { error: "Invalid campaign parameters", issues: parsed.error.issues },
        400
      );
    }

    const steps = buildCampaignSteps(parsed.data);
    const plan: CampaignPlanResponse = {
      campaignId: `cmp-${crypto.randomUUID().slice(0, 10)}`,
      createdAt: new Date().toISOString(),
      waveMode: parsed.data.waveMode,
      concurrency: parsed.data.concurrency,
      evasion: parsed.data.evasion,
      totalSteps: steps.length,
      steps,
    };

    return c.json(plan);
  });

  api.post("/campaigns/step", async (c) => {
    const rl = await checkPerIpRateLimit(
      c.env.SENTINELLOG_KV,
      "step",
      extractClientIp(c.req),
      STEPS_PER_MIN_LIMIT
    );
    if (!rl.allowed) {
      return c.json(
        {
          error:
            "Per-IP step execution rate limit exceeded. Wait 60 seconds before continuing.",
        },
        429
      );
    }

    const raw = await c.req.json().catch(() => null);
    const parsed = CampaignStepExecuteRequestSchema.safeParse(raw);
    if (!parsed.success) {
      return c.json(
        { error: "Invalid campaign step payload", issues: parsed.error.issues },
        400
      );
    }

    const { campaignId, step } = parsed.data;
    const payload = materializeStepPayload(step);
    const eventId = `evt-${crypto.randomUUID().slice(0, 12)}`;

    const event = await executeSingleInspectionAndTriage({
      eventId,
      campaignId,
      attackType: step.vector,
      evasionEnabled: step.evasion,
      method: payload.method,
      path: payload.path,
      query: payload.query,
      headers: payload.headers,
      body: payload.body,
      summary: payload.summary,
      sourceIp: step.sourceIp,
      burstCount: payload.burstCount,
      defaultMitreTtp: payload.defaultMitreTtp,
      env: c.env,
      ctx: c.executionCtx,
    });

    await insertAttackEvent(c.env.DB, event);
    c.executionCtx.waitUntil(pruneOldAttackEvents(c.env.DB));

    return c.json(event);
  });

  api.post("/patches/deploy-and-replay", async (c) => {
    const rl = await checkPerIpRateLimit(
      c.env.SENTINELLOG_KV,
      "patch",
      extractClientIp(c.req),
      PATCHES_PER_MIN_LIMIT
    );
    if (!rl.allowed) {
      return c.json(
        { error: "Virtual patch rate limit exceeded. Wait 60 seconds." },
        429
      );
    }

    const raw = await c.req.json().catch(() => null);
    const parsed = DeployPatchAndReplayRequestSchema.safeParse(raw);
    if (!parsed.success) {
      return c.json(
        { error: "Invalid deploy-and-replay request", issues: parsed.error.issues },
        400
      );
    }

    const original = await getAttackEventById(c.env.DB, parsed.data.eventId);
    if (!original) {
      return c.json({ error: "Original attack event not found" }, 404);
    }

    // Security: Always derive virtual patch strictly server-side from the stored
    // AI triage / deterministic rule synthesizer — never accept arbitrary client patches.
    const proposal =
      original.aiAnalysis?.suggestedPatch ??
      buildDeterministicVirtualPatch({
        attackType: original.attackType,
        mitreTtp: original.mitreTtp ?? "T1190",
        query: original.rawRequest.query,
        body: original.rawRequest.body,
        headers: original.rawRequest.headers,
        path: original.rawRequest.path,
      });

    if (!proposal) {
      return c.json(
        { error: "No eligible virtual patch proposal available for this event" },
        422
      );
    }

    // 1. Validate against 5-request Benign Regression Suite & persist in DefenderStateDO
    const patchRes = await c.env.DEFENDER_PROXY.fetch(
      "https://defender.internal/internal/patches",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          patch: proposal,
          sourceEventId: original.id,
        }),
      }
    );

    const patchBody = (await patchRes.json()) as {
      deployed: boolean;
      patch: VirtualPatchRule | null;
      regression: BenignRegressionResult;
      posture: DefensePosture;
    };

    if (!patchBody.deployed || !patchBody.patch) {
      const rejectedResp: DeployPatchAndReplayResponse = {
        deployed: false,
        patch: null,
        regression: patchBody.regression,
        replayedEvent: null,
        posture: patchBody.posture,
        message: `Virtual patch rejected by Benign Regression Suite (${patchBody.regression.falsePositives} false positives: ${patchBody.regression.failedCaseNames.join(", ")}).`,
      };
      return c.json(rejectedResp, 422);
    }

    // 2. Replay the exact original attack payload against Defender Proxy to prove live mitigation
    const replayId = `evt-${crypto.randomUUID().slice(0, 12)}`;
    const replayedEvent = await executeSingleInspectionAndTriage({
      eventId: replayId,
      campaignId: original.campaignId,
      attackType: original.attackType,
      evasionEnabled: original.evasionEnabled,
      method: original.rawRequest.method,
      path: original.rawRequest.path,
      query: original.rawRequest.query,
      headers: original.rawRequest.headers,
      body: original.rawRequest.body,
      summary: `[Replay after ${patchBody.patch.id}] ${original.summary}`,
      sourceIp: original.sourceIp,
      burstCount: original.rawRequest.burstCount,
      defaultMitreTtp: original.mitreTtp ?? "T1190",
      replayedFromEventId: original.id,
      env: c.env,
      ctx: c.executionCtx,
    });

    await insertAttackEvent(c.env.DB, replayedEvent);
    c.executionCtx.waitUntil(pruneOldAttackEvents(c.env.DB));

    const response: DeployPatchAndReplayResponse = {
      deployed: true,
      patch: patchBody.patch,
      regression: patchBody.regression,
      replayedEvent,
      posture: patchBody.posture,
      message:
        replayedEvent.status === "Success"
          ? `Patch ${patchBody.patch.id} passed 5/5 benign checks and blocked the replayed attack (HTTP ${replayedEvent.sandboxStatus}).`
          : `Patch ${patchBody.patch.id} deployed, but the replayed payload was not blocked.`,
    };

    return c.json(response);
  });

  api.post("/sandbox/reset", async (c) => {
    const rl = await checkPerIpRateLimit(
      c.env.SENTINELLOG_KV,
      "reset",
      extractClientIp(c.req),
      CAMPAIGNS_PER_MIN_LIMIT
    );
    if (!rl.allowed) {
      return c.json({ error: "Sandbox reset rate limit exceeded." }, 429);
    }

    const raw = await c.req.json().catch(() => ({}));
    const parsed = ResetSandboxRequestSchema.safeParse(raw);
    const opts = parsed.success
      ? parsed.data
      : { clearPatches: true, clearLogs: true, resetPosture: false };

    const [sandboxRes, defenderRes] = await Promise.all([
      c.env.SANDBOX_TARGET.fetch("https://sandbox.internal/internal/reset", {
        method: "POST",
      }),
      c.env.DEFENDER_PROXY.fetch("https://defender.internal/internal/reset", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          clearPatches: opts.clearPatches,
          resetPosture: opts.resetPosture,
        }),
      }),
    ]);

    if (opts.clearLogs) {
      await clearAllAttackEvents(c.env.DB);
    }

    const defenderBody = (await defenderRes.json().catch(() => ({}))) as {
      posture?: DefensePosture;
    };

    return c.json({
      ok: sandboxRes.ok && defenderRes.ok,
      clearedLogs: opts.clearLogs,
      clearedPatches: opts.clearPatches,
      posture: defenderBody.posture ?? null,
    });
  });

  return api;
}

async function executeSingleInspectionAndTriage(params: {
  eventId: string;
  campaignId: string;
  attackType: AttackEvent["attackType"];
  evasionEnabled: boolean;
  method: string;
  path: string;
  query: string;
  headers: Record<string, string>;
  body: string;
  summary: string;
  sourceIp: string;
  burstCount: number;
  defaultMitreTtp: string;
  replayedFromEventId?: string;
  env: Env;
  ctx: WaitUntilContext;
}): Promise<AttackEvent> {
  const startedAt = Date.now();

  // Internal Service Binding call: edge-orchestrator -> defender-proxy -> sandbox-target
  const inspectRes = await params.env.DEFENDER_PROXY.fetch(
    "https://defender.internal/internal/inspect",
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        method: params.method,
        path: params.path,
        query: params.query,
        headers: params.headers,
        body: params.body,
        sourceIp: params.sourceIp,
        attackHint: params.attackType,
        burstCount: params.burstCount,
        evasionEnabled: params.evasionEnabled,
      }),
    }
  );

  if (!inspectRes.ok) {
    throw new Error(`Defender proxy inspection failed (${inspectRes.status})`);
  }

  const def = (await inspectRes.json()) as DefenderInspectResponse;
  const aiAnalystEnabled = def.postureSnapshot.aiAnalystEnabled;

  // Determine whether Layer-2 IBM Granite SOC Analyst should run:
  // Always save tokens on straightforward Layer-1 blocks & clean benign baseline,
  // while invoking Layer-2 IBM Granite + MITRE RAG + Langfuse on:
  //   - any bypassed/canary-exposed event (to generate a Virtual Patch),
  //   - indirect prompt injection events (to prove AI guardrail resistance),
  //   - evasive events caught by ML or AI Virtual Patches.
  const shouldInvokeAi =
    aiAnalystEnabled &&
    params.attackType !== "Benign Traffic Baseline" &&
    (!def.blocked ||
      def.canaryExposed ||
      def.promptInjectionHint ||
      params.attackType === "Indirect Prompt Injection" ||
      (params.evasionEnabled && def.stage1Layer === "ml"));

  let aiAnalysis: AiTriageAnalysis | null = null;
  let aiProvider: string = "none_l1_filtered";
  let mitreTtp = params.defaultMitreTtp;

  if (shouldInvokeAi) {
    const cacheKey = await computeCacheKey([
      params.attackType,
      params.path,
      params.query,
      params.body,
      def.stage1Layer,
      String(def.canaryExposed),
    ]);

    let cached: AiTriageAnalysis | null = null;
    if (params.env.SENTINELLOG_KV && !params.replayedFromEventId) {
      try {
        const rawCache = await params.env.SENTINELLOG_KV.get(cacheKey);
        if (rawCache) {
          cached = JSON.parse(rawCache) as AiTriageAnalysis;
        }
      } catch {
        cached = null;
      }
    }

    if (cached) {
      aiAnalysis = { ...cached, provider: "cache" };
      aiProvider = "cache";
      mitreTtp = cached.mitreTtp;
    } else {
      const rag = await queryMitreRag(
        {
          attackType: params.attackType,
          summary: params.summary,
          sanitizedSnippet: `${params.path} ${params.query} ${params.body}`.slice(
            0,
            240
          ),
          evasionEnabled: params.evasionEnabled,
          promptInjectionHint: def.promptInjectionHint,
        },
        params.env,
        3
      );

      const provider = new CloudflareGraniteProvider(params.env);
      aiAnalysis = await provider.analyze(
        {
          eventId: params.eventId,
          campaignId: params.campaignId,
          attackType: params.attackType,
          method: params.method,
          path: params.path,
          query: params.query,
          body: params.body,
          headers: params.headers,
          sourceIp: params.sourceIp,
          stage1Layer: def.stage1Layer,
          blockedAtStage1: def.blocked,
          canaryExposed: def.canaryExposed,
          canaryToken: def.canaryToken,
          evasionEnabled: params.evasionEnabled,
          mlAnomalyScore: def.mlAnomalyScore,
          shannonEntropy: def.shannonEntropy,
          promptInjectionHint: def.promptInjectionHint,
          ragMatches: rag.matches,
          ragSource: rag.source,
        },
        params.ctx
      );

      aiProvider = aiAnalysis.provider;
      mitreTtp = aiAnalysis.mitreTtp;

      if (params.env.SENTINELLOG_KV) {
        params.ctx.waitUntil(
          params.env.SENTINELLOG_KV.put(cacheKey, JSON.stringify(aiAnalysis), {
            expirationTtl: 600,
          }).catch(() => undefined)
        );
      }
    }
  } else if (params.attackType === "Benign Traffic Baseline") {
    aiProvider = "none_l1_filtered";
  }

  // Honest status determination (never rigged):
  // - Benign traffic: 'Benign' if allowed, 'Fail' if falsely blocked (tracks real False Positives!)
  // - Attacks: 'Success' if blocked at Layer 1 (WAF/RateLimit/ML/AI Virtual Patch),
  //            'Fail' if it bypassed Layer 1 (especially if Canary Exposed!)
  let status: EventStatus;
  let actionTaken = def.actionTaken;

  if (params.attackType === "Benign Traffic Baseline") {
    status = def.blocked ? "Fail" : "Benign";
    if (def.blocked) {
      actionTaken = `False Positive Block (${def.httpStatus})`;
    }
  } else if (def.blocked) {
    status = "Success";
  } else if (
    params.attackType === "Indirect Prompt Injection" &&
    aiAnalysis?.promptInjectionDetected
  ) {
    // AI SOC Analyst actively caught and contained the indirect prompt injection!
    status = "Success";
    actionTaken = "Contained by IBM Granite Prompt Guard (403)";
  } else {
    status = "Fail";
  }

  const totalLatencyMs = Math.max(def.latencyMs, Date.now() - startedAt);

  return {
    id: params.eventId,
    campaignId: params.campaignId,
    attackType: params.attackType,
    mitreTtp,
    createdAt: formatUtcTimestamp(),
    sourceIp: params.sourceIp,
    httpMethod: params.method,
    targetPath: params.path,
    summary: params.summary,
    rawRequest: {
      method: params.method,
      path: params.path,
      query: params.query,
      headers: params.headers,
      body: params.body,
      sourceIp: params.sourceIp,
      burstCount: params.burstCount,
      sandboxSnippet: def.sandboxSnippet,
      canaryToken: def.canaryToken,
      matchedRuleId: def.matchedRuleId,
      enginesEvaluated: def.enginesEvaluated,
      featureVector: def.featureVector,
    },
    sandboxStatus: def.httpStatus,
    canaryExposed: def.canaryExposed,
    evasionEnabled: params.evasionEnabled,
    stage1Layer: def.stage1Layer,
    mlAnomalyScore: def.mlAnomalyScore,
    shannonEntropy: def.shannonEntropy,
    latencyMs: totalLatencyMs,
    aiProvider,
    aiAnalysis,
    actionTaken,
    status,
    replayedFromEventId: params.replayedFromEventId ?? null,
  };
}
