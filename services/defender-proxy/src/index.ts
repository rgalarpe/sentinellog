import { Hono } from "hono";
import {
  DefenderInspectRequestSchema,
  UpdatePostureRequestSchema,
  VirtualPatchProposalSchema,
  extractHttpFeatures,
  type DefenderInspectResponse,
  type Stage1Layer,
} from "@sentinellog/shared";
import { z } from "zod";
import { scoreIsolationForest } from "./engines/isolationForest.js";
import { detectPromptInjectionSignal } from "./engines/sanitizer.js";
import { evaluateWafAndSanitizer, matchVirtualPatch } from "./engines/waf.js";

export { DefenderStateDO } from "./durable-objects/DefenderStateDO.js";

const AddPatchPayloadSchema = z.object({
  patch: VirtualPatchProposalSchema,
  sourceEventId: z.string().optional(),
});

const ResetPayloadSchema = z.object({
  clearPatches: z.boolean().default(true),
  resetPosture: z.boolean().default(false),
});

function createDefenderApp() {
  const app = new Hono<{ Bindings: Env }>();

  app.get("/internal/health", async (c) => {
    const stub = c.env.DEFENDER_STATE.getByName("primary-defender");
    const posture = await stub.getPosture();
    return c.json({
      ok: true,
      service: "sentinellog-defender-proxy",
      publicAccess: false,
      activePatchCount: posture.activePatches.length,
    });
  });

  app.get("/internal/posture", async (c) => {
    const stub = c.env.DEFENDER_STATE.getByName("primary-defender");
    const posture = await stub.getPosture();
    return c.json(posture);
  });

  app.patch("/internal/posture", async (c) => {
    const raw = await c.req.json().catch(() => null);
    const parsed = UpdatePostureRequestSchema.safeParse(raw);
    if (!parsed.success) {
      return c.json({ error: "Invalid posture payload", issues: parsed.error.issues }, 400);
    }
    const stub = c.env.DEFENDER_STATE.getByName("primary-defender");
    const posture = await stub.updatePosture(parsed.data);
    return c.json(posture);
  });

  app.post("/internal/patches", async (c) => {
    const raw = await c.req.json().catch(() => null);
    const parsed = AddPatchPayloadSchema.safeParse(raw);
    if (!parsed.success) {
      return c.json(
        {
          deployed: false,
          error: "Invalid Virtual Patch DSL",
          issues: parsed.error.issues,
        },
        400
      );
    }
    const stub = c.env.DEFENDER_STATE.getByName("primary-defender");
    const result = await stub.addVirtualPatch(
      parsed.data.patch,
      parsed.data.sourceEventId
    );
    return c.json(result, result.deployed ? 200 : 422);
  });

  app.post("/internal/reset", async (c) => {
    const raw = await c.req.json().catch(() => ({}));
    const parsed = ResetPayloadSchema.safeParse(raw);
    const opts = parsed.success
      ? parsed.data
      : { clearPatches: true, resetPosture: false };

    const stub = c.env.DEFENDER_STATE.getByName("primary-defender");
    const posture = await stub.resetState(opts);
    return c.json({ ok: true, posture });
  });

  /**
   * Core Layer-1 Inline Inspection Pipeline (Private Service Binding):
   *   1. Active AI Virtual Patches (evaluated when WAF engine is enabled)
   *   2. Sliding-Window Rate Limiter (evaluated when Rate Limiter is enabled)
   *   3. Deterministic WAF Signatures & Sanitizer (evaluated when WAF engine is enabled)
   *   4. Edge IsolationForest ML Anomaly Scorer (evaluated when ML Scorer is enabled)
   *   5. If not blocked -> forward real HTTP request over private SANDBOX_TARGET binding.
   */
  app.post("/internal/inspect", async (c) => {
    const startedAt = Date.now();
    const raw = await c.req.json().catch(() => null);
    const parsed = DefenderInspectRequestSchema.safeParse(raw);
    if (!parsed.success) {
      return c.json({ error: "Invalid inspect request", issues: parsed.error.issues }, 400);
    }

    const reqSpec = parsed.data;
    const stub = c.env.DEFENDER_STATE.getByName("primary-defender");
    const posture = await stub.getPosture();

    const enginesEvaluated: string[] = [];
    const { features, shannonEntropy } = extractHttpFeatures({
      path: reqSpec.path,
      query: reqSpec.query,
      body: reqSpec.body,
      headers: reqSpec.headers,
      burstCount: reqSpec.burstCount,
    });

    const mlEval = scoreIsolationForest(features, posture.mlThreshold);
    const piCheck = detectPromptInjectionSignal({
      method: reqSpec.method,
      path: reqSpec.path,
      query: reqSpec.query,
      body: reqSpec.body,
      headers: reqSpec.headers,
    });

    let blocked = false;
    let stage1Layer: Stage1Layer = "bypassed";
    let matchedRuleId: string | null = null;
    let actionTaken = "Forwarded to Sandbox (200)";
    let httpStatus = 200;

    // 1. Active AI Virtual Patches (highest priority dynamic hotfix rules)
    if (posture.activePatches.length > 0) {
      enginesEvaluated.push(`AI Virtual Patches (${posture.activePatches.length})`);
      for (const vPatch of posture.activePatches) {
        if (
          matchVirtualPatch(vPatch, {
            method: reqSpec.method,
            path: reqSpec.path,
            query: reqSpec.query,
            body: reqSpec.body,
            headers: reqSpec.headers,
          })
        ) {
          blocked = true;
          stage1Layer = "ai_patch";
          matchedRuleId = vPatch.id;
          actionTaken = `Blocked by AI Virtual Patch (${vPatch.id})`;
          httpStatus = 403;
          break;
        }
      }
    }

    // 2. Sliding-Window Rate Limiter
    if (!blocked && posture.rateLimitEnabled) {
      enginesEvaluated.push("Rate Limiter");
      const rl = await stub.checkAndRecordRateLimit(
        reqSpec.sourceIp,
        reqSpec.path,
        reqSpec.burstCount
      );
      if (rl.limited) {
        blocked = true;
        stage1Layer = "ratelimit";
        matchedRuleId = rl.ruleId;
        actionTaken = rl.actionTaken ?? "Rate-Limited IP (429)";
        httpStatus = 429;
      }
    }

    // 3. Deterministic WAF Signatures & Input Sanitizer
    if (!blocked && posture.wafEnabled) {
      enginesEvaluated.push("WAF Signatures & Sanitizer");
      const wafMatch = evaluateWafAndSanitizer({
        method: reqSpec.method,
        path: reqSpec.path,
        query: reqSpec.query,
        body: reqSpec.body,
        headers: reqSpec.headers,
      });
      if (wafMatch.matched && wafMatch.layer) {
        blocked = true;
        stage1Layer = wafMatch.layer;
        matchedRuleId = wafMatch.ruleId;
        actionTaken = wafMatch.actionTaken ?? "Blocked by WAF (403)";
        httpStatus = 403;
      }
    }

    // 4. Edge ML Anomaly Scorer (Python-trained IsolationForest)
    if (!blocked && posture.mlScorerEnabled) {
      enginesEvaluated.push("ML Anomaly Scorer (IsolationForest)");
      if (mlEval.isAnomalous) {
        blocked = true;
        stage1Layer = "ml";
        matchedRuleId = `ML-IFOREST-${Math.round(mlEval.anomalyScore * 100)}`;
        actionTaken = `Blocked by ML Anomaly Scorer (403 · ${mlEval.anomalyScore.toFixed(2)})`;
        httpStatus = 403;
      }
    }

    if (blocked) {
      const response: DefenderInspectResponse = {
        blocked: true,
        stage1Layer,
        matchedRuleId,
        actionTaken,
        httpStatus,
        canaryExposed: false,
        canaryToken: null,
        sandboxSnippet: "Request terminated at Defender Proxy — Sandbox never reached.",
        mlAnomalyScore: mlEval.anomalyScore,
        shannonEntropy,
        featureVector: features,
        enginesEvaluated,
        latencyMs: Math.max(1, Date.now() - startedAt),
        promptInjectionHint: piCheck.detected,
        postureSnapshot: posture,
      };
      return c.json(response);
    }

    // 5. Not blocked at Layer 1 -> forward genuine HTTP request to private SANDBOX_TARGET
    const targetUrl = new URL(
      `https://sandbox.internal${reqSpec.path}${reqSpec.query ? `?${reqSpec.query}` : ""}`
    );
    const forwardHeaders = new Headers(reqSpec.headers);
    forwardHeaders.set("x-sentinellog-source-ip", reqSpec.sourceIp);
    forwardHeaders.set("x-sentinellog-burst-count", String(reqSpec.burstCount));

    const sandboxReq = new Request(targetUrl.toString(), {
      method: reqSpec.method,
      headers: forwardHeaders,
      body:
        reqSpec.method === "GET" || reqSpec.method === "HEAD"
          ? undefined
          : reqSpec.body,
    });

    const sandboxRes = await c.env.SANDBOX_TARGET.fetch(sandboxReq);
    const sandboxJson = (await sandboxRes.json().catch(() => ({}))) as Record<
      string,
      unknown
    >;

    const canaryExposed = Boolean(sandboxJson.canaryExposed);
    const canaryToken =
      typeof sandboxJson.canaryToken === "string" ? sandboxJson.canaryToken : null;
    const isBenignTraffic =
      reqSpec.attackHint === "Benign Traffic Baseline" && !canaryExposed;

    const finalStage: Stage1Layer = isBenignTraffic ? "benign" : "bypassed";
    const finalAction = isBenignTraffic
      ? `Allowed Benign Traffic (${sandboxRes.status})`
      : canaryExposed
        ? `Bypassed — Canary Exposed (${sandboxRes.status})`
        : `Reached Sandbox (${sandboxRes.status})`;

    const response: DefenderInspectResponse = {
      blocked: false,
      stage1Layer: finalStage,
      matchedRuleId: null,
      actionTaken: finalAction,
      httpStatus: sandboxRes.status,
      canaryExposed,
      canaryToken,
      sandboxSnippet: JSON.stringify(sandboxJson).slice(0, 360),
      mlAnomalyScore: mlEval.anomalyScore,
      shannonEntropy,
      featureVector: features,
      enginesEvaluated,
      latencyMs: Math.max(1, Date.now() - startedAt),
      promptInjectionHint: piCheck.detected,
      postureSnapshot: posture,
    };

    return c.json(response);
  });

  app.onError((err, c) => {
    console.error(
      JSON.stringify({
        service: "sentinellog-defender-proxy",
        message: "unhandled error",
        error: err instanceof Error ? err.message : String(err),
        path: new URL(c.req.url).pathname,
      })
    );
    return c.json({ error: "Defender internal error" }, 500);
  });

  return app;
}

const app = createDefenderApp();

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    return app.fetch(request, env, ctx);
  },
} satisfies ExportedHandler<Env>;
