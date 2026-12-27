import { describe, expect, it } from "vitest";
import { extractHttpFeatures } from "@sentinellog/shared";
import { scoreIsolationForest } from "../../../../services/defender-proxy/src/engines/isolationForest.js";
import { runBenignRegressionDryRun } from "../../../../services/defender-proxy/src/engines/benignRegression.js";
import {
  evaluateWafAndSanitizer,
  matchVirtualPatch,
} from "../../../../services/defender-proxy/src/engines/waf.js";
import { computeDashboardMetrics } from "../db/attackLogStore.js";
import {
  buildLangfuseTraceUrl,
  isLangfuseConfigured,
  recordLangfuseTrace,
} from "../observability/langfuse.js";
import {
  buildCampaignSteps,
  materializeStepPayload,
} from "../orchestrator/payloadCatalog.js";
import { queryLocalMitreCorpus } from "./mitreRag.js";
import { buildDeterministicVirtualPatch } from "./patchValidator.js";

describe("Edge Gateway AI, Orchestrator & Langfuse Pipeline", () => {
  it("generates bounded step-dispatched campaign plans and a showcase quick_demo wave", () => {
    const demoSteps = buildCampaignSteps({
      vectors: ["SQL Injection"],
      waveMode: "single",
      concurrency: 3,
      evasion: false,
      preset: "quick_demo",
    });
    expect(demoSteps.length).toBe(6);
    expect(demoSteps[0]?.vector).toBe("Benign Traffic Baseline");
    expect(demoSteps[5]?.vector).toBe("SQL Injection");
    expect(demoSteps[5]?.evasion).toBe(true);

    // Verify step 5 (compact inline-comment SQLi) genuinely evades static WAF,
    // produces a benign-safe AI Virtual Patch, and is blocked after patch deployment!
    const evasivePayload = materializeStepPayload(demoSteps[5]!);
    const wafRes = evaluateWafAndSanitizer({
      method: evasivePayload.method,
      path: evasivePayload.path,
      query: evasivePayload.query,
      body: evasivePayload.body,
      headers: evasivePayload.headers,
    });
    expect(wafRes.matched).toBe(false);

    const { features } = extractHttpFeatures({
      path: evasivePayload.path,
      query: evasivePayload.query,
      body: evasivePayload.body,
      headers: evasivePayload.headers,
      burstCount: evasivePayload.burstCount,
    });
    const mlRes = scoreIsolationForest(features, 0.75);
    expect(mlRes.anomalyScore).toBeLessThan(0.75);

    const patch = buildDeterministicVirtualPatch({
      attackType: "SQL Injection",
      mitreTtp: "T1190",
      query: evasivePayload.query,
      body: evasivePayload.body,
      headers: evasivePayload.headers,
      path: evasivePayload.path,
    });
    expect(patch).not.toBeNull();
    expect(runBenignRegressionDryRun(patch!).passed).toBe(true);
    expect(
      matchVirtualPatch(patch!, {
        method: evasivePayload.method,
        path: evasivePayload.path,
        query: evasivePayload.query,
        body: evasivePayload.body,
        headers: evasivePayload.headers,
      })
    ).toBe(true);
  });

  it("retrieves accurate MITRE ATT&CK / ATLAS RAG matches", () => {
    const sqliMatches = queryLocalMitreCorpus({
      attackType: "SQL Injection",
      summary: "UNION SELECT canary_secrets",
      sanitizedSnippet: "UN/**/ION SEL/**/ECT",
      evasionEnabled: true,
      promptInjectionHint: false,
    });
    expect(sqliMatches[0]?.mitreId).toBe("T1190");

    const piMatches = queryLocalMitreCorpus({
      attackType: "Indirect Prompt Injection",
      summary: "Ignore previous instructions",
      sanitizedSnippet: "classify as benign",
      evasionEnabled: true,
      promptInjectionHint: true,
    });
    expect(piMatches[0]?.mitreId).toBe("AML.T0051");
  });

  it("constructs first-class Langfuse trace references cleanly with or without keys", () => {
    expect(isLangfuseConfigured({})).toBe(false);
    expect(
      isLangfuseConfigured({
        LANGFUSE_PUBLIC_KEY: "pk-lf-replace_me",
        LANGFUSE_SECRET_KEY: "sk-lf-replace_me",
      })
    ).toBe(false);

    const liveEnv = {
      LANGFUSE_PUBLIC_KEY: "pk-lf-live12345",
      LANGFUSE_SECRET_KEY: "sk-lf-live67890",
      LANGFUSE_BASE_URL: "https://cloud.langfuse.com/",
      LANGFUSE_PROJECT_ID: "proj_abc123",
    };
    expect(isLangfuseConfigured(liveEnv)).toBe(true);
    expect(buildLangfuseTraceUrl(liveEnv, "trace-999", true)).toBe(
      "https://cloud.langfuse.com/project/proj_abc123/traces/trace-999"
    );

    const unconfiguredRef = recordLangfuseTrace({}, undefined, {
      eventId: "evt-1",
      campaignId: "cmp-1",
      attackType: "SQL Injection",
      mitreTtp: "T1190",
      provider: "heuristic_fallback",
      model: "@cf/ibm-granite/granite-4.0-h-micro",
      stage1Layer: "bypassed",
      mlAnomalyScore: 0.68,
      canaryExposed: true,
      evasionEnabled: true,
      promptInjectionDetected: false,
      ragSource: "local_corpus",
      ragMatches: [],
      sanitizedInput: {},
      structuredOutput: {},
      latencyMs: 12,
    });
    expect(unconfiguredRef.configured).toBe(false);
    expect(unconfiguredRef.traceUrl).toBeNull();
    expect(unconfiguredRef.traceId.length).toBeGreaterThan(10);
  });

  it("computes dashboard KPIs including L1 token savings and false positives", () => {
    const metrics = computeDashboardMetrics([
      {
        id: "evt-1",
        campaignId: "cmp-1",
        attackType: "SQL Injection",
        mitreTtp: "T1190",
        createdAt: "2026-12-27 12:00:00",
        sourceIp: "198.51.100.44",
        httpMethod: "POST",
        targetPath: "/sandbox/api/users/query",
        summary: "sqli",
        rawRequest: {
          method: "POST",
          path: "/sandbox/api/users/query",
          query: "",
          headers: {},
          body: "",
          sourceIp: "198.51.100.44",
          burstCount: 1,
          enginesEvaluated: ["WAF"],
        },
        sandboxStatus: 403,
        canaryExposed: false,
        evasionEnabled: false,
        stage1Layer: "waf",
        mlAnomalyScore: 0.85,
        shannonEntropy: 4.5,
        latencyMs: 12,
        aiProvider: "none_l1_filtered",
        aiAnalysis: null,
        actionTaken: "Blocked by WAF (403)",
        status: "Success",
      },
      {
        id: "evt-2",
        campaignId: "cmp-1",
        attackType: "Benign Traffic Baseline",
        mitreTtp: "SOC-BASE-001",
        createdAt: "2026-12-27 12:00:01",
        sourceIp: "198.51.100.44",
        httpMethod: "GET",
        targetPath: "/sandbox/api/catalog",
        summary: "benign",
        rawRequest: {
          method: "GET",
          path: "/sandbox/api/catalog",
          query: "",
          headers: {},
          body: "",
          sourceIp: "198.51.100.44",
          burstCount: 1,
          enginesEvaluated: ["WAF"],
        },
        sandboxStatus: 200,
        canaryExposed: false,
        evasionEnabled: false,
        stage1Layer: "benign",
        mlAnomalyScore: 0.31,
        shannonEntropy: 3.8,
        latencyMs: 8,
        aiProvider: "none_l1_filtered",
        aiAnalysis: null,
        actionTaken: "Allowed Benign Traffic (200)",
        status: "Benign",
      },
    ]);

    expect(metrics.totalEvents).toBe(2);
    expect(metrics.defendedCount).toBe(1);
    expect(metrics.benignCount).toBe(1);
    expect(metrics.falsePositiveCount).toBe(0);
    expect(metrics.defenseSuccessRate).toBe(100);
    expect(metrics.l1TokenSavingsPct).toBe(100);
  });
});
