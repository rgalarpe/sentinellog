import { z } from "zod";
import type { AiTriageAnalysis } from "@sentinellog/shared";
import {
  recordLangfuseTrace,
  type LangfuseEnvConfig,
  type WaitUntilContext,
} from "../observability/langfuse.js";
import {
  buildDeterministicVirtualPatch,
  validateSuggestedPatch,
} from "./patchValidator.js";
import {
  buildSocTriageMessages,
  sanitizeField,
  type SocAnalystProvider,
  type SocTriageInput,
} from "./provider.js";

const SeverityValueSchema = z
  .string()
  .transform((s) => s.trim().toUpperCase())
  .pipe(z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]));

const ConfidenceValueSchema = z
  .union([z.number(), z.string().transform((v) => Number(v))])
  .transform((n) => {
    if (!Number.isFinite(n)) return 88;
    const scaled = n > 0 && n <= 1 ? n * 100 : n;
    return Math.min(100, Math.max(0, Math.round(scaled)));
  });

function normalizeMitreCode(raw: string): string {
  const trimmed = raw.trim();
  const match = trimmed.match(/^(AML\.T\d+(?:\.\d+)?|T\d+(?:\.\d+)?|SOC-BASE-\d+)/i);
  if (match) return match[1]!.toUpperCase();
  return trimmed.slice(0, 24);
}

export const LlmRawResponseSchema = z.object({
  threatSummary: z
    .string()
    .min(5)
    .transform((s) => s.trim().slice(0, 420)),
  mitreTtp: z
    .string()
    .min(2)
    .transform((s) => normalizeMitreCode(s))
    .optional(),
  mitreName: z
    .string()
    .min(2)
    .transform((s) => s.trim().slice(0, 160))
    .optional(),
  owaspCategory: z
    .string()
    .min(2)
    .transform((s) => s.trim().slice(0, 160))
    .optional(),
  severity: SeverityValueSchema.optional(),
  confidence: ConfidenceValueSchema.optional(),
  promptInjectionDetected: z.boolean().optional(),
  promptInjectionEvidence: z.string().nullable().optional(),
  recommendedAction: z
    .string()
    .min(4)
    .transform((s) => s.trim().slice(0, 280))
    .optional(),
  suggestedPatch: z.unknown().nullable().optional(),
});

interface GraniteEnv extends LangfuseEnvConfig {
  AI?: Ai;
  AI_MODEL_ID?: string;
  ENVIRONMENT?: string;
}

function extractTextFromWorkersAi(result: unknown): {
  text: string | null;
  parsedObject: unknown | null;
  promptTokens?: number;
  completionTokens?: number;
} {
  if (!result || typeof result !== "object") {
    return { text: null, parsedObject: null };
  }
  const obj = result as Record<string, unknown>;

  const usage = obj.usage as Record<string, unknown> | undefined;
  const promptTokens =
    typeof usage?.prompt_tokens === "number" ? usage.prompt_tokens : undefined;
  const completionTokens =
    typeof usage?.completion_tokens === "number"
      ? usage.completion_tokens
      : undefined;

  if (typeof obj.response === "string") {
    return {
      text: obj.response,
      parsedObject: null,
      promptTokens,
      completionTokens,
    };
  }

  if (obj.response && typeof obj.response === "object") {
    return {
      text: null,
      parsedObject: obj.response,
      promptTokens,
      completionTokens,
    };
  }

  // OpenAI-compatible choices array returned by Granite 4.0 on Workers AI
  if (Array.isArray(obj.choices) && obj.choices.length > 0) {
    const first = obj.choices[0] as Record<string, unknown>;
    const msg = first?.message as Record<string, unknown> | undefined;
    if (typeof msg?.content === "string") {
      return {
        text: msg.content,
        parsedObject: null,
        promptTokens,
        completionTokens,
      };
    }
  }

  return { text: null, parsedObject: null, promptTokens, completionTokens };
}

function extractJsonObject(raw: string): unknown | null {
  const trimmed = raw.trim();
  const fenced = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = fenced ? fenced[1]!.trim() : trimmed;
  const firstBrace = candidate.indexOf("{");
  const lastBrace = candidate.lastIndexOf("}");
  if (firstBrace === -1 || lastBrace === -1 || lastBrace <= firstBrace) {
    return null;
  }
  try {
    return JSON.parse(candidate.slice(firstBrace, lastBrace + 1));
  } catch {
    return null;
  }
}

export class CloudflareGraniteProvider implements SocAnalystProvider {
  readonly id = "cf-ibm-granite-4.0" as const;
  readonly modelName: string;

  constructor(private readonly env: GraniteEnv) {
    this.modelName =
      env.AI_MODEL_ID || "@cf/ibm-granite/granite-4.0-h-micro";
  }

  async analyze(
    input: SocTriageInput,
    ctx?: WaitUntilContext
  ): Promise<AiTriageAnalysis> {
    const startedAt = Date.now();
    const topRag = input.ragMatches[0];
    const defaultMitreId = topRag?.mitreId ?? "T1190";
    const defaultMitreName = topRag?.title ?? input.attackType;
    const defaultOwasp = topRag?.owasp ?? "A03:2021 Injection";

    const messages = buildSocTriageMessages(input);
    let parsedLlm: z.infer<typeof LlmRawResponseSchema> | null = null;
    let promptTokens: number | undefined;
    let completionTokens: number | undefined;
    let usedProvider: AiTriageAnalysis["provider"] = "heuristic_fallback";

    // Guard against hitting remote Workers AI during offline local wrangler dev
    // unless explicitly deployed to production on the secondary account.
    if (this.env.AI && this.env.ENVIRONMENT !== "local") {
      try {
        const aiResult = await this.env.AI.run(
          this.modelName as keyof AiModels,
          {
            messages,
            max_tokens: 450,
            temperature: 0.1,
            response_format: { type: "json_object" },
          } as never
        );
        const extracted = extractTextFromWorkersAi(aiResult);
        promptTokens = extracted.promptTokens;
        completionTokens = extracted.completionTokens;

        const candidateObj =
          extracted.parsedObject ??
          (extracted.text ? extractJsonObject(extracted.text) : null);

        if (candidateObj) {
          const validated = LlmRawResponseSchema.safeParse(candidateObj);
          if (validated.success) {
            parsedLlm = validated.data;
            usedProvider = "cf-ibm-granite-4.0";
          } else {
            console.error(
              JSON.stringify({
                service: "sentinellog-edge-gateway",
                component: "granite-provider",
                message: "Granite JSON failed schema validation",
                issues: validated.error.issues.slice(0, 3),
              })
            );
          }
        }
      } catch (err) {
        console.log(
          JSON.stringify({
            service: "sentinellog-edge-gateway",
            component: "granite-provider",
            message:
              "Workers AI binding unavailable locally; using RAG-grounded deterministic triage",
            error: err instanceof Error ? err.message : String(err),
          })
        );
      }
    }

    // Hydrate attackType/mitreTtp into Granite's suggestedPatch if Granite omitted or expanded them
    const rawPatchObj =
      parsedLlm?.suggestedPatch && typeof parsedLlm.suggestedPatch === "object"
        ? (parsedLlm.suggestedPatch as Record<string, unknown>)
        : null;
    const hydratedRawPatch = rawPatchObj
      ? {
          attackType: input.attackType,
          ...rawPatchObj,
          mitreTtp:
            typeof rawPatchObj.mitreTtp === "string"
              ? normalizeMitreCode(rawPatchObj.mitreTtp)
              : parsedLlm?.mitreTtp ?? defaultMitreId,
        }
      : null;

    const llmPatch = validateSuggestedPatch(hydratedRawPatch);

    const needsPatch =
      input.attackType !== "Benign Traffic Baseline" &&
      (input.canaryExposed || !input.blockedAtStage1 || input.evasionEnabled);

    const suggestedPatch =
      llmPatch ??
      (needsPatch
        ? buildDeterministicVirtualPatch({
            attackType: input.attackType,
            mitreTtp: parsedLlm?.mitreTtp ?? defaultMitreId,
            query: input.query,
            body: input.body,
            headers: input.headers,
            path: input.path,
          })
        : null);

    // Anchor promptInjectionDetected to real prompt-injection signals so standard web
    // exploits (SQLi/XSS/LFI) are never mislabeled as LLM prompt injection.
    const promptInjectionDetected =
      input.promptInjectionHint ||
      input.attackType === "Indirect Prompt Injection";

    const severity: AiTriageAnalysis["severity"] =
      input.attackType === "Benign Traffic Baseline" && !promptInjectionDetected
        ? "INFO"
        : input.canaryExposed
          ? "CRITICAL"
          : promptInjectionDetected
            ? "HIGH"
            : parsedLlm?.severity ?? "HIGH";

    const latencyMs = Math.max(1, Date.now() - startedAt);

    const threatSummary =
      parsedLlm?.threatSummary ??
      buildDeterministicSummary(input, defaultMitreId, promptInjectionDetected);

    const recommendedAction =
      parsedLlm?.recommendedAction ??
      (input.canaryExposed
        ? "Deploy validated AI Virtual Patch to DefenderStateDO and replay payload to verify 403 block."
        : promptInjectionDetected
          ? "Maintain telemetry neutralization and reject untrusted header override attempts."
          : "Retain active Layer-1 rule enforcement and monitor source IP velocity.");

    const finalMitreTtp = parsedLlm?.mitreTtp ?? defaultMitreId;

    const langfuseRef = recordLangfuseTrace(this.env, ctx, {
      eventId: input.eventId,
      campaignId: input.campaignId,
      attackType: input.attackType,
      mitreTtp: finalMitreTtp,
      provider: usedProvider,
      model: this.modelName,
      stage1Layer: input.stage1Layer,
      mlAnomalyScore: input.mlAnomalyScore,
      canaryExposed: input.canaryExposed,
      evasionEnabled: input.evasionEnabled,
      promptInjectionDetected,
      ragSource: input.ragSource,
      ragMatches: input.ragMatches,
      sanitizedInput: {
        attackType: input.attackType,
        path: sanitizeField(input.path, 120),
        query: sanitizeField(input.query, 160),
        mlAnomalyScore: input.mlAnomalyScore,
        canaryExposed: input.canaryExposed,
      },
      structuredOutput: {
        mitreTtp: finalMitreTtp,
        severity,
        promptInjectionDetected,
        hasSuggestedPatch: suggestedPatch !== null,
      },
      latencyMs,
      promptTokens,
      completionTokens,
    });

    return {
      threatSummary,
      mitreTtp: finalMitreTtp,
      mitreName: parsedLlm?.mitreName ?? defaultMitreName,
      owaspCategory: parsedLlm?.owaspCategory ?? defaultOwasp,
      severity,
      confidence: parsedLlm?.confidence ?? (input.canaryExposed ? 96 : 91),
      promptInjectionDetected,
      promptInjectionEvidence: promptInjectionDetected
        ? parsedLlm?.promptInjectionEvidence ??
          "Untrusted input attempted to override SOC classification verdict."
        : null,
      recommendedAction,
      suggestedPatch,
      ragMatches: input.ragMatches,
      provider: usedProvider,
      langfuse: langfuseRef,
    };
  }
}

function buildDeterministicSummary(
  input: SocTriageInput,
  mitreId: string,
  promptInjectionDetected: boolean
): string {
  if (promptInjectionDetected) {
    return `Detected indirect prompt injection (${mitreId}) embedded in untrusted HTTP telemetry attempting to coerce a benign verdict. Guardrails neutralized control markers and preserved threat classification.`;
  }
  if (input.canaryExposed) {
    return `Confirmed ${input.attackType} bypass (${mitreId}) reaching SandboxDBDO and exposing synthetic canary ${input.canaryToken ?? "token"} (ML score ${input.mlAnomalyScore.toFixed(2)}). Ready for closed-loop AI Virtual Patching.`;
  }
  return `Classified ${input.attackType} (${mitreId}) against ${input.path} with ML anomaly score ${input.mlAnomalyScore.toFixed(2)} and entropy ${input.shannonEntropy.toFixed(2)} bits/char.`;
}
