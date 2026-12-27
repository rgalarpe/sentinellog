import { z } from "zod";

export const ATTACK_VECTORS = [
  "SQL Injection",
  "Credential Stuffing",
  "Cross-Site Scripting",
  "Path Traversal",
  "API Burst (Rate Abuse)",
  "Command Injection",
  "Indirect Prompt Injection",
  "IDOR / Broken Access Control",
  "JWT Token Tampering",
  "Benign Traffic Baseline",
] as const;

export const AttackVectorSchema = z.enum(ATTACK_VECTORS);
export type AttackVector = z.infer<typeof AttackVectorSchema>;

export const WAVE_MODES = ["single", "multi", "killchain"] as const;
export const WaveModeSchema = z.enum(WAVE_MODES);
export type WaveMode = z.infer<typeof WaveModeSchema>;

export const STAGE1_LAYERS = [
  "waf",
  "ratelimit",
  "sanitizer",
  "ml",
  "ai_patch",
  "bypassed",
  "benign",
] as const;
export const Stage1LayerSchema = z.enum(STAGE1_LAYERS);
export type Stage1Layer = z.infer<typeof Stage1LayerSchema>;

export const EVENT_STATUSES = ["Success", "Fail", "Benign"] as const;
export const EventStatusSchema = z.enum(EVENT_STATUSES);
export type EventStatus = z.infer<typeof EventStatusSchema>;

export const PATCH_TARGET_FIELDS = ["query", "body", "header", "path"] as const;
export const PatchTargetFieldSchema = z.enum(PATCH_TARGET_FIELDS);
export type PatchTargetField = z.infer<typeof PatchTargetFieldSchema>;

export const PATCH_MATCH_TYPES = [
  "contains_ci",
  "token_sequence",
  "header_key_value",
] as const;
export const PatchMatchTypeSchema = z.enum(PATCH_MATCH_TYPES);
export type PatchMatchType = z.infer<typeof PatchMatchTypeSchema>;

/**
 * Neuro-Symbolic AI Virtual Patch DSL.
 * Strictly forbids arbitrary regexes to guarantee O(n) execution (ReDoS-immune).
 */
export const VirtualPatchProposalSchema = z.object({
  name: z.string().min(4).max(80),
  targetField: PatchTargetFieldSchema,
  matchType: PatchMatchTypeSchema,
  pattern: z
    .string()
    .min(4)
    .max(80)
    .refine((val) => !/(\.\*|\.\+|\(\?:|\{\d+,)/.test(val), {
      message: "Pattern must be a literal or token sequence, not a backtracking regex",
    }),
  attackType: AttackVectorSchema,
  mitreTtp: z.string().min(3).max(24),
  rationale: z.string().min(8).max(240).optional(),
});
export type VirtualPatchProposal = z.infer<typeof VirtualPatchProposalSchema>;

export const VirtualPatchRuleSchema = VirtualPatchProposalSchema.extend({
  id: z.string().min(3).max(64),
  createdAt: z.string(),
  sourceEventId: z.string().optional(),
  regressionPassed: z.boolean(),
});
export type VirtualPatchRule = z.infer<typeof VirtualPatchRuleSchema>;

export const DefensePostureSchema = z.object({
  wafEnabled: z.boolean(),
  rateLimitEnabled: z.boolean(),
  mlScorerEnabled: z.boolean(),
  aiAnalystEnabled: z.boolean(),
  mlThreshold: z.number().min(0.4).max(0.95),
  activePatches: z.array(VirtualPatchRuleSchema),
  updatedAt: z.string(),
});
export type DefensePosture = z.infer<typeof DefensePostureSchema>;

export const UpdatePostureRequestSchema = z
  .object({
    wafEnabled: z.boolean().optional(),
    rateLimitEnabled: z.boolean().optional(),
    mlScorerEnabled: z.boolean().optional(),
    aiAnalystEnabled: z.boolean().optional(),
    mlThreshold: z.number().min(0.4).max(0.95).optional(),
  })
  .refine((obj) => Object.keys(obj).length > 0, {
    message: "At least one posture setting must be supplied",
  });
export type UpdatePostureRequest = z.infer<typeof UpdatePostureRequestSchema>;

export const CampaignPlanRequestSchema = z.object({
  vectors: z.array(AttackVectorSchema).min(1).max(10),
  waveMode: WaveModeSchema.default("single"),
  concurrency: z.number().int().min(1).max(8).default(3),
  evasion: z.boolean().default(false),
  preset: z.enum(["custom", "quick_demo"]).optional(),
});
export type CampaignPlanRequest = z.infer<typeof CampaignPlanRequestSchema>;

export const CampaignStepSpecSchema = z.object({
  stepIndex: z.number().int().min(0),
  waveNumber: z.number().int().min(1),
  totalWaves: z.number().int().min(1),
  vector: AttackVectorSchema,
  evasion: z.boolean(),
  variantIndex: z.number().int().min(0),
  burstCount: z.number().int().min(1).max(10),
  sourceIp: z.string().min(7).max(45),
});
export type CampaignStepSpec = z.infer<typeof CampaignStepSpecSchema>;

export const CampaignPlanResponseSchema = z.object({
  campaignId: z.string(),
  createdAt: z.string(),
  waveMode: WaveModeSchema,
  concurrency: z.number().int().min(1).max(8),
  evasion: z.boolean(),
  totalSteps: z.number().int().min(1),
  steps: z.array(CampaignStepSpecSchema),
});
export type CampaignPlanResponse = z.infer<typeof CampaignPlanResponseSchema>;

export const CampaignStepExecuteRequestSchema = z.object({
  campaignId: z.string().min(4).max(80),
  step: CampaignStepSpecSchema,
});
export type CampaignStepExecuteRequest = z.infer<
  typeof CampaignStepExecuteRequestSchema
>;

export const LangfuseTraceRefSchema = z.object({
  traceId: z.string(),
  traceUrl: z.string().nullable(),
  configured: z.boolean(),
  provider: z.string(),
  model: z.string(),
  latencyMs: z.number().int().min(0),
  promptTokens: z.number().int().min(0).optional(),
  completionTokens: z.number().int().min(0).optional(),
});
export type LangfuseTraceRef = z.infer<typeof LangfuseTraceRefSchema>;

export const RagMatchSchema = z.object({
  id: z.string(),
  mitreId: z.string(),
  title: z.string(),
  owasp: z.string(),
  score: z.number(),
});
export type RagMatch = z.infer<typeof RagMatchSchema>;

export const AiTriageAnalysisSchema = z.object({
  threatSummary: z.string(),
  mitreTtp: z.string(),
  mitreName: z.string(),
  owaspCategory: z.string(),
  severity: z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]),
  confidence: z.number().min(0).max(100),
  promptInjectionDetected: z.boolean(),
  promptInjectionEvidence: z.string().nullable(),
  recommendedAction: z.string(),
  suggestedPatch: VirtualPatchProposalSchema.nullable(),
  ragMatches: z.array(RagMatchSchema),
  provider: z.enum([
    "cf-ibm-granite-4.0",
    "none_l1_filtered",
    "cache",
    "heuristic_fallback",
  ]),
  langfuse: LangfuseTraceRefSchema.nullable(),
});
export type AiTriageAnalysis = z.infer<typeof AiTriageAnalysisSchema>;

export const RawRequestTelemetrySchema = z.object({
  method: z.string(),
  path: z.string(),
  query: z.string(),
  headers: z.record(z.string(), z.string()),
  body: z.string(),
  sourceIp: z.string(),
  burstCount: z.number().int().min(1),
  sandboxSnippet: z.string().optional(),
  canaryToken: z.string().nullable().optional(),
  matchedRuleId: z.string().nullable().optional(),
  enginesEvaluated: z.array(z.string()).default([]),
  featureVector: z.array(z.number()).optional(),
});
export type RawRequestTelemetry = z.infer<typeof RawRequestTelemetrySchema>;

export const AttackEventSchema = z.object({
  id: z.string(),
  campaignId: z.string(),
  attackType: AttackVectorSchema,
  mitreTtp: z.string().nullable(),
  createdAt: z.string(),
  sourceIp: z.string(),
  httpMethod: z.string(),
  targetPath: z.string(),
  summary: z.string(),
  rawRequest: RawRequestTelemetrySchema,
  sandboxStatus: z.number().int(),
  canaryExposed: z.boolean(),
  evasionEnabled: z.boolean(),
  stage1Layer: Stage1LayerSchema,
  mlAnomalyScore: z.number().min(0).max(1),
  shannonEntropy: z.number().min(0),
  latencyMs: z.number().int().min(0),
  aiProvider: z.string().nullable(),
  aiAnalysis: AiTriageAnalysisSchema.nullable(),
  actionTaken: z.string(),
  status: EventStatusSchema,
  replayedFromEventId: z.string().nullable().optional(),
});
export type AttackEvent = z.infer<typeof AttackEventSchema>;

export const DashboardMetricsSchema = z.object({
  totalEvents: z.number().int().min(0),
  totalAttacks: z.number().int().min(0),
  defendedCount: z.number().int().min(0),
  failedCount: z.number().int().min(0),
  benignCount: z.number().int().min(0),
  falsePositiveCount: z.number().int().min(0),
  defenseSuccessRate: z.number().min(0).max(100),
  mttrMs: z.number().int().min(0),
  l1FilteredCount: z.number().int().min(0),
  l1TokenSavingsPct: z.number().min(0).max(100),
  distribution: z.array(
    z.object({
      attackType: AttackVectorSchema,
      count: z.number().int().min(0),
      percentage: z.number().min(0).max(100),
    })
  ),
});
export type DashboardMetrics = z.infer<typeof DashboardMetricsSchema>;

export const LogsResponseSchema = z.object({
  events: z.array(AttackEventSchema),
  metrics: DashboardMetricsSchema,
});
export type LogsResponse = z.infer<typeof LogsResponseSchema>;

export const DeployPatchAndReplayRequestSchema = z.object({
  eventId: z.string().min(3),
  patch: VirtualPatchProposalSchema.optional(),
});
export type DeployPatchAndReplayRequest = z.infer<
  typeof DeployPatchAndReplayRequestSchema
>;

export const BenignRegressionResultSchema = z.object({
  passed: z.boolean(),
  totalCases: z.number().int(),
  falsePositives: z.number().int(),
  failedCaseNames: z.array(z.string()),
});
export type BenignRegressionResult = z.infer<typeof BenignRegressionResultSchema>;

export const DeployPatchAndReplayResponseSchema = z.object({
  deployed: z.boolean(),
  patch: VirtualPatchRuleSchema.nullable(),
  regression: BenignRegressionResultSchema,
  replayedEvent: AttackEventSchema.nullable(),
  posture: DefensePostureSchema,
  message: z.string(),
});
export type DeployPatchAndReplayResponse = z.infer<
  typeof DeployPatchAndReplayResponseSchema
>;

export const ResetSandboxRequestSchema = z.object({
  clearPatches: z.boolean().default(true),
  clearLogs: z.boolean().default(true),
  resetPosture: z.boolean().default(false),
});
export type ResetSandboxRequest = z.infer<typeof ResetSandboxRequestSchema>;

export const DefenderInspectRequestSchema = z.object({
  method: z.string(),
  path: z.string(),
  query: z.string().default(""),
  headers: z.record(z.string(), z.string()).default({}),
  body: z.string().default(""),
  sourceIp: z.string().default("198.51.100.44"),
  attackHint: AttackVectorSchema.optional(),
  burstCount: z.number().int().min(1).max(10).default(1),
  evasionEnabled: z.boolean().default(false),
});
export type DefenderInspectRequest = z.infer<typeof DefenderInspectRequestSchema>;

export const DefenderInspectResponseSchema = z.object({
  blocked: z.boolean(),
  stage1Layer: Stage1LayerSchema,
  matchedRuleId: z.string().nullable(),
  actionTaken: z.string(),
  httpStatus: z.number().int(),
  canaryExposed: z.boolean(),
  canaryToken: z.string().nullable(),
  sandboxSnippet: z.string(),
  mlAnomalyScore: z.number().min(0).max(1),
  shannonEntropy: z.number().min(0),
  featureVector: z.array(z.number()),
  enginesEvaluated: z.array(z.string()),
  latencyMs: z.number().int().min(0),
  promptInjectionHint: z.boolean(),
  postureSnapshot: DefensePostureSchema,
});
export type DefenderInspectResponse = z.infer<
  typeof DefenderInspectResponseSchema
>;

export const TraceObservationPreviewSchema = z.object({
  id: z.string(),
  parentObservationId: z.string().nullable(),
  type: z.string(),
  name: z.string(),
  startTime: z.string(),
  endTime: z.string(),
  durationMs: z.number().int().min(0),
  offsetPct: z.number().min(0).max(100),
  widthPct: z.number().min(1).max(100),
  inputUsage: z.number().int().min(0),
  outputUsage: z.number().int().min(0),
  totalUsage: z.number().int().min(0),
  input: z.unknown().nullable(),
  output: z.unknown().nullable(),
  metadata: z.record(z.string(), z.unknown()),
});
export type TraceObservationPreview = z.infer<
  typeof TraceObservationPreviewSchema
>;

export const TraceScorePreviewSchema = z.object({
  id: z.string(),
  name: z.string(),
  value: z.number(),
  comment: z.string().nullable().optional(),
});
export type TraceScorePreview = z.infer<typeof TraceScorePreviewSchema>;

export const TracePreviewResponseSchema = z.object({
  traceId: z.string(),
  source: z.enum(["langfuse_live", "local_event_fallback"]),
  fetchedAt: z.string(),
  langfuseUrl: z.string().nullable(),
  projectId: z.string().nullable(),
  sessionId: z.string().nullable(),
  environment: z.string(),
  model: z.string(),
  provider: z.string(),
  totalLatencyMs: z.number().int().min(0),
  inputTokens: z.number().int().min(0),
  outputTokens: z.number().int().min(0),
  totalTokens: z.number().int().min(0),
  tags: z.array(z.string()),
  observations: z.array(TraceObservationPreviewSchema),
  scores: z.array(TraceScorePreviewSchema),
});
export type TracePreviewResponse = z.infer<typeof TracePreviewResponseSchema>;
