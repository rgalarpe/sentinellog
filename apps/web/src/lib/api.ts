import type {
  AttackEvent,
  CampaignPlanRequest,
  CampaignPlanResponse,
  CampaignStepSpec,
  DefensePosture,
  DeployPatchAndReplayResponse,
  LogsResponse,
  ResetSandboxRequest,
  TracePreviewResponse,
  UpdatePostureRequest,
  VirtualPatchProposal,
} from "@sentinellog/shared";

export interface HealthResponse {
  ok: boolean;
  service: string;
  model: string;
  langfuseConfigured: boolean;
  langfuseBaseUrl: string;
  bindings: {
    defenderProxy: boolean;
    sandboxTarget: boolean;
    d1: boolean;
    kv: boolean;
    vectorize: boolean;
    workersAi: boolean;
  };
  posture: DefensePosture | null;
}

async function requestJson<T>(
  url: string,
  init?: RequestInit
): Promise<T> {
  const res = await fetch(url, {
    ...init,
    headers: {
      accept: "application/json",
      ...(init?.body ? { "content-type": "application/json" } : {}),
      ...(init?.headers ?? {}),
    },
  });

  const data = (await res.json().catch(() => null)) as
    | (T & { error?: string; message?: string })
    | null;

  if (!res.ok) {
    const msg =
      data?.message || data?.error || `Request failed with HTTP ${res.status}`;
    throw new Error(msg);
  }

  return data as T;
}

export function fetchHealth(): Promise<HealthResponse> {
  return requestJson<HealthResponse>("/api/health");
}

export function fetchLogs(params?: {
  status?: string;
  type?: string;
  q?: string;
  limit?: number;
}): Promise<LogsResponse> {
  const qs = new URLSearchParams();
  if (params?.status && params.status !== "all") qs.set("status", params.status);
  if (params?.type) qs.set("type", params.type);
  if (params?.q) qs.set("q", params.q);
  if (params?.limit) qs.set("limit", String(params.limit));
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  return requestJson<LogsResponse>(`/api/logs${suffix}`);
}

export function fetchPosture(): Promise<DefensePosture> {
  return requestJson<DefensePosture>("/api/posture");
}

export function updatePosture(
  patch: UpdatePostureRequest
): Promise<DefensePosture> {
  return requestJson<DefensePosture>("/api/posture", {
    method: "PATCH",
    body: JSON.stringify(patch),
  });
}

export function planCampaign(
  payload: CampaignPlanRequest,
  signal?: AbortSignal
): Promise<CampaignPlanResponse> {
  return requestJson<CampaignPlanResponse>("/api/campaigns/plan", {
    method: "POST",
    body: JSON.stringify(payload),
    signal,
  });
}

export function executeCampaignStep(
  campaignId: string,
  step: CampaignStepSpec,
  signal?: AbortSignal
): Promise<AttackEvent> {
  return requestJson<AttackEvent>("/api/campaigns/step", {
    method: "POST",
    body: JSON.stringify({ campaignId, step }),
    signal,
  });
}

export function deployPatchAndReplay(
  eventId: string,
  patch?: VirtualPatchProposal
): Promise<DeployPatchAndReplayResponse> {
  return requestJson<DeployPatchAndReplayResponse>(
    "/api/patches/deploy-and-replay",
    {
      method: "POST",
      body: JSON.stringify({ eventId, ...(patch ? { patch } : {}) }),
    }
  );
}

export function fetchTracePreview(
  traceId: string,
  eventId?: string
): Promise<TracePreviewResponse> {
  const qs = eventId ? `?eventId=${encodeURIComponent(eventId)}` : "";
  return requestJson<TracePreviewResponse>(
    `/api/traces/${encodeURIComponent(traceId)}${qs}`
  );
}

export function resetSandbox(
  opts: Partial<ResetSandboxRequest> = {}
): Promise<{
  ok: boolean;
  clearedLogs: boolean;
  clearedPatches: boolean;
  posture: DefensePosture | null;
}> {
  return requestJson("/api/sandbox/reset", {
    method: "POST",
    body: JSON.stringify({
      clearPatches: opts.clearPatches ?? true,
      clearLogs: opts.clearLogs ?? true,
      resetPosture: opts.resetPosture ?? false,
    }),
  });
}
