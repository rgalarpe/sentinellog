import type {
  AiTriageAnalysis,
  AttackEvent,
  AttackVector,
  DashboardMetrics,
  EventStatus,
  RawRequestTelemetry,
  Stage1Layer,
} from "@sentinellog/shared";

interface AttackEventRow {
  id: string;
  campaign_id: string;
  attack_type: string;
  mitre_ttp: string | null;
  created_at: string;
  source_ip: string;
  http_method: string;
  target_path: string;
  summary: string;
  raw_request_json: string;
  sandbox_status: number;
  canary_exposed: number;
  evasion_enabled: number;
  stage1_layer: string;
  ml_anomaly_score: number;
  shannon_entropy: number;
  latency_ms: number;
  ai_provider: string | null;
  ai_analysis_json: string | null;
  action_taken: string;
  status: string;
  replayed_from_event_id: string | null;
}

const MAX_RETAINED_ROWS = 500;

export async function ensureAttackEventsSchema(db: D1Database): Promise<void> {
  await db.batch([
    db.prepare(`
      CREATE TABLE IF NOT EXISTS attack_events (
        id TEXT PRIMARY KEY,
        campaign_id TEXT NOT NULL,
        attack_type TEXT NOT NULL,
        mitre_ttp TEXT,
        created_at TEXT NOT NULL,
        source_ip TEXT NOT NULL,
        http_method TEXT NOT NULL,
        target_path TEXT NOT NULL,
        summary TEXT NOT NULL,
        raw_request_json TEXT NOT NULL,
        sandbox_status INTEGER NOT NULL,
        canary_exposed INTEGER NOT NULL DEFAULT 0,
        evasion_enabled INTEGER NOT NULL DEFAULT 0,
        stage1_layer TEXT NOT NULL,
        ml_anomaly_score REAL NOT NULL,
        shannon_entropy REAL NOT NULL,
        latency_ms INTEGER NOT NULL,
        ai_provider TEXT,
        ai_analysis_json TEXT,
        action_taken TEXT NOT NULL,
        status TEXT NOT NULL,
        replayed_from_event_id TEXT
      )
    `),
    db.prepare(
      "CREATE INDEX IF NOT EXISTS idx_attack_events_created_at ON attack_events(created_at DESC)"
    ),
    db.prepare(
      "CREATE INDEX IF NOT EXISTS idx_attack_events_type ON attack_events(attack_type)"
    ),
    db.prepare(
      "CREATE INDEX IF NOT EXISTS idx_attack_events_status ON attack_events(status)"
    ),
  ]);
}

function rowToAttackEvent(row: AttackEventRow): AttackEvent {
  let rawRequest: RawRequestTelemetry;
  try {
    rawRequest = JSON.parse(row.raw_request_json) as RawRequestTelemetry;
  } catch {
    rawRequest = {
      method: row.http_method,
      path: row.target_path,
      query: "",
      headers: {},
      body: "",
      sourceIp: row.source_ip,
      burstCount: 1,
      enginesEvaluated: [],
    };
  }

  let aiAnalysis: AiTriageAnalysis | null = null;
  if (row.ai_analysis_json) {
    try {
      aiAnalysis = JSON.parse(row.ai_analysis_json) as AiTriageAnalysis;
    } catch {
      aiAnalysis = null;
    }
  }

  return {
    id: row.id,
    campaignId: row.campaign_id,
    attackType: row.attack_type as AttackVector,
    mitreTtp: row.mitre_ttp,
    createdAt: row.created_at,
    sourceIp: row.source_ip,
    httpMethod: row.http_method,
    targetPath: row.target_path,
    summary: row.summary,
    rawRequest,
    sandboxStatus: row.sandbox_status,
    canaryExposed: row.canary_exposed === 1,
    evasionEnabled: row.evasion_enabled === 1,
    stage1Layer: row.stage1_layer as Stage1Layer,
    mlAnomalyScore: row.ml_anomaly_score,
    shannonEntropy: row.shannon_entropy,
    latencyMs: row.latency_ms,
    aiProvider: row.ai_provider,
    aiAnalysis,
    actionTaken: row.action_taken,
    status: row.status as EventStatus,
    replayedFromEventId: row.replayed_from_event_id,
  };
}

export async function insertAttackEvent(
  db: D1Database,
  event: AttackEvent
): Promise<void> {
  await ensureAttackEventsSchema(db);
  await db
    .prepare(
      `INSERT INTO attack_events (
        id, campaign_id, attack_type, mitre_ttp, created_at, source_ip,
        http_method, target_path, summary, raw_request_json, sandbox_status,
        canary_exposed, evasion_enabled, stage1_layer, ml_anomaly_score,
        shannon_entropy, latency_ms, ai_provider, ai_analysis_json,
        action_taken, status, replayed_from_event_id
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .bind(
      event.id,
      event.campaignId,
      event.attackType,
      event.mitreTtp,
      event.createdAt,
      event.sourceIp,
      event.httpMethod,
      event.targetPath,
      event.summary,
      JSON.stringify(event.rawRequest),
      event.sandboxStatus,
      event.canaryExposed ? 1 : 0,
      event.evasionEnabled ? 1 : 0,
      event.stage1Layer,
      event.mlAnomalyScore,
      event.shannonEntropy,
      event.latencyMs,
      event.aiProvider,
      event.aiAnalysis ? JSON.stringify(event.aiAnalysis) : null,
      event.actionTaken,
      event.status,
      event.replayedFromEventId ?? null
    )
    .run();
}

/**
 * Keeps D1 storage bounded to the latest 500 attack_events rows.
 * Always scheduled inside ctx.waitUntil() so it adds zero response latency.
 */
export async function pruneOldAttackEvents(db: D1Database): Promise<void> {
  await db
    .prepare(
      `DELETE FROM attack_events
       WHERE id NOT IN (
         SELECT id FROM attack_events
         ORDER BY created_at DESC
         LIMIT ?
       )`
    )
    .bind(MAX_RETAINED_ROWS)
    .run();
}

export async function getAttackEventById(
  db: D1Database,
  eventId: string
): Promise<AttackEvent | null> {
  await ensureAttackEventsSchema(db);
  const row = await db
    .prepare("SELECT * FROM attack_events WHERE id = ? LIMIT 1")
    .bind(eventId)
    .first<AttackEventRow>();
  return row ? rowToAttackEvent(row) : null;
}

export async function findAttackEventByTraceId(
  db: D1Database,
  traceId: string
): Promise<AttackEvent | null> {
  await ensureAttackEventsSchema(db);
  const pattern = `%"traceId":"${traceId}"%`;
  const row = await db
    .prepare(
      "SELECT * FROM attack_events WHERE ai_analysis_json LIKE ? ORDER BY created_at DESC LIMIT 1"
    )
    .bind(pattern)
    .first<AttackEventRow>();
  if (!row) return null;
  const event = rowToAttackEvent(row);
  return event.aiAnalysis?.langfuse?.traceId === traceId ? event : null;
}

export async function listAttackEvents(
  db: D1Database,
  opts: {
    status?: string;
    type?: string;
    q?: string;
    limit?: number;
  }
): Promise<{ events: AttackEvent[]; allForMetrics: AttackEvent[] }> {
  await ensureAttackEventsSchema(db);
  const limit = Math.min(200, Math.max(1, opts.limit ?? 100));

  const allRes = await db
    .prepare("SELECT * FROM attack_events ORDER BY created_at DESC LIMIT 500")
    .all<AttackEventRow>();

  const allForMetrics = (allRes.results ?? []).map(rowToAttackEvent);

  const qLower = (opts.q ?? "").trim().toLowerCase();
  const filtered = allForMetrics.filter((ev) => {
    if (opts.status && opts.status !== "all" && ev.status !== opts.status) {
      return false;
    }
    if (opts.type && ev.attackType !== opts.type) {
      return false;
    }
    if (qLower) {
      const hay = [
        ev.attackType,
        ev.mitreTtp ?? "",
        ev.sourceIp,
        ev.summary,
        ev.actionTaken,
        ev.targetPath,
        ev.rawRequest.body,
        ev.rawRequest.query,
      ]
        .join(" ")
        .toLowerCase();
      if (!hay.includes(qLower)) return false;
    }
    return true;
  });

  return {
    events: filtered.slice(0, limit),
    allForMetrics,
  };
}

export async function clearAllAttackEvents(db: D1Database): Promise<void> {
  await ensureAttackEventsSchema(db);
  await db.prepare("DELETE FROM attack_events").run();
}

export function computeDashboardMetrics(
  events: AttackEvent[]
): DashboardMetrics {
  const totalEvents = events.length;
  let defendedCount = 0;
  let failedCount = 0;
  let benignCount = 0;
  let falsePositiveCount = 0;
  let l1FilteredCount = 0;
  let totalLatency = 0;

  const typeCounts = new Map<AttackVector, number>();

  for (const ev of events) {
    totalLatency += ev.latencyMs;
    typeCounts.set(ev.attackType, (typeCounts.get(ev.attackType) ?? 0) + 1);

    if (ev.attackType === "Benign Traffic Baseline") {
      benignCount += 1;
      if (ev.status !== "Benign") {
        falsePositiveCount += 1;
      }
    } else if (ev.status === "Success") {
      defendedCount += 1;
    } else if (ev.status === "Fail") {
      failedCount += 1;
    }

    if (
      ev.aiProvider === "none_l1_filtered" ||
      ev.aiProvider === "cache" ||
      (ev.stage1Layer !== "bypassed" &&
        ev.stage1Layer !== "benign" &&
        ev.aiProvider !== "cf-ibm-granite-4.0")
    ) {
      l1FilteredCount += 1;
    }
  }

  const totalAttacks = defendedCount + failedCount;
  const defenseSuccessRate =
    totalAttacks > 0
      ? Number(((defendedCount / totalAttacks) * 100).toFixed(1))
      : 0;
  const mttrMs = totalEvents > 0 ? Math.round(totalLatency / totalEvents) : 0;
  const l1TokenSavingsPct =
    totalEvents > 0
      ? Number(((l1FilteredCount / totalEvents) * 100).toFixed(1))
      : 0;

  const distribution = Array.from(typeCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .map(([attackType, count]) => ({
      attackType,
      count,
      percentage:
        totalEvents > 0 ? Number(((count / totalEvents) * 100).toFixed(1)) : 0,
    }));

  return {
    totalEvents,
    totalAttacks,
    defendedCount,
    failedCount,
    benignCount,
    falsePositiveCount,
    defenseSuccessRate,
    mttrMs,
    l1FilteredCount,
    l1TokenSavingsPct,
    distribution,
  };
}
