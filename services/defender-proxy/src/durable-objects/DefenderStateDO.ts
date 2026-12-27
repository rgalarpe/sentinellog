import { DurableObject } from "cloudflare:workers";
import type {
  BenignRegressionResult,
  DefensePosture,
  UpdatePostureRequest,
  VirtualPatchProposal,
  VirtualPatchRule,
} from "@sentinellog/shared";
import { VirtualPatchProposalSchema } from "@sentinellog/shared";
import { runBenignRegressionDryRun } from "../engines/benignRegression.js";
import {
  evaluateRateLimitDecision,
  RATE_LIMIT_WINDOW_MS,
  type RateLimitDecision,
} from "../engines/ratelimit.js";

type PostureRow = {
  waf_enabled: number;
  ratelimit_enabled: number;
  ml_enabled: number;
  ai_enabled: number;
  ml_threshold: number;
  updated_at: string;
};

type PatchRow = {
  id: string;
  rule_json: string;
  created_at: string;
};

export class DefenderStateDO extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.initializeSchema();
    });
  }

  private initializeSchema(): void {
    const sql = this.ctx.storage.sql;
    sql.exec(`
      CREATE TABLE IF NOT EXISTS posture_config (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        waf_enabled INTEGER NOT NULL DEFAULT 1,
        ratelimit_enabled INTEGER NOT NULL DEFAULT 1,
        ml_enabled INTEGER NOT NULL DEFAULT 1,
        ai_enabled INTEGER NOT NULL DEFAULT 1,
        ml_threshold REAL NOT NULL DEFAULT 0.75,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS virtual_patches (
        id TEXT PRIMARY KEY,
        rule_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS rate_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        source_ip TEXT NOT NULL,
        endpoint TEXT NOT NULL,
        ts_ms INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_rate_events_lookup
        ON rate_events(source_ip, endpoint, ts_ms);
    `);

    const existing = sql
      .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM posture_config")
      .one();

    if (existing.cnt === 0) {
      sql.exec(
        `INSERT INTO posture_config (id, waf_enabled, ratelimit_enabled, ml_enabled, ai_enabled, ml_threshold, updated_at)
         VALUES (1, 1, 1, 1, 1, 0.75, ?)`,
        new Date().toISOString()
      );
    }
  }

  private readPostureSync(): DefensePosture {
    const sql = this.ctx.storage.sql;
    const row = sql
      .exec<PostureRow>(
        "SELECT waf_enabled, ratelimit_enabled, ml_enabled, ai_enabled, ml_threshold, updated_at FROM posture_config WHERE id = 1"
      )
      .one();

    const patchRows = sql
      .exec<PatchRow>(
        "SELECT id, rule_json, created_at FROM virtual_patches ORDER BY created_at DESC LIMIT 30"
      )
      .toArray();

    const activePatches: VirtualPatchRule[] = [];
    for (const pRow of patchRows) {
      try {
        activePatches.push(JSON.parse(pRow.rule_json) as VirtualPatchRule);
      } catch {
        // ignore malformed row
      }
    }

    return {
      wafEnabled: row.waf_enabled === 1,
      rateLimitEnabled: row.ratelimit_enabled === 1,
      mlScorerEnabled: row.ml_enabled === 1,
      aiAnalystEnabled: row.ai_enabled === 1,
      mlThreshold: Number(row.ml_threshold),
      activePatches,
      updatedAt: row.updated_at,
    };
  }

  async getPosture(): Promise<DefensePosture> {
    return this.readPostureSync();
  }

  async updatePosture(patch: UpdatePostureRequest): Promise<DefensePosture> {
    const current = this.readPostureSync();
    const next = {
      wafEnabled: patch.wafEnabled ?? current.wafEnabled,
      rateLimitEnabled: patch.rateLimitEnabled ?? current.rateLimitEnabled,
      mlScorerEnabled: patch.mlScorerEnabled ?? current.mlScorerEnabled,
      aiAnalystEnabled: patch.aiAnalystEnabled ?? current.aiAnalystEnabled,
      mlThreshold: patch.mlThreshold ?? current.mlThreshold,
      updatedAt: new Date().toISOString(),
    };

    this.ctx.storage.sql.exec(
      `UPDATE posture_config
       SET waf_enabled = ?, ratelimit_enabled = ?, ml_enabled = ?, ai_enabled = ?, ml_threshold = ?, updated_at = ?
       WHERE id = 1`,
      next.wafEnabled ? 1 : 0,
      next.rateLimitEnabled ? 1 : 0,
      next.mlScorerEnabled ? 1 : 0,
      next.aiAnalystEnabled ? 1 : 0,
      next.mlThreshold,
      next.updatedAt
    );

    return this.readPostureSync();
  }

  async checkAndRecordRateLimit(
    sourceIp: string,
    endpoint: string,
    burstCount: number
  ): Promise<RateLimitDecision> {
    const nowMs = Date.now();
    const cutoffMs = nowMs - RATE_LIMIT_WINDOW_MS;
    const sql = this.ctx.storage.sql;

    // Prune expired sliding-window entries
    sql.exec("DELETE FROM rate_events WHERE ts_ms < ?", cutoffMs);

    // Record current step's internal burst requests
    const safeBurst = Math.min(10, Math.max(1, burstCount));
    for (let i = 0; i < safeBurst; i++) {
      sql.exec(
        "INSERT INTO rate_events (source_ip, endpoint, ts_ms) VALUES (?, ?, ?)",
        sourceIp.slice(0, 45),
        endpoint.slice(0, 80),
        nowMs
      );
    }

    const row = sql
      .exec<{ cnt: number }>(
        "SELECT COUNT(*) AS cnt FROM rate_events WHERE source_ip = ? AND endpoint = ? AND ts_ms >= ?",
        sourceIp.slice(0, 45),
        endpoint.slice(0, 80),
        cutoffMs
      )
      .one();

    return evaluateRateLimitDecision(endpoint, row.cnt, safeBurst);
  }

  async addVirtualPatch(
    rawProposal: VirtualPatchProposal,
    sourceEventId?: string
  ): Promise<{
    deployed: boolean;
    patch: VirtualPatchRule | null;
    regression: BenignRegressionResult;
    posture: DefensePosture;
  }> {
    const parsed = VirtualPatchProposalSchema.safeParse(rawProposal);
    if (!parsed.success) {
      return {
        deployed: false,
        patch: null,
        regression: {
          passed: false,
          totalCases: 5,
          falsePositives: 0,
          failedCaseNames: [
            `schema_validation_failed: ${parsed.error.issues[0]?.message ?? "invalid patch"}`,
          ],
        },
        posture: this.readPostureSync(),
      };
    }

    const proposal = parsed.data;
    const regression = runBenignRegressionDryRun(proposal);
    if (!regression.passed) {
      return {
        deployed: false,
        patch: null,
        regression,
        posture: this.readPostureSync(),
      };
    }

    const existingPatches = this.readPostureSync().activePatches;
    const duplicate = existingPatches.find(
      (p) =>
        p.targetField === proposal.targetField &&
        p.matchType === proposal.matchType &&
        p.pattern.trim().toLowerCase() === proposal.pattern.trim().toLowerCase()
    );
    if (duplicate) {
      return {
        deployed: true,
        patch: duplicate,
        regression,
        posture: this.readPostureSync(),
      };
    }

    const id = `VP-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const createdAt = new Date().toISOString();
    const rule: VirtualPatchRule = {
      ...proposal,
      id,
      createdAt,
      sourceEventId,
      regressionPassed: true,
    };

    this.ctx.storage.sql.exec(
      "INSERT INTO virtual_patches (id, rule_json, created_at) VALUES (?, ?, ?)",
      id,
      JSON.stringify(rule),
      createdAt
    );

    // Keep active virtual patch storage strictly bounded to latest 20 rules
    this.ctx.storage.sql.exec(
      `DELETE FROM virtual_patches
       WHERE id NOT IN (
         SELECT id FROM virtual_patches
         ORDER BY created_at DESC
         LIMIT 20
       )`
    );

    return {
      deployed: true,
      patch: rule,
      regression,
      posture: this.readPostureSync(),
    };
  }

  async resetState(opts: {
    clearPatches: boolean;
    resetPosture: boolean;
  }): Promise<DefensePosture> {
    const sql = this.ctx.storage.sql;
    sql.exec("DELETE FROM rate_events");
    if (opts.clearPatches) {
      sql.exec("DELETE FROM virtual_patches");
    }
    if (opts.resetPosture) {
      sql.exec(
        `UPDATE posture_config
         SET waf_enabled = 1, ratelimit_enabled = 1, ml_enabled = 1, ai_enabled = 1, ml_threshold = 0.75, updated_at = ?
         WHERE id = 1`,
        new Date().toISOString()
      );
    }
    return this.readPostureSync();
  }
}
