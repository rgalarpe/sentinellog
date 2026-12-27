-- SentinelLog D1 Schema (0001_init.sql)
-- Auto-pruned to latest 500 rows via non-blocking ctx.waitUntil() on write.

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
);

CREATE INDEX IF NOT EXISTS idx_attack_events_created_at ON attack_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_attack_events_type ON attack_events(attack_type);
CREATE INDEX IF NOT EXISTS idx_attack_events_status ON attack_events(status);
