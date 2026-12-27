# SentinelLog — AI SOC Threat Detection & Active Defense Console

An isolated **Attacker vs. AI Defender** Security Operations Center (SOC) workbench running 100% on **Cloudflare Workers Free (\$0 fail-closed)** with **Python `scikit-learn` Edge ML**, **MITRE ATT&CK Vectorize RAG**, **IBM Granite 4.0 H Micro**, closed-loop **AI Virtual Patching**, and **Langfuse Cloud** observability.

## Architecture

```mermaid
flowchart LR
    Browser["SentinelLog UI (React 19 + TS + Tailwind v4 · Light Mode)"]
    Orch["edge-gateway Worker + Static Assets (Hono + Zod + Per-IP Rate Limit)"]
    Def["defender-proxy Worker (Private Service Binding, workers_dev=false)"]
    StateDO["DefenderStateDO (Live Toggles, Sliding Windows, AI Virtual Patches)"]
    Target["sandbox-target Worker (Private Service Binding, workers_dev=false)"]
    SandDO["SandboxDBDO (Isolated SQLite + Synthetic Canaries)"]
    D1["Cloudflare D1 (Attack Events — auto-pruned to 500 rows)"]
    Vec["Cloudflare Vectorize (MITRE ATT&CK & OWASP RAG)"]
    KV["Cloudflare KV (Per-IP Rate Limits & AI Cache)"]
    AI["Cloudflare Workers AI (@cf/ibm-granite/granite-4.0-h-micro)"]
    LF["Langfuse Cloud (Async Traces via waitUntil + Forensic Deep Links)"]

    Browser -->|"Same-Origin /api/* (Benign JSON Steps)"| Orch
    Orch -->|"Private Service Binding"| Def
    Def <--> StateDO
    Def -->|"Forward If Not Blocked"| Target
    Target <--> SandDO
    Orch --> Vec
    Orch --> KV
    Orch --> AI
    Orch --> D1
    Orch -.-> LF
```

## Key Engineering Highlights
- **Zero Public Attack Traffic & Zero Blast Radius:** Browser sends only benign JSON campaign commands; raw probes execute exclusively over private Cloudflare Service Bindings targeting `workers_dev: false` internal Workers with JSON-only `nosniff` responses. Remote Wrangler commands are gated by `scripts/verify-cf-account.mjs` targeting a dedicated secondary free Cloudflare account.
- **Exact Python-to-Edge ML Parity:** `ml/train_isolation_forest.py` trains a 64-tree `scikit-learn` `IsolationForest` exported as a `35 KB` compact JSON forest (`isolation_forest_v1.json`) and evaluated in TypeScript (`~0.2ms` CPU) with `< 1e-4` numerical parity verified by `pytest`.
- **Neuro-Symbolic AI Virtual Patching:** IBM Granite 4.0 proposes Zod-validated, ReDoS-free virtual patch rules (`contains_ci` / `token_sequence` / `header_key_value`) that must pass a **5-request Benign Regression Suite** (0 false positives) before activation in `DefenderStateDO` and live payload replay.
- **First-Class Langfuse Observability:** Non-blocking REST ingestion via `ctx.waitUntil()` records trace, MITRE RAG span, IBM Granite generation, and ML score, exposing direct trace deep links inside every AI-triaged row's Forensic Drawer.

## Workspace Layout
- `apps/web` — Light Mode operational console (Google Stitch `1203323594193172758`)
- `apps/edge-gateway` — Public Hono API + Static Assets + MITRE RAG + IBM Granite + Langfuse
- `services/defender-proxy` — Private inline WAF, Rate Limiter, Edge `IsolationForest`, `DefenderStateDO`
- `services/sandbox-target` — Private JSON-only target + `SandboxDBDO` SQLite canary vault
- `packages/shared` — Shared Zod v4 schemas & deterministic 10-feature HTTP extractor
- `ml/` — Python `scikit-learn` training script, corpus generator & parity tests
- `evals/` — 14-case automated security benchmark (`npm run evals`)
- `docs/adr/` — Architecture Decision Records (`ADR-001` through `ADR-003`)

## Local Development & Verification

```bash
# Install dependencies & build shared + web UI
npm install
npm run build

# Run all TypeScript checks, unit tests, and 14-case security evals
npm run typecheck
npm test
npm run evals

# Run Python ML training & Python-vs-TS parity tests
ml/.venv/bin/python ml/train_isolation_forest.py
ml/.venv/bin/pytest ml/tests -v

# Start all 3 Workers locally with live Service Bindings on http://127.0.0.1:8787
npm run dev:workers
```
