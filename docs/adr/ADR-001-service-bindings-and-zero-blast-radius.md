# ADR-001: Private Service Bindings, JSON-Only Sandbox & Zero Blast Radius

## Status
Accepted

## Context
Demonstrating genuine live attacks (SQL Injection, XSS reflection, Path Traversal, Credential Stuffing, Command Injection) in a cloud-hosted portfolio carries two operational risks:
1. Sending raw exploit traffic over the public internet through a shared edge proxy can trigger Cloud Acceptable Use Policy (AUP) / WAF abuse flags or Google Safe Browsing warnings.
2. Deploying experiments to the developer's primary portfolio Cloudflare account risks accidental interference with live production domains.

## Decision
1. **Zero Public Attack Traffic:** The React SPA sends only benign JSON campaign commands (`{ vectors, waveMode, concurrency, evasion }`) to `edge-gateway` (`POST /api/campaigns/plan` + `POST /api/campaigns/step`). All attack payloads are synthesized inside `edge-gateway` and travel strictly over private Cloudflare **Service Bindings**.
2. **Private Internal Workers (`workers_dev: false`):** Both `sentinellog-defender-proxy` and `sentinellog-sandbox-target` disable `workers.dev` and configure zero external routes.
3. **JSON-Only Sandbox Responses & Safe Virtual Parsers:** `sentinellog-sandbox-target` enforces `Content-Type: application/json; charset=utf-8` and `X-Content-Type-Options: nosniff` on every response (never returning `text/html`). SQLi executes genuinely inside an isolated `SandboxDBDO` SQLite Durable Object containing only synthetic canary tokens (`FLAG{CANARY_*}`), while Path Traversal and Command Injection run against safe virtual maps/parsers with zero OS shell or outbound `fetch()` calls.
4. **Same-Origin Static Assets & Step-Dispatched Waves:** `edge-gateway` serves `apps/web/dist` via Cloudflare Workers Static Assets (`run_worker_first: ["/api/*"]`), eliminating CORS surface area. Campaigns execute 1–2 steps per request to stay safely under Workers Free's 50-subrequest and 10ms CPU limits.
5. **Secondary Free Account Guard (`scripts/verify-cf-account.mjs`):** All remote Wrangler commands run strictly through a pre-flight script that loads project-local gitignored `.env`, asserts `CLOUDFLARE_ACCOUNT_ID === EXPECTED_SECONDARY_CF_ACCOUNT_ID`, strips legacy global auth variables, and verifies the scoped API token live before invoking Wrangler.

## Consequences
- Zero blast radius to the primary Cloudflare account.
- Zero public exploit traffic or reflected HTML XSS surface.
- Realistic, verifiable SQLite canary breaches and live closed-loop mitigation on \$0 Workers Free.
