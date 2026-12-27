# ADR-003: Pluggable AI SOC Analyst Adapter, Neuro-Symbolic Patch Safety & First-Class Langfuse Tracing

## Status
Accepted

## Context
Enterprise SOC AI pipelines require:
1. Vendor portability without forcing cross-cloud latency or billing risk.
2. Defense against indirect prompt injection hidden in untrusted attacker HTTP telemetry.
3. Guarantees that LLM-generated firewall rules can never cause ReDoS or block legitimate traffic.
4. End-to-end observability across RAG retrieval, LLM generation, token usage, and safety scores.

## Decision
1. **Adapter Pattern (`SocAnalystProvider`):** `apps/edge-gateway/src/ai/provider.ts` defines a clean provider interface. The active production adapter is `CloudflareGraniteProvider` calling **IBM Granite 4.0 H Micro** (`@cf/ibm-granite/granite-4.0-h-micro`) on Cloudflare Workers AI. A documented, unused drop-in `WatsonxLiteProvider` stub (`watsonxLiteStub.ts`) preserves portability to IBM Cloud `watsonx.ai` without adding live IBM account dependencies.
2. **MITRE ATT&CK / ATLAS RAG (`mitreRag.ts`):** Queries Cloudflare Vectorize (`sentinellog-mitre`) with `@cf/baai/bge-small-en-v1.5` embeddings, falling back cleanly to the identical curated local corpus during offline local development and CI.
3. **Neuro-Symbolic Virtual Patch Safety Gate:** AI-suggested patches must conform to a strict Zod DSL (`contains_ci | token_sequence | header_key_value`, 4–80 chars, regex metacharacters forbidden). Before `DefenderStateDO` persists any patch, `benignRegression.ts` dry-runs it against 5 legitimate API requests and automatically rejects any rule producing a false positive.
4. **First-Class Langfuse Cloud Observability (`langfuse.ts`):** Every Layer-2 AI triage event mints a UUID trace ID and dispatches trace, MITRE RAG span, IBM Granite generation, and ML anomaly score events non-blocking via `ctx.waitUntil()` to Langfuse Cloud's REST ingestion API. The Forensic Drawer surfaces the trace ID and direct clickable deep link (`Open Trace ↗`) for live inspection.

## Consequences
- 100% pure Cloudflare Workers Free runtime (\$0 fail-closed) with zero cold starts.
- Full LLM observability and auditability via Langfuse Cloud Hobby (50k traces/mo free).
- Provably safe closed-loop AI Virtual Patching.
