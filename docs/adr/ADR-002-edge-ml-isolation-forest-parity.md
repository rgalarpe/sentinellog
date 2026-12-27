# ADR-002: Edge-Deployed Python `IsolationForest` with Exact TypeScript Parity

## Status
Accepted

## Context
Running a live Python ML container (`scikit-learn` + FastAPI) on free tiers introduces either chronic VM capacity failures (OCI ARM), paid-only Docker hosting (HF Spaces, Cloudflare Containers), or 50–60s cold starts (Render Free). Meanwhile, invoking an LLM on every HTTP request violates latency budgets and wastes tokens on obvious attacks.

## Decision
1. **Train Once in Python (`scikit-learn`):** `ml/train_isolation_forest.py` trains an unsupervised `IsolationForest(n_estimators=64, max_samples=256)` over 10 deterministic HTTP telemetry features (length, Shannon entropy, special-character ratio, encoding depth, SQL/XSS/LFI/CMD/Prompt-Override token counts, and burst rate).
2. **Compact Leaf JSON Export (~35 KB):** Internal tree nodes serialize as `[featureIdx, threshold, leftIdx, rightIdx]` and leaves serialize as a single integer `nNodeSamples`, keeping `services/defender-proxy/src/models/isolation_forest_v1.json` at ~35 KB (loaded once at Worker isolate startup).
3. **Bit-Accurate Float32 Edge Scoring:** `services/defender-proxy/src/engines/isolationForest.ts` traverses all 64 trees using `Math.fround()` and the exact Euler-Mascheroni BST path-length constant in ~0.2ms CPU time.
4. **Automated Parity CI Gate (`ml/tests/test_model_parity.py`):** Pytest executes the real TypeScript edge scorer via `tsx` and asserts `< 1e-4` numerical parity against Python `scikit-learn` across benign and attack vectors, alongside `< 3%` false positive rate and `>= 90%` recall.

## Consequences
- Sub-millisecond ML anomaly scoring at the edge with 0ms cold starts and \$0 compute cost.
- ~75–85% of attacks are filtered at Layer 1 before ever calling IBM Granite 4.0.
- Genuine low-entropy semantic SQLi (`' OR 'a'='a`) still naturally tests Layer-2 AI triage and Virtual Patching.
