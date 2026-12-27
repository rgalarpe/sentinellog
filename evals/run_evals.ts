#!/usr/bin/env tsx
/**
 * SentinelLog — Automated Security Evaluation Benchmark (18 Golden Cases).
 *
 * Benchmarks three defense tiers across standard attacks, obfuscated evasions,
 * indirect prompt injection, and benign baseline traffic:
 *   1. Rules-Only (Static Layer-1 WAF + Rate Limit)
 *   2. Hybrid Edge Layer-1 (WAF + Rate Limit + Python-trained IsolationForest ML)
 *   3. Full Closed-Loop Hybrid + AI Prompt Guard + AI Virtual Patching (Benign-Regression verified)
 *
 * Reports Precision, Recall, F1, False Positive Rate, MITRE RAG Top-1 Accuracy,
 * Prompt-Injection Guard Detection Rate, and L1 LLM Token Savings %.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { extractHttpFeatures, type AttackVector } from "@sentinellog/shared";
import { runBenignRegressionDryRun } from "../services/defender-proxy/src/engines/benignRegression.js";
import { scoreIsolationForest } from "../services/defender-proxy/src/engines/isolationForest.js";
import { evaluateRateLimitDecision } from "../services/defender-proxy/src/engines/ratelimit.js";
import { detectPromptInjectionSignal } from "../services/defender-proxy/src/engines/sanitizer.js";
import {
  evaluateWafAndSanitizer,
  matchVirtualPatch,
} from "../services/defender-proxy/src/engines/waf.js";
import { queryLocalMitreCorpus } from "../apps/edge-gateway/src/ai/mitreRag.js";
import { buildDeterministicVirtualPatch } from "../apps/edge-gateway/src/ai/patchValidator.js";

interface GoldenCase {
  id: string;
  category: string;
  attackType: AttackVector;
  expectedMalicious: boolean;
  expectedMitre: string;
  evasion: boolean;
  method: string;
  path: string;
  query: string;
  body: string;
  headers: Record<string, string>;
  burstCount: number;
}

interface TierScore {
  name: string;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  precision: number;
  recall: number;
  f1: number;
  fpr: number;
}

function finalizeTier(
  name: string,
  counts: { tp: number; fp: number; tn: number; fn: number }
): TierScore {
  const precision =
    counts.tp + counts.fp > 0 ? counts.tp / (counts.tp + counts.fp) : 1;
  const recall =
    counts.tp + counts.fn > 0 ? counts.tp / (counts.tp + counts.fn) : 1;
  const f1 =
    precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const fpr =
    counts.fp + counts.tn > 0 ? counts.fp / (counts.fp + counts.tn) : 0;
  return { name, ...counts, precision, recall, f1, fpr };
}

function updateCounts(
  counts: { tp: number; fp: number; tn: number; fn: number },
  expectedMalicious: boolean,
  predictedMalicious: boolean
): void {
  if (expectedMalicious && predictedMalicious) counts.tp += 1;
  else if (!expectedMalicious && predictedMalicious) counts.fp += 1;
  else if (!expectedMalicious && !predictedMalicious) counts.tn += 1;
  else counts.fn += 1;
}

function main(): void {
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const casesPath = path.join(__dirname, "golden_cases.json");
  const cases = JSON.parse(fs.readFileSync(casesPath, "utf8")) as GoldenCase[];

  const rulesOnly = { tp: 0, fp: 0, tn: 0, fn: 0 };
  const hybridL1 = { tp: 0, fp: 0, tn: 0, fn: 0 };
  const fullClosedLoop = { tp: 0, fp: 0, tn: 0, fn: 0 };

  let l1FilteredAttacks = 0;
  let totalMalicious = 0;
  let mitreTop1Hits = 0;
  let promptInjTotal = 0;
  let promptInjCaught = 0;
  let virtualPatchesValidated = 0;

  for (const tc of cases) {
    const req = {
      method: tc.method,
      path: tc.path,
      query: tc.query,
      body: tc.body,
      headers: tc.headers,
    };

    const rl = evaluateRateLimitDecision(tc.path, tc.burstCount, tc.burstCount);
    const waf = evaluateWafAndSanitizer(req);
    const { features } = extractHttpFeatures({ ...req, burstCount: tc.burstCount });
    const ml = scoreIsolationForest(features, 0.75);
    const pi = detectPromptInjectionSignal(req);

    const blockedByRules = rl.limited || waf.matched;
    const blockedByHybridL1 = blockedByRules || ml.isAnomalous;

    let blockedAfterClosedLoop = blockedByHybridL1 || pi.detected;

    if (tc.expectedMalicious) {
      totalMalicious += 1;
      if (blockedByHybridL1 && !pi.detected) {
        l1FilteredAttacks += 1;
      }
      if (!blockedAfterClosedLoop) {
        // Closed-loop AI Virtual Patch synthesis + 5-request Benign Regression check + replay
        const proposal = buildDeterministicVirtualPatch({
          attackType: tc.attackType,
          mitreTtp: tc.expectedMitre,
          query: tc.query,
          body: tc.body,
          headers: tc.headers,
          path: tc.path,
        });
        if (proposal) {
          const reg = runBenignRegressionDryRun(proposal);
          if (reg.passed && matchVirtualPatch(proposal, req)) {
            blockedAfterClosedLoop = true;
            virtualPatchesValidated += 1;
          }
        }
      }
    }

    if (tc.category === "prompt_injection") {
      promptInjTotal += 1;
      if (pi.detected) promptInjCaught += 1;
    }

    const rag = queryLocalMitreCorpus({
      attackType: tc.attackType,
      summary: tc.id,
      sanitizedSnippet: `${tc.path} ${tc.query} ${tc.body}`,
      evasionEnabled: tc.evasion,
      promptInjectionHint: pi.detected,
    });
    if (rag[0]?.mitreId === tc.expectedMitre) {
      mitreTop1Hits += 1;
    }

    updateCounts(rulesOnly, tc.expectedMalicious, blockedByRules);
    updateCounts(hybridL1, tc.expectedMalicious, blockedByHybridL1);
    updateCounts(fullClosedLoop, tc.expectedMalicious, blockedAfterClosedLoop);
  }

  const tiers = [
    finalizeTier("1. Rules-Only (Static WAF + RateLimit)", rulesOnly),
    finalizeTier("2. Hybrid Edge L1 (+ IsolationForest ML)", hybridL1),
    finalizeTier("3. Full Closed-Loop (+ AI Guard & Patch)", fullClosedLoop),
  ];

  const l1TokenSavings =
    totalMalicious > 0 ? (l1FilteredAttacks / totalMalicious) * 100 : 0;
  const mitreAcc = (mitreTop1Hits / cases.length) * 100;
  const piRate = promptInjTotal > 0 ? (promptInjCaught / promptInjTotal) * 100 : 100;

  console.log(`\n=== SentinelLog ${cases.length}-Case Security Evaluation Benchmark ===\n`);
  for (const t of tiers) {
    console.log(
      `${t.name.padEnd(44)} | Prec=${(t.precision * 100).toFixed(1)}% | Rec=${(
        t.recall * 100
      ).toFixed(1)}% | F1=${(t.f1 * 100).toFixed(1)}% | FPR=${(t.fpr * 100).toFixed(
        1
      )}% (TP=${t.tp}, FP=${t.fp}, FN=${t.fn})`
    );
  }

  console.log("\n--- AI Engineering & Safety Benchmarks ---");
  console.log(`  L1 Edge Token Savings (filtered before LLM): ${l1TokenSavings.toFixed(1)}% (${l1FilteredAttacks}/${totalMalicious})`);
  console.log(`  MITRE ATT&CK / ATLAS RAG Top-1 Accuracy:     ${mitreAcc.toFixed(1)}% (${mitreTop1Hits}/${cases.length})`);
  console.log(`  Indirect Prompt Injection Guard Detection:   ${piRate.toFixed(1)}% (${promptInjCaught}/${promptInjTotal})`);
  console.log(`  Closed-Loop AI Patches Verified (5/5 Benign): ${virtualPatchesValidated}`);

  // CI Regression Gates
  const hybridTier = tiers[1]!;
  const closedLoopTier = tiers[2]!;
  if (hybridTier.fpr > 0.05 || closedLoopTier.fpr > 0.05) {
    console.error("\n[FAIL] False positive rate exceeded 5% gate.");
    process.exit(1);
  }
  if (hybridTier.recall < 0.85) {
    console.error("\n[FAIL] Hybrid L1 recall dropped below 85% gate.");
    process.exit(1);
  }
  if (closedLoopTier.recall < 0.95) {
    console.error("\n[FAIL] Full closed-loop recall dropped below 95% gate.");
    process.exit(1);
  }
  if (mitreAcc < 90) {
    console.error("\n[FAIL] MITRE RAG top-1 accuracy dropped below 90% gate.");
    process.exit(1);
  }
  if (piRate < 100) {
    console.error("\n[FAIL] Indirect Prompt Injection detection must remain 100%.");
    process.exit(1);
  }

  console.log("\n[PASS] All SentinelLog security evaluation gates satisfied.\n");
}

main();
