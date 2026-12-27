/**
 * SentinelLog — Edge IsolationForest Scorer (Zero external runtime deps).
 *
 * Loads the compact static JSON decision-tree forest exported by
 * `ml/train_isolation_forest.py` once at Worker module initialization (~50-75 KB)
 * and executes exact float32 path-length scoring in ~0.2ms CPU time.
 */

import modelArtifact from "../models/isolation_forest_v1.json" with { type: "json" };

/** Internal node: [featureIdx, threshold, leftIdx, rightIdx]; Leaf node: nNodeSamples */
export type CompactTreeNode = [number, number, number, number] | number;

export interface IsolationForestArtifact {
  version: string;
  algorithm: string;
  feature_names: string[];
  n_estimators: number;
  max_samples: number;
  c_max_samples: number;
  calibration: {
    benign_median_raw: number;
    decision_boundary_raw: number;
    target_threshold: number;
  };
  trees: CompactTreeNode[][];
}

export interface IsolationForestResult {
  rawScore: number;
  anomalyScore: number;
  isAnomalous: boolean;
  threshold: number;
  modelVersion: string;
}

const EULER_MASCHERONI = 0.5772156649015329;
const ARTIFACT = modelArtifact as IsolationForestArtifact;

function averagePathLength(n: number): number {
  if (n <= 1) return 0;
  if (n === 2) return 1;
  return 2 * (Math.log(n - 1) + EULER_MASCHERONI) - (2 * (n - 1)) / n;
}

function calibrateScore(
  rawScore: number,
  benignMedianRaw: number,
  decisionBoundaryRaw: number,
  targetThreshold: number
): number {
  let mapped: number;
  if (rawScore <= benignMedianRaw) {
    const span = Math.max(benignMedianRaw, 1e-6);
    mapped = 0.35 * (rawScore / span);
  } else if (rawScore <= decisionBoundaryRaw) {
    const span = Math.max(decisionBoundaryRaw - benignMedianRaw, 1e-6);
    const ratio = (rawScore - benignMedianRaw) / span;
    mapped = 0.35 + ratio * (targetThreshold - 0.35);
  } else {
    const upperSpan = maxPositive(0.88 - decisionBoundaryRaw, 0.1);
    const ratio = (rawScore - decisionBoundaryRaw) / upperSpan;
    mapped =
      targetThreshold +
      (1 - targetThreshold) * (1 - Math.exp(-2.4 * ratio));
  }
  return Number(Math.min(0.9999, Math.max(0, mapped)).toFixed(4));
}

function maxPositive(a: number, b: number): number {
  return a > b ? a : b;
}

export function scoreIsolationForest(
  features: number[],
  thresholdOverride?: number
): IsolationForestResult {
  const f32 = features.map((v) => Math.fround(v));
  const trees = ARTIFACT.trees;
  let depthSum = 0;

  for (let i = 0; i < trees.length; i++) {
    const tree = trees[i]!;
    let nodeIdx = 0;
    let depth = 0;

    while (true) {
      const node = tree[nodeIdx]!;
      if (typeof node === "number") {
        depthSum += depth + averagePathLength(node);
        break;
      }
      const fIdx = node[0];
      const threshold = node[1];
      const value = f32[fIdx] ?? 0;
      nodeIdx = value <= threshold ? node[2] : node[3];
      depth += 1;
    }
  }

  const meanDepth = depthSum / trees.length;
  const rawScore = Math.pow(2, -meanDepth / ARTIFACT.c_max_samples);
  const { benign_median_raw, decision_boundary_raw, target_threshold } =
    ARTIFACT.calibration;

  const anomalyScore = calibrateScore(
    rawScore,
    benign_median_raw,
    decision_boundary_raw,
    target_threshold
  );

  const effectiveThreshold = thresholdOverride ?? target_threshold;

  return {
    rawScore,
    anomalyScore,
    isAnomalous: anomalyScore >= effectiveThreshold,
    threshold: effectiveThreshold,
    modelVersion: ARTIFACT.version,
  };
}
