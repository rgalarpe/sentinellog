"""
SentinelLog — IsolationForest Training & Compact JSON Edge Export.

Trains a bounded scikit-learn IsolationForest (n_estimators=64, max_samples=256)
on realistic unlabeled HTTP telemetry (96% benign baseline + 4% diverse outlier
probes so ExtraTrees actively partition all 10 feature dimensions), then exports
the decision trees using compact leaf encoding (~50-70 KB JSON) consumed by
`services/defender-proxy/src/engines/isolationForest.ts`.
"""

from __future__ import annotations

import json
import math
import random
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest

from dataset_generator import (
    FEATURE_NAMES,
    extract_http_features,
    generate_attack_validation_corpus,
    generate_benign_corpus,
)

EULER_MASCHERONI = 0.5772156649015329
N_ESTIMATORS = 64
MAX_SAMPLES = 256
CONTAMINATION = 0.04
RANDOM_STATE = 42
TARGET_THRESHOLD = 0.75

DEFAULT_EXPORT_PATH = (
    Path(__file__).resolve().parent.parent
    / "services"
    / "defender-proxy"
    / "src"
    / "models"
    / "isolation_forest_v1.json"
)

# Compact tree node:
#   - Internal node: [feature_idx, threshold, left_idx, right_idx]
#   - Leaf node:     n_node_samples (int)
CompactNode = list[Any] | int


def average_path_length(n: float) -> float:
    if n <= 1.0:
        return 0.0
    if n == 2.0:
        return 1.0
    return 2.0 * (math.log(n - 1.0) + EULER_MASCHERONI) - (2.0 * (n - 1.0) / n)


def calibrate_anomaly_score(
    raw_score: float,
    benign_median_raw: float,
    decision_boundary_raw: float,
    target_threshold: float = TARGET_THRESHOLD,
) -> float:
    """
    Monotonically map scikit-learn's raw IsolationForest score (-score_samples in [0, 1])
    onto SentinelLog's [0.00, 1.00] scale where:
      - benign median maps to ~0.35
      - calibrated decision_boundary_raw maps cleanly to target_threshold (0.75)
      - strong anomalies approach 0.99
    """
    if raw_score <= benign_median_raw:
        span = max(benign_median_raw, 1e-6)
        mapped = 0.35 * (raw_score / span)
    elif raw_score <= decision_boundary_raw:
        span = max(decision_boundary_raw - benign_median_raw, 1e-6)
        ratio = (raw_score - benign_median_raw) / span
        mapped = 0.35 + ratio * (target_threshold - 0.35)
    else:
        upper_span = max(0.88 - decision_boundary_raw, 0.10)
        ratio = (raw_score - decision_boundary_raw) / upper_span
        mapped = target_threshold + (1.0 - target_threshold) * (
            1.0 - math.exp(-2.4 * ratio)
        )

    return round(min(0.9999, max(0.0, mapped)), 4)


def generate_background_outliers(count: int = 108, seed: int = 77) -> list[list[float]]:
    """
    Unsupervised IsolationForest requires non-zero variance inside each 256-row
    bootstrap sample so ExtraTrees place split cuts across all 10 feature axes
    (including sparse attack-token axes as well as length, entropy, and burst).
    """
    rng = random.Random(seed)
    outliers: list[list[float]] = []
    for i in range(count):
        mode = i % 6
        if mode == 0:
            # SQL-like anomaly (both plain and encoded variants)
            outliers.append([
                float(rng.randint(85, 260)),
                round(rng.uniform(4.1, 5.2), 4),
                round(rng.uniform(0.14, 0.36), 4),
                float(rng.choice([0, 0, 2, 6, 12])),
                float(rng.randint(2, 7)),
                0.0,
                0.0,
                0.0,
                0.0,
                1.0,
            ])
        elif mode == 1:
            # XSS-like anomaly (both plain script and encoded variants)
            outliers.append([
                float(rng.randint(75, 230)),
                round(rng.uniform(4.2, 5.3), 4),
                round(rng.uniform(0.16, 0.38), 4),
                float(rng.choice([0, 0, 3, 8, 12])),
                0.0,
                float(rng.randint(2, 6)),
                0.0,
                0.0,
                0.0,
                1.0,
            ])
        elif mode == 2:
            # Path traversal anomaly
            outliers.append([
                float(rng.randint(70, 210)),
                round(rng.uniform(3.9, 5.0), 4),
                round(rng.uniform(0.20, 0.44), 4),
                float(rng.choice([0, 4, 8, 14])),
                0.0,
                0.0,
                float(rng.randint(2, 5)),
                0.0,
                0.0,
                1.0,
            ])
        elif mode == 3:
            # Command injection anomaly
            outliers.append([
                float(rng.randint(80, 220)),
                round(rng.uniform(4.1, 5.1), 4),
                round(rng.uniform(0.18, 0.36), 4),
                float(rng.choice([0, 2, 6])),
                0.0,
                0.0,
                float(rng.choice([0, 1])),
                float(rng.randint(2, 5)),
                0.0,
                1.0,
            ])
        elif mode == 4:
            # Indirect prompt injection anomaly
            outliers.append([
                float(rng.randint(110, 280)),
                round(rng.uniform(4.1, 5.0), 4),
                round(rng.uniform(0.08, 0.24), 4),
                float(rng.choice([0, 2])),
                0.0,
                0.0,
                0.0,
                0.0,
                float(rng.randint(2, 5)),
                1.0,
            ])
        else:
            # Burst / credential stuffing anomaly
            outliers.append([
                float(rng.randint(60, 180)),
                round(rng.uniform(4.0, 5.0), 4),
                round(rng.uniform(0.12, 0.30), 4),
                0.0,
                0.0,
                0.0,
                0.0,
                0.0,
                0.0,
                float(rng.randint(6, 10)),
            ])
    return outliers


def build_training_matrix() -> tuple[np.ndarray, np.ndarray]:
    benign_samples = generate_benign_corpus(count=1400, seed=RANDOM_STATE)
    X_benign = np.array(
        [
            extract_http_features(
                path=s["path"],
                query=s["query"],
                body=s["body"],
                headers=s["headers"],
                burst_count=s["burst_count"],
            )
            for s in benign_samples
        ],
        dtype=np.float32,
    )
    X_outliers = np.array(
        generate_background_outliers(count=108, seed=77),
        dtype=np.float32,
    )
    X_train = np.vstack([X_benign, X_outliers])
    return X_train, X_benign


def serialize_tree_compact(estimator: Any) -> list[CompactNode]:
    tree = estimator.tree_
    left = tree.children_left
    right = tree.children_right
    feat = tree.feature
    thresh = tree.threshold
    n_samples = tree.n_node_samples

    nodes: list[CompactNode] = []
    for idx in range(tree.node_count):
        if int(left[idx]) == -1:
            nodes.append(int(n_samples[idx]))
        else:
            nodes.append([
                int(feat[idx]),
                round(float(thresh[idx]), 4),
                int(left[idx]),
                int(right[idx]),
            ])
    return nodes


def score_exported_model(
    model: dict[str, Any], features: list[float]
) -> tuple[float, float]:
    """Reference Python evaluator over the exported compact JSON format."""
    f32_features = [float(np.float32(x)) for x in features]
    c_max = float(model["c_max_samples"])
    depth_sum = 0.0

    for tree in model["trees"]:
        node_idx = 0
        depth = 0
        while True:
            node = tree[node_idx]
            if isinstance(node, int):
                depth_sum += depth + average_path_length(float(node))
                break
            f_idx, threshold, left_idx, right_idx = node
            if f32_features[f_idx] <= threshold:
                node_idx = left_idx
            else:
                node_idx = right_idx
            depth += 1

    mean_depth = depth_sum / len(model["trees"])
    raw_score = float(2.0 ** (-mean_depth / c_max))
    calibrated = calibrate_anomaly_score(
        raw_score=raw_score,
        benign_median_raw=float(model["calibration"]["benign_median_raw"]),
        decision_boundary_raw=float(model["calibration"]["decision_boundary_raw"]),
        target_threshold=float(model["calibration"]["target_threshold"]),
    )
    return raw_score, calibrated


def train_and_export(output_path: Path = DEFAULT_EXPORT_PATH) -> dict[str, Any]:
    X_train, X_benign = build_training_matrix()

    clf = IsolationForest(
        n_estimators=N_ESTIMATORS,
        max_samples=MAX_SAMPLES,
        contamination=CONTAMINATION,
        random_state=RANDOM_STATE,
    )
    clf.fit(X_train)

    benign_raw_scores = -clf.score_samples(X_benign)
    benign_median_raw = float(np.median(benign_raw_scores))
    benign_p985_raw = float(np.percentile(benign_raw_scores, 98.5))
    # Set decision boundary cleanly above benign p98.5 for <2% FPR and high attack recall.
    decision_boundary_raw = round(benign_p985_raw + 0.005, 6)
    print(
        f"Calibration: benign_median_raw={benign_median_raw:.4f}, benign_p985_raw={benign_p985_raw:.4f}, boundary={decision_boundary_raw:.4f}"
    )

    artifact = {
        "version": "1.0.0",
        "algorithm": "scikit-learn IsolationForest",
        "feature_names": FEATURE_NAMES,
        "n_estimators": N_ESTIMATORS,
        "max_samples": int(clf.max_samples_),
        "c_max_samples": round(average_path_length(float(clf.max_samples_)), 8),
        "calibration": {
            "benign_median_raw": round(benign_median_raw, 6),
            "decision_boundary_raw": decision_boundary_raw,
            "target_threshold": TARGET_THRESHOLD,
        },
        "trees": [serialize_tree_compact(est) for est in clf.estimators_],
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(artifact, separators=(",", ":"))
    output_path.write_text(serialized, encoding="utf-8")

    # Quick validation summary
    attack_samples = generate_attack_validation_corpus()
    attack_scores = []
    for sample in attack_samples:
        feats = extract_http_features(
            path=sample["path"],
            query=sample["query"],
            body=sample["body"],
            headers=sample["headers"],
            burst_count=sample["burst_count"],
        )
        raw_s, cal_s = score_exported_model(artifact, feats)
        attack_scores.append((sample["name"], raw_s, cal_s))

    benign_holdout = generate_benign_corpus(count=200, seed=999)
    benign_fps = 0
    for sample in benign_holdout:
        feats = extract_http_features(
            path=sample["path"],
            query=sample["query"],
            body=sample["body"],
            headers=sample["headers"],
            burst_count=sample["burst_count"],
        )
        _, cal_s = score_exported_model(artifact, feats)
        if cal_s >= TARGET_THRESHOLD:
            benign_fps += 1

    size_kb = len(serialized.encode("utf-8")) / 1024.0
    print(f"Exported IsolationForest model to: {output_path}")
    print(
        f"Artifact size: {size_kb:.2f} KB ({N_ESTIMATORS} trees, max_samples={clf.max_samples_})"
    )
    print(
        f"Benign holdout FPR: {benign_fps}/{len(benign_holdout)} ({benign_fps/len(benign_holdout)*100:.1f}%)"
    )
    for name, raw_s, cal_s in attack_scores:
        status = "DETECTED" if cal_s >= TARGET_THRESHOLD else "MISSED"
        print(f"  [{status}] {name:30s} raw={raw_s:.4f} calibrated={cal_s:.4f}")

    return artifact


if __name__ == "__main__":
    train_and_export()
