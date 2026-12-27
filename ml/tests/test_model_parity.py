"""
Parity & quality test suite for SentinelLog's IsolationForest model:
  1. Verifies compact JSON artifact size stays bounded (< 85 KB, target ~40-75 KB).
  2. Verifies exported tree evaluation matches live scikit-learn score_samples() to < 1e-3.
  3. Verifies benign holdout false positive rate stays <= 3% and attack recall >= 90%.
  4. Verifies exact Python vs. TypeScript edge inference parity.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import numpy as np
from sklearn.ensemble import IsolationForest

ML_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = ML_DIR.parent
sys.path.insert(0, str(ML_DIR))

from dataset_generator import (  # noqa: E402
    extract_http_features,
    generate_attack_validation_corpus,
    generate_benign_corpus,
)
from train_isolation_forest import (  # noqa: E402
    CONTAMINATION,
    DEFAULT_EXPORT_PATH,
    MAX_SAMPLES,
    N_ESTIMATORS,
    RANDOM_STATE,
    TARGET_THRESHOLD,
    build_training_matrix,
    score_exported_model,
    train_and_export,
)


def _load_or_train_model() -> dict:
    if not DEFAULT_EXPORT_PATH.exists():
        return train_and_export(DEFAULT_EXPORT_PATH)
    return json.loads(DEFAULT_EXPORT_PATH.read_text(encoding="utf-8"))


def test_artifact_size_and_structure() -> None:
    model = _load_or_train_model()
    raw_bytes = DEFAULT_EXPORT_PATH.read_bytes()
    size_kb = len(raw_bytes) / 1024.0

    assert model["n_estimators"] == N_ESTIMATORS
    assert model["max_samples"] == MAX_SAMPLES
    assert len(model["trees"]) == N_ESTIMATORS
    assert 15.0 <= size_kb <= 85.0, f"Unexpected model artifact size: {size_kb:.2f} KB"


def test_exported_trees_match_sklearn_exact_scores() -> None:
    model = _load_or_train_model()
    X_train, _ = build_training_matrix()
    clf = IsolationForest(
        n_estimators=N_ESTIMATORS,
        max_samples=MAX_SAMPLES,
        contamination=CONTAMINATION,
        random_state=RANDOM_STATE,
    )
    clf.fit(X_train)

    test_cases = (
        generate_benign_corpus(count=20, seed=123)
        + generate_attack_validation_corpus()
    )
    X_test = np.array(
        [
            extract_http_features(
                s["path"], s["query"], s["body"], s["headers"], s["burst_count"]
            )
            for s in test_cases
        ],
        dtype=np.float32,
    )
    sklearn_raw_scores = -clf.score_samples(X_test)

    for idx, sample in enumerate(test_cases):
        feats = extract_http_features(
            sample["path"],
            sample["query"],
            sample["body"],
            sample["headers"],
            sample["burst_count"],
        )
        exported_raw, _ = score_exported_model(model, feats)
        diff = abs(exported_raw - float(sklearn_raw_scores[idx]))
        assert diff < 1e-3, (
            f"Score mismatch at sample {idx}: {exported_raw} vs {sklearn_raw_scores[idx]}"
        )


def test_detection_recall_and_low_false_positive_rate() -> None:
    model = _load_or_train_model()

    benign_holdout = generate_benign_corpus(count=200, seed=2026)
    false_positives = 0
    for sample in benign_holdout:
        feats = extract_http_features(
            sample["path"],
            sample["query"],
            sample["body"],
            sample["headers"],
            sample["burst_count"],
        )
        _, cal = score_exported_model(model, feats)
        if cal >= TARGET_THRESHOLD:
            false_positives += 1

    fpr = false_positives / len(benign_holdout)
    assert fpr <= 0.03, f"False positive rate too high: {fpr:.3f}"

    attacks = generate_attack_validation_corpus()
    detected = 0
    for sample in attacks:
        feats = extract_http_features(
            sample["path"],
            sample["query"],
            sample["body"],
            sample["headers"],
            sample["burst_count"],
        )
        _, cal = score_exported_model(model, feats)
        if cal >= TARGET_THRESHOLD:
            detected += 1

    recall = detected / len(attacks)
    assert recall >= 0.90, (
        f"Attack detection recall too low: {recall:.3f} ({detected}/{len(attacks)})"
    )


def test_typescript_edge_scorer_parity() -> None:
    ts_scorer = (
        REPO_ROOT
        / "services"
        / "defender-proxy"
        / "src"
        / "engines"
        / "isolationForest.ts"
    )
    tsx_bin = REPO_ROOT / "node_modules" / ".bin" / "tsx"
    if not ts_scorer.exists() or not tsx_bin.exists():
        return

    model = _load_or_train_model()
    samples = (
        generate_benign_corpus(count=10, seed=77)
        + generate_attack_validation_corpus()
    )

    ts_script = """
import { extractHttpFeatures } from './packages/shared/src/features.ts';
import { scoreIsolationForest } from './services/defender-proxy/src/engines/isolationForest.ts';
import fs from 'node:fs';
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const results = input.map((s) => {
  const { features } = extractHttpFeatures({
    path: s.path,
    query: s.query,
    body: s.body,
    headers: s.headers,
    burstCount: s.burst_count,
  });
  const res = scoreIsolationForest(features);
  return { features, rawScore: res.rawScore, anomalyScore: res.anomalyScore };
});
process.stdout.write(JSON.stringify(results));
"""
    proc = subprocess.run(
        [str(tsx_bin), "-e", ts_script],
        input=json.dumps(samples),
        cwd=str(REPO_ROOT),
        text=True,
        capture_output=True,
        check=True,
    )
    ts_results = json.loads(proc.stdout)
    assert len(ts_results) == len(samples)

    for idx, sample in enumerate(samples):
        py_feats = extract_http_features(
            sample["path"],
            sample["query"],
            sample["body"],
            sample["headers"],
            sample["burst_count"],
        )
        py_raw, py_cal = score_exported_model(model, py_feats)
        ts_row = ts_results[idx]

        for f_i, (pf, tf) in enumerate(zip(py_feats, ts_row["features"])):
            assert abs(pf - tf) < 1e-4, (
                f"Feature {f_i} mismatch on sample {idx}: py={pf} ts={tf}"
            )

        assert abs(py_raw - ts_row["rawScore"]) < 1e-5, (
            f"Raw score parity mismatch on sample {idx}: py={py_raw} ts={ts_row['rawScore']}"
        )
        assert abs(py_cal - ts_row["anomalyScore"]) < 1e-4, (
            f"Calibrated score parity mismatch on sample {idx}: py={py_cal} ts={ts_row['anomalyScore']}"
        )
