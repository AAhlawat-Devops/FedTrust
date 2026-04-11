"""
FedTrust evaluation harness.

Runs the analysis engine against every configuration in a test dataset,
compares the results against ground-truth labels, and computes the
empirical metrics required for the dissertation's hypothesis test:

    * Confusion matrix (TP, FP, TN, FN)
    * Precision  = TP / (TP + FP)
    * Recall     = TP / (TP + FN)
    * F1 score   = 2 * P * R / (P + R)
    * Accuracy   = (TP + TN) / total

Ground-truth file format (JSON):
    {
        "config_id_1": {
            "is_misconfigured": true,
            "expected_rule_ids": ["MS-01", "PA-02"],
            "description": "..."
        },
        ...
    }

A configuration is treated as a positive instance if `is_misconfigured`
is true. The tool's prediction is positive if it raises any finding,
negative otherwise. Per-rule accuracy is also tracked: a true positive
at the rule level requires that the predicted rule_id appears in the
expected_rule_ids list.
"""

import json
from pathlib import Path
from typing import Any

from .engine import AnalysisEngine
from .models import AnalysisResult, Configuration


def _classify(predicted_positive: bool, actual_positive: bool) -> str:
    """Return TP, FP, TN, or FN."""
    if predicted_positive and actual_positive:
        return "TP"
    if predicted_positive and not actual_positive:
        return "FP"
    if not predicted_positive and not actual_positive:
        return "TN"
    return "FN"


def _safe_div(num: float, denom: float) -> float:
    return num / denom if denom else 0.0


def compute_metrics(tp: int, fp: int, tn: int, fn: int) -> dict[str, float]:
    """Compute precision, recall, F1, and accuracy."""
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = _safe_div(2 * precision * recall, precision + recall)
    accuracy = _safe_div(tp + tn, tp + fp + tn + fn)
    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "accuracy": round(accuracy, 4),
    }


def run_evaluation(
    dataset_dir: str,
    ground_truth_path: str,
    output_path: str = "results/evaluation.json",
) -> int:
    """Run the full evaluation, write a JSON report, and return exit code."""
    dataset_path = Path(dataset_dir)
    if not dataset_path.is_dir():
        print(f"Error: dataset directory {dataset_dir} not found")
        return 2

    with open(ground_truth_path) as f:
        ground_truth: dict[str, dict[str, Any]] = json.load(f)

    engine = AnalysisEngine()

    # Load all test configurations recursively from the dataset directory
    configs: list[Configuration] = []
    for json_file in sorted(dataset_path.rglob("*.json")):
        try:
            cfg = Configuration.from_file(str(json_file))
            configs.append(cfg)
        except Exception as e:
            print(f"Skipped {json_file}: {e}")

    print(f"Loaded {len(configs)} test configurations")

    # Per-configuration evaluation
    per_config_results = []
    tp = fp = tn = fn = 0
    rule_tp = rule_fp = rule_fn = 0

    for cfg in configs:
        result = engine.analyse(cfg)

        gt = ground_truth.get(cfg.config_id)
        if gt is None:
            print(f"Warning: no ground truth for {cfg.config_id}; skipping")
            continue

        actual_pos = bool(gt["is_misconfigured"])
        predicted_pos = len(result.findings) > 0
        outcome = _classify(predicted_pos, actual_pos)

        if outcome == "TP":
            tp += 1
        elif outcome == "FP":
            fp += 1
        elif outcome == "TN":
            tn += 1
        elif outcome == "FN":
            fn += 1

        # Per-rule level evaluation
        expected_rule_ids = set(gt.get("expected_rule_ids", []))
        predicted_rule_ids = {f.rule_id for f in result.findings}

        rule_tp += len(predicted_rule_ids & expected_rule_ids)
        rule_fp += len(predicted_rule_ids - expected_rule_ids)
        rule_fn += len(expected_rule_ids - predicted_rule_ids)

        per_config_results.append({
            "config_id": cfg.config_id,
            "config_type": cfg.config_type.value,
            "actual_positive": actual_pos,
            "predicted_positive": predicted_pos,
            "outcome": outcome,
            "expected_rule_ids": sorted(expected_rule_ids),
            "predicted_rule_ids": sorted(predicted_rule_ids),
            "missed_rules": sorted(expected_rule_ids - predicted_rule_ids),
            "unexpected_rules": sorted(predicted_rule_ids - expected_rule_ids),
            "finding_count": len(result.findings),
        })

    config_metrics = compute_metrics(tp, fp, tn, fn)
    rule_metrics = compute_metrics(rule_tp, rule_fp, 0, rule_fn)

    report = {
        "dataset_size": len(configs),
        "configuration_level": {
            "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
            "metrics": config_metrics,
        },
        "rule_level": {
            "confusion_matrix": {"tp": rule_tp, "fp": rule_fp, "fn": rule_fn},
            "metrics": rule_metrics,
        },
        "per_configuration": per_config_results,
    }

    output_p = Path(output_path)
    output_p.parent.mkdir(parents=True, exist_ok=True)
    output_p.write_text(json.dumps(report, indent=2))

    print(f"\nWrote evaluation report to {output_path}")
    print(f"\n=== Configuration-level metrics ===")
    print(f"  TP={tp}  FP={fp}  TN={tn}  FN={fn}")
    print(f"  Precision: {config_metrics['precision']}")
    print(f"  Recall:    {config_metrics['recall']}")
    print(f"  F1 score:  {config_metrics['f1']}")
    print(f"  Accuracy:  {config_metrics['accuracy']}")
    print(f"\n=== Rule-level metrics ===")
    print(f"  TP={rule_tp}  FP={rule_fp}  FN={rule_fn}")
    print(f"  Precision: {rule_metrics['precision']}")
    print(f"  Recall:    {rule_metrics['recall']}")
    print(f"  F1 score:  {rule_metrics['f1']}")

    return 0
