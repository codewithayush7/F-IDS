"""Aggregate multi-seed experiment outputs into mean +/- std summaries and tables."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import numpy as np

RESEARCH_ROOT = Path(__file__).resolve().parents[2]
FULL_RESULTS_DIR = RESEARCH_ROOT / "results" / "full"


def _mean_std(values: list[float | None]) -> dict[str, Any]:
    valid = [float(v) for v in values if v is not None]
    if not valid:
        return {"mean": None, "std": None, "n": 0}
    return {
        "mean": float(np.mean(valid)),
        "std": float(np.std(valid, ddof=1)) if len(valid) > 1 else 0.0,
        "n": int(len(valid)),
    }


def aggregate_track_results(track_dir: Path) -> dict[str, Any]:
    """Aggregate all seed_<seed>.json files inside a track directory."""
    seed_files = sorted(track_dir.glob("seed_*.json"))
    if not seed_files:
        raise FileNotFoundError(f"No seed_*.json files found in {track_dir}")

    seed_payloads = [json.loads(p.read_text(encoding="utf-8")) for p in seed_files]
    track_name = seed_payloads[0]["track_name"]
    seeds = [p["seed"] for p in seed_payloads]
    class_names = seed_payloads[0]["class_names"]

    # 1. Centralized models
    centralized_summary: dict[str, Any] = {}
    cent_model_names = list(seed_payloads[0]["centralized"]["models"].keys())
    for m in cent_model_names:
        records = [p["centralized"]["models"][m] for p in seed_payloads]
        centralized_summary[m] = _summarize_single_regime(records, class_names, metric_key="test_metrics")

    # 2. Local-only regimes
    local_summary: dict[str, Any] = {}
    for loc_key in seed_payloads[0]["local_only"].keys():
        loc_models = list(seed_payloads[0]["local_only"][loc_key]["models"].keys())
        local_summary[loc_key] = {}
        for m in loc_models:
            recs = [p["local_only"][loc_key]["models"][m] for p in seed_payloads]
            local_summary[loc_key][m] = {
                "accuracy": _mean_std([r["mean_accuracy"] for r in recs]),
                "f1_macro": _mean_std([r["mean_f1_macro"] for r in recs]),
                "f1_weighted": _mean_std([r["mean_f1_weighted"] for r in recs]),
            }

    # 3. Federated FedAvg regimes
    federated_summary: dict[str, Any] = {}
    for fed_key in seed_payloads[0]["federated"].keys():
        recs = [p["federated"][fed_key] for p in seed_payloads]
        summary = _summarize_single_regime(recs, class_names, metric_key="final_test_metrics")
        summary["total_payload_bytes"] = _mean_std(
            [r["total_communication_payload_bytes"] for r in recs]
        )
        summary["total_wire_bytes"] = _mean_std(
            [r["total_communication_serialized_wire_bytes"] for r in recs]
        )
        summary["round_convergence"] = _aggregate_round_curves(recs)
        federated_summary[fed_key] = summary

    aggregated = {
        "track_name": track_name,
        "seeds": seeds,
        "num_seeds": len(seeds),
        "class_names": class_names,
        "source_files": [str(p.name) for p in seed_files],
        "centralized": centralized_summary,
        "local_only": local_summary,
        "federated": federated_summary,
    }

    out_path = track_dir / f"summary_{track_name}.json"
    out_path.write_text(json.dumps(aggregated, indent=2), encoding="utf-8")
    return aggregated


def _summarize_single_regime(
    records: list[dict[str, Any]],
    class_names: list[str],
    *,
    metric_key: str,
) -> dict[str, Any]:
    metrics_list = [r[metric_key] for r in records]
    train_times = [r.get("train_seconds", r.get("total_training_seconds")) for r in records]

    per_class_agg = {}
    for cls in class_names:
        per_class_agg[cls] = {
            "precision": _mean_std([m["per_class"][cls]["precision"] for m in metrics_list]),
            "recall": _mean_std([m["per_class"][cls]["recall"] for m in metrics_list]),
            "f1": _mean_std([m["per_class"][cls]["f1"] for m in metrics_list]),
        }

    latencies = [r.get("inference_latency", {}) for r in records]
    return {
        "accuracy": _mean_std([m["accuracy"] for m in metrics_list]),
        "precision_macro": _mean_std([m["precision_macro"] for m in metrics_list]),
        "recall_macro": _mean_std([m["recall_macro"] for m in metrics_list]),
        "f1_macro": _mean_std([m["f1_macro"] for m in metrics_list]),
        "precision_weighted": _mean_std([m["precision_weighted"] for m in metrics_list]),
        "recall_weighted": _mean_std([m["recall_weighted"] for m in metrics_list]),
        "f1_weighted": _mean_std([m["f1_weighted"] for m in metrics_list]),
        "roc_auc_macro": _mean_std([m.get("roc_auc_macro") for m in metrics_list]),
        "pr_auc_macro": _mean_std([m.get("pr_auc_macro") for m in metrics_list]),
        "train_seconds": _mean_std(train_times),
        "inference_latency_median_ms": _mean_std([l.get("median_ms") for l in latencies]),
        "inference_latency_p95_ms": _mean_std([l.get("p95_ms") for l in latencies]),
        "inference_latency_p99_ms": _mean_std([l.get("p99_ms") for l in latencies]),
        "per_class": per_class_agg,
    }


def _aggregate_round_curves(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Aggregate val_round_history across seeds per round index."""
    n_rounds = len(records[0]["val_round_history"])
    curve = []
    for r_idx in range(n_rounds):
        round_num = records[0]["val_round_history"][r_idx]["round"]
        accs = [rec["val_round_history"][r_idx]["val_accuracy"] for rec in records]
        f1s = [rec["val_round_history"][r_idx]["val_f1_macro"] for rec in records]
        curve.append(
            {
                "round": int(round_num),
                "val_accuracy": _mean_std(accs),
                "val_f1_macro": _mean_std(f1s),
            }
        )
    return curve


def main() -> None:
    parser = argparse.ArgumentParser(description="Aggregate multi-seed experiment outputs")
    parser.add_argument("--track", default="all")
    args = parser.parse_args()

    if not FULL_RESULTS_DIR.exists():
        print(f"No results directory found at {FULL_RESULTS_DIR}")
        return

    dirs = (
        [FULL_RESULTS_DIR / args.track]
        if args.track != "all"
        else sorted(p for p in FULL_RESULTS_DIR.iterdir() if p.is_dir())
    )
    for d in dirs:
        if any(d.glob("seed_*.json")):
            agg = aggregate_track_results(d)
            print(f"[OK] Aggregated {agg['track_name']} ({agg['num_seeds']} seeds)")


if __name__ == "__main__":
    main()
