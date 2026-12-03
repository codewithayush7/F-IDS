"""Unit tests for multi-seed result aggregation, latency profiling, and plotting."""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from src.evaluation.metrics import evaluate_predictions, measure_inference_latency
from src.evaluation.plots import plot_confusion_matrix_normalized, plot_federated_convergence
from src.experiments.aggregate_results import aggregate_track_results
from src.models.baselines import create_baseline_model


def test_create_baseline_model_accepts_solver_params() -> None:
    lr_lbfgs = create_baseline_model("logistic_regression", lr_solver="lbfgs", lr_max_iter=300, lr_tol=1e-3)
    lr_saga = create_baseline_model("logistic_regression", lr_solver="saga", lr_max_iter=200, lr_tol=1e-3)
    assert lr_lbfgs.solver == "lbfgs"
    assert lr_saga.solver == "saga"
    assert lr_saga.max_iter == 200


def test_metrics_and_latency_profiler() -> None:
    y_true = np.array([0, 0, 1, 1, 0, 1], dtype=np.int64)
    y_pred = np.array([0, 1, 1, 1, 0, 0], dtype=np.int64)
    y_proba = np.array(
        [[0.9, 0.1], [0.4, 0.6], [0.2, 0.8], [0.1, 0.9], [0.8, 0.2], [0.7, 0.3]],
        dtype=np.float32,
    )
    res = evaluate_predictions(y_true, y_pred, class_names=["Normal", "Other/Anomaly"], y_proba=y_proba)
    assert 0.0 <= res["accuracy"] <= 1.0
    assert res["roc_auc_macro"] is not None
    assert res["pr_auc_macro"] is not None

    X = np.ones((20, 4), dtype=np.float32)
    lat = measure_inference_latency(lambda b: b, X, single_event_trials=20, warmup_trials=5, batch_size=10)
    assert lat["median_ms"] >= 0.0
    assert lat["p95_ms"] >= lat["median_ms"]
    assert lat["p99_ms"] >= lat["p95_ms"]


def test_aggregate_results_and_plotting(tmp_path: Path) -> None:
    track_dir = tmp_path / "dummy_track"
    track_dir.mkdir(parents=True)

    for idx, seed in enumerate([42, 123]):
        acc = 0.80 + 0.04 * idx
        f1 = 0.70 + 0.04 * idx
        payload = {
            "track_name": "dummy_track",
            "seed": seed,
            "class_names": ["Normal", "Other/Anomaly"],
            "centralized": {
                "models": {
                    "torch_mlp": {
                        "train_seconds": 5.0 + idx,
                        "inference_latency": {"median_ms": 0.5, "p95_ms": 0.9, "p99_ms": 1.1},
                        "test_metrics": {
                            "accuracy": acc,
                            "precision_macro": f1,
                            "recall_macro": f1,
                            "f1_macro": f1,
                            "precision_weighted": acc,
                            "recall_weighted": acc,
                            "f1_weighted": acc,
                            "roc_auc_macro": 0.85,
                            "pr_auc_macro": 0.82,
                            "per_class": {
                                "Normal": {"precision": acc, "recall": acc, "f1": acc},
                                "Other/Anomaly": {"precision": f1, "recall": f1, "f1": f1},
                            },
                        },
                    }
                }
            },
            "local_only": {
                "iid": {
                    "models": {
                        "torch_mlp": {
                            "mean_accuracy": acc - 0.05,
                            "mean_f1_macro": f1 - 0.05,
                            "mean_f1_weighted": acc - 0.05,
                        }
                    }
                }
            },
            "federated": {
                "iid": {
                    "total_training_seconds": 10.0,
                    "total_communication_payload_bytes": 10000,
                    "total_communication_serialized_wire_bytes": 10500,
                    "inference_latency": {"median_ms": 0.5, "p95_ms": 0.8, "p99_ms": 1.0},
                    "val_round_history": [
                        {"round": 0, "val_accuracy": 0.5, "val_f1_macro": 0.4},
                        {"round": 1, "val_accuracy": acc, "val_f1_macro": f1},
                    ],
                    "final_test_metrics": {
                        "accuracy": acc,
                        "precision_macro": f1,
                        "recall_macro": f1,
                        "f1_macro": f1,
                        "precision_weighted": acc,
                        "recall_weighted": acc,
                        "f1_weighted": acc,
                        "roc_auc_macro": 0.84,
                        "pr_auc_macro": 0.80,
                        "per_class": {
                            "Normal": {"precision": acc, "recall": acc, "f1": acc},
                            "Other/Anomaly": {"precision": f1, "recall": f1, "f1": f1},
                        },
                    },
                }
            },
        }
        (track_dir / f"seed_{seed}.json").write_text(json.dumps(payload), encoding="utf-8")

    summary = aggregate_track_results(track_dir)
    assert summary["num_seeds"] == 2
    assert np.isclose(summary["centralized"]["torch_mlp"]["accuracy"]["mean"], 0.82)
    assert len(summary["federated"]["iid"]["round_convergence"]) == 2

    fig_conv = plot_federated_convergence(summary, output_dir=tmp_path)
    fig_cm = plot_confusion_matrix_normalized(
        [[50, 5], [3, 42]], ["Normal", "Other/Anomaly"], "Test CM", "cm.png", output_dir=tmp_path
    )
    assert fig_conv.is_file()
    assert fig_cm.is_file()


def test_frozen_yaml_configs_are_valid() -> None:
    import yaml

    cfg_dir = Path(__file__).resolve().parents[1] / "configs"
    for fname in ("csic2010.yaml", "cicids2017_fids5.yaml", "cicids2017_native.yaml"):
        cfg = yaml.safe_load((cfg_dir / fname).read_text(encoding="utf-8"))
        assert cfg["seeds"] == [42, 123, 456, 789, 1024]
        assert cfg["federated"]["num_clients"] == 5
        assert cfg["federated"]["num_rounds"] == 20
        assert "random_forest" in cfg["centralized"]["models"]
        assert len(cfg["federated"]["partitions"]) == 3
