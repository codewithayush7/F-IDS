"""Comprehensive classification metrics, AUC checks, and inference latency profiling."""

from __future__ import annotations

import time
from typing import Any, Callable, Sequence

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.preprocessing import label_binarize


def evaluate_predictions(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    *,
    class_names: Sequence[str],
    y_proba: np.ndarray | None = None,
) -> dict[str, Any]:
    """Compute full accuracy, macro/weighted/per-class P/R/F1, confusion matrix, and safe AUC."""
    num_classes = len(class_names)
    labels_idx = list(range(num_classes))

    y_true_arr = np.asarray(y_true, dtype=np.int64)
    y_pred_arr = np.asarray(y_pred, dtype=np.int64)

    report_dict = classification_report(
        y_true_arr,
        y_pred_arr,
        labels=labels_idx,
        target_names=list(class_names),
        output_dict=True,
        zero_division=0,
    )

    per_class = {
        str(name): {
            "precision": float(report_dict[str(name)]["precision"]),
            "recall": float(report_dict[str(name)]["recall"]),
            "f1": float(report_dict[str(name)]["f1-score"]),
            "support": int(report_dict[str(name)]["support"]),
        }
        for name in class_names
    }

    cm = confusion_matrix(y_true_arr, y_pred_arr, labels=labels_idx).tolist()

    roc_auc_macro: float | None = None
    pr_auc_macro: float | None = None
    auc_note = "Probabilities not supplied"

    if y_proba is not None:
        proba = np.asarray(y_proba, dtype=np.float64)
        unique_true = np.unique(y_true_arr)
        if proba.shape[0] != len(y_true_arr) or proba.shape[1] != num_classes:
            auc_note = f"Probability matrix shape {proba.shape} does not match ({len(y_true_arr)}, {num_classes})"
        elif len(unique_true) < 2:
            auc_note = "Fewer than 2 distinct classes in ground truth; AUC undefined"
        elif num_classes == 2:
            roc_auc_macro = float(roc_auc_score(y_true_arr, proba[:, 1]))
            pr_auc_macro = float(average_precision_score(y_true_arr, proba[:, 1]))
            auc_note = "Binary positive-class ROC-AUC and PR-AUC computed"
        elif len(unique_true) == num_classes:
            y_bin = label_binarize(y_true_arr, classes=labels_idx)
            roc_auc_macro = float(
                roc_auc_score(y_bin, proba, multi_class="ovr", average="macro")
            )
            pr_auc_macro = float(average_precision_score(y_bin, proba, average="macro"))
            auc_note = "Multi-class macro OvR ROC-AUC and PR-AUC computed across all classes"
        else:
            auc_note = (
                f"Only {len(unique_true)} of {num_classes} classes present in split; "
                "full multi-class OvR ROC-AUC skipped"
            )

    return {
        "num_samples": int(len(y_true_arr)),
        "accuracy": float(accuracy_score(y_true_arr, y_pred_arr)),
        "precision_macro": float(
            precision_score(y_true_arr, y_pred_arr, labels=labels_idx, average="macro", zero_division=0)
        ),
        "recall_macro": float(
            recall_score(y_true_arr, y_pred_arr, labels=labels_idx, average="macro", zero_division=0)
        ),
        "f1_macro": float(
            f1_score(y_true_arr, y_pred_arr, labels=labels_idx, average="macro", zero_division=0)
        ),
        "precision_weighted": float(
            precision_score(y_true_arr, y_pred_arr, labels=labels_idx, average="weighted", zero_division=0)
        ),
        "recall_weighted": float(
            recall_score(y_true_arr, y_pred_arr, labels=labels_idx, average="weighted", zero_division=0)
        ),
        "f1_weighted": float(
            f1_score(y_true_arr, y_pred_arr, labels=labels_idx, average="weighted", zero_division=0)
        ),
        "roc_auc_macro": roc_auc_macro,
        "pr_auc_macro": pr_auc_macro,
        "auc_note": auc_note,
        "per_class": per_class,
        "confusion_matrix": cm,
        "class_names": list(class_names),
    }


def measure_inference_latency(
    predict_fn: Callable[[np.ndarray], Any],
    X_sample: np.ndarray,
    *,
    single_event_trials: int = 200,
    batch_size: int = 1024,
    warmup_trials: int = 20,
    seed: int = 42,
) -> dict[str, Any]:
    """Measure genuine single-sample and batch inference latency (median, P95, P99 in ms)."""
    rng = np.random.default_rng(seed)
    n = len(X_sample)
    if n == 0:
        raise ValueError("X_sample cannot be empty")

    sample_indices = rng.integers(0, n, size=single_event_trials + warmup_trials)

    # Warmup
    for idx in sample_indices[:warmup_trials]:
        _ = predict_fn(X_sample[idx : idx + 1])

    latencies_ms: list[float] = []
    for idx in sample_indices[warmup_trials:]:
        row = X_sample[idx : idx + 1]
        t0 = time.perf_counter()
        _ = predict_fn(row)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    arr = np.asarray(latencies_ms, dtype=np.float64)

    # Batched throughput
    batch = X_sample[: min(batch_size, n)]
    t0 = time.perf_counter()
    _ = predict_fn(batch)
    batch_elapsed_s = max(1e-9, time.perf_counter() - t0)

    return {
        "single_event_trials": int(single_event_trials),
        "median_ms": float(np.percentile(arr, 50)),
        "p95_ms": float(np.percentile(arr, 95)),
        "p99_ms": float(np.percentile(arr, 99)),
        "mean_ms": float(np.mean(arr)),
        "batch_size": int(len(batch)),
        "batch_total_ms": float(batch_elapsed_s * 1000.0),
        "batch_throughput_samples_per_sec": float(len(batch) / batch_elapsed_s),
    }
