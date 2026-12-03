"""Federated preprocessing utilities using sufficient-statistics aggregation."""

from collections.abc import Sequence

import numpy as np
import pandas as pd
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler


def compute_local_scaler_stats(X) -> dict:
    """Compute local sufficient statistics (count, sum, sum of squares) without sharing raw data."""
    arr = np.asarray(X, dtype=float)
    if arr.ndim != 2 or arr.shape[0] == 0:
        raise ValueError("Input features must be a non-empty 2D array")

    valid = np.isfinite(arr)
    counts = valid.sum(axis=0).astype(int)
    safe = np.where(valid, arr, 0.0)
    feature_sum = safe.sum(axis=0)
    feature_sum_sq = (safe ** 2).sum(axis=0)

    return {
        "num_examples": int(arr.shape[0]),
        "n_features": int(arr.shape[1]),
        "counts": counts.tolist(),
        "sum": feature_sum.tolist(),
        "sum_sq": feature_sum_sq.tolist(),
    }


def aggregate_scaler_stats(client_stats: list[dict]) -> dict:
    """Aggregate client sufficient statistics into global mean, variance, and scale."""
    if not client_stats:
        raise ValueError("At least one client stats entry is required")

    n_features = int(client_stats[0]["n_features"])
    total_examples = 0
    total_counts = np.zeros(n_features, dtype=int)
    total_sum = np.zeros(n_features, dtype=float)
    total_sum_sq = np.zeros(n_features, dtype=float)

    for stats in client_stats:
        if int(stats["n_features"]) != n_features:
            raise ValueError("Client feature counts do not match")
        total_examples += int(stats["num_examples"])
        total_counts += np.asarray(stats["counts"], dtype=int)
        total_sum += np.asarray(stats["sum"], dtype=float)
        total_sum_sq += np.asarray(stats["sum_sq"], dtype=float)

    if total_examples <= 0:
        raise ValueError("Total examples across clients must be positive")

    safe_counts = np.maximum(total_counts, 1)
    mean = total_sum / safe_counts
    mean_sq = total_sum_sq / safe_counts
    var = np.maximum(mean_sq - mean ** 2, 0.0)
    scale = np.where(var > 0.0, np.sqrt(var), 1.0)

    return {
        "n_features": n_features,
        "num_examples": total_examples,
        "mean": mean.tolist(),
        "var": var.tolist(),
        "scale": scale.tolist(),
    }


def build_federated_preprocessor(
    global_stats: dict,
    feature_names: Sequence[str] | None = None,
) -> Pipeline:
    """Construct a frozen imputer + scaler pipeline from aggregated global statistics."""
    n_features = int(global_stats["n_features"])
    mean = np.asarray(global_stats["mean"], dtype=float)
    var = np.asarray(global_stats["var"], dtype=float)
    scale = np.asarray(global_stats["scale"], dtype=float)

    if mean.shape != (n_features,) or var.shape != (n_features,) or scale.shape != (n_features,):
        raise ValueError("Global scaler statistics shape mismatch")

    preprocessor = Pipeline([
        ("imputer", SimpleImputer(strategy="mean")),
        ("scaler", StandardScaler()),
    ])

    dummy = np.zeros((2, n_features), dtype=float)
    if feature_names is not None:
        dummy_input = pd.DataFrame(dummy, columns=list(feature_names))
    else:
        dummy_input = dummy
    preprocessor.fit(dummy_input)

    imputer = preprocessor.named_steps["imputer"]
    scaler = preprocessor.named_steps["scaler"]
    imputer.statistics_ = mean.copy()
    scaler.mean_ = mean.copy()
    scaler.var_ = var.copy()
    scaler.scale_ = scale.copy()
    scaler.n_samples_seen_ = int(global_stats["num_examples"])

    return preprocessor
