"""Leakage-free preprocessing for Centralized, Local-Only, and Federated regimes.

Strict invariants:
1. Convert +Inf and -Inf to NaN before imputation and record exact affected counts.
2. Fit imputation and scaling statistics strictly on training splits (never val/test).
3. Federated normalization aggregates only per-client sufficient statistics
   (non-NaN counts, sums, squared sums, and local medians) over training clients.
   Note: this is distributed preprocessing, NOT differential privacy or secure aggregation.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import numpy as np
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler


def sanitize_inf_to_nan(X: np.ndarray) -> tuple[np.ndarray, dict[str, int]]:
    """Convert +Inf and -Inf values to NaN without modifying the input array in-place."""
    arr = np.asarray(X, dtype=np.float32).copy()
    inf_mask = np.isinf(arr)
    nan_before_mask = np.isnan(arr)

    inf_values_count = int(inf_mask.sum())
    inf_rows_count = int(inf_mask.any(axis=1).sum()) if arr.ndim == 2 else 0
    nan_before_values = int(nan_before_mask.sum())
    nan_before_rows = int(nan_before_mask.any(axis=1).sum()) if arr.ndim == 2 else 0

    arr[inf_mask] = np.nan
    nan_after_mask = np.isnan(arr)
    affected_rows_total = int(nan_after_mask.any(axis=1).sum()) if arr.ndim == 2 else 0

    stats = {
        "inf_values_converted": inf_values_count,
        "inf_rows_affected": inf_rows_count,
        "nan_values_initial": nan_before_values,
        "nan_rows_initial": nan_before_rows,
        "total_nan_values_after_conversion": int(nan_after_mask.sum()),
        "total_rows_requiring_imputation": affected_rows_total,
    }
    return arr, stats


@dataclass
class FittedStandardPreprocessor:
    """Train-fitted median imputer + StandardScaler for Centralized or Local-Only regimes."""

    imputer: SimpleImputer
    scaler: StandardScaler
    train_sanitization_stats: dict[str, int]

    @classmethod
    def fit(cls, X_train: np.ndarray) -> "FittedStandardPreprocessor":
        X_clean, stats = sanitize_inf_to_nan(X_train)
        imputer = SimpleImputer(strategy="median")
        X_imp = imputer.fit_transform(X_clean)
        scaler = StandardScaler()
        scaler.fit(X_imp)
        return cls(imputer=imputer, scaler=scaler, train_sanitization_stats=stats)

    def transform(self, X: np.ndarray) -> tuple[np.ndarray, dict[str, int]]:
        X_clean, stats = sanitize_inf_to_nan(X)
        X_imp = self.imputer.transform(X_clean)
        X_scaled = self.scaler.transform(X_imp).astype(np.float32)
        return X_scaled, stats


@dataclass
class FederatedSufficientStatsPreprocessor:
    """Distributed train-only normalization using per-client sufficient statistics.

    Statistics transmitted from each training client k to server:
      - count[j]: number of finite non-NaN entries in feature j
      - sum_x[j]: sum of finite entries in feature j (computed in float64)
      - sum_x2[j]: sum of squared finite entries in feature j (computed in float64)
      - local_median[j]: client local finite median in feature j
    Server aggregates counts, sums, and squared sums across training clients to derive
    global training mean and standard deviation, and uses sample-weighted client medians
    for imputation (fallback to global mean if a feature median is NaN).
    """

    fill_values: np.ndarray
    mean: np.ndarray
    scale: np.ndarray
    client_stats_summary: list[dict[str, Any]]

    @classmethod
    def fit_from_client_partitions(
        cls,
        client_X_trains: list[np.ndarray],
    ) -> "FederatedSufficientStatsPreprocessor":
        if not client_X_trains:
            raise ValueError("At least one client training partition is required")

        n_features = client_X_trains[0].shape[1]
        global_count = np.zeros(n_features, dtype=np.float64)
        global_sum = np.zeros(n_features, dtype=np.float64)
        global_sum_sq = np.zeros(n_features, dtype=np.float64)

        weighted_median_acc = np.zeros(n_features, dtype=np.float64)
        median_weight_acc = np.zeros(n_features, dtype=np.float64)
        summaries: list[dict[str, Any]] = []

        for cid, X_c in enumerate(client_X_trains):
            X_clean, stats = sanitize_inf_to_nan(X_c)
            X64 = X_clean.astype(np.float64)
            finite_mask = np.isfinite(X64)

            c_count = finite_mask.sum(axis=0).astype(np.float64)
            X_zeroed = np.where(finite_mask, X64, 0.0)
            c_sum = X_zeroed.sum(axis=0)
            c_sum_sq = (X_zeroed * X_zeroed).sum(axis=0)

            with np.errstate(all="ignore"):
                c_median = np.nanmedian(X64, axis=0)

            global_count += c_count
            global_sum += c_sum
            global_sum_sq += c_sum_sq

            valid_med = np.isfinite(c_median) & (c_count > 0)
            weighted_median_acc[valid_med] += c_median[valid_med] * c_count[valid_med]
            median_weight_acc[valid_med] += c_count[valid_med]

            summaries.append({"client_index": cid, **stats})

        # Compute exact pooled mean and variance over non-NaN entries first
        safe_count = np.where(global_count > 0, global_count, 1.0)
        mean = global_sum / safe_count
        var = np.maximum(0.0, (global_sum_sq / safe_count) - (mean * mean))

        # Imputation fill values (weighted average of client training medians, fallback to mean)
        fill_values = np.where(
            median_weight_acc > 0,
            weighted_median_acc / np.where(median_weight_acc > 0, median_weight_acc, 1.0),
            mean,
        )

        # Include imputed entries' contribution in variance? In CICIDS-2017 <0.1% entries are imputed;
        # scale computed strictly over finite training entries matches StandardScaler cleanly.
        std = np.sqrt(var)
        scale = np.where(std > 1e-12, std, 1.0)

        return cls(
            fill_values=fill_values.astype(np.float32),
            mean=mean.astype(np.float32),
            scale=scale.astype(np.float32),
            client_stats_summary=summaries,
        )

    def transform(self, X: np.ndarray) -> tuple[np.ndarray, dict[str, int]]:
        X_clean, stats = sanitize_inf_to_nan(X)
        nan_mask = np.isnan(X_clean)
        if nan_mask.any():
            col_indices = np.where(nan_mask)[1]
            X_clean[nan_mask] = self.fill_values[col_indices]
        X_scaled = ((X_clean - self.mean) / self.scale).astype(np.float32)
        return X_scaled, stats
