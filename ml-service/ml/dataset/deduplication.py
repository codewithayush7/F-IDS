"""Duplicate inspection, deduplication, and group-ID generation utilities."""

import hashlib
import json
from collections.abc import Sequence

import pandas as pd


def _hashable_series(series: pd.Series) -> pd.Series:
    """Convert unhashable cell values (e.g. dict headers) to canonical JSON strings."""
    if series.dtype == object:
        return series.map(
            lambda v: json.dumps(v, sort_keys=True, default=str) if isinstance(v, (dict, list)) else v
        )
    return series


def _hashable_frame(frame: pd.DataFrame, columns: Sequence[str] | None = None) -> pd.DataFrame:
    subset = frame[list(columns)] if columns is not None else frame
    out = pd.DataFrame(index=subset.index)
    for col in subset.columns:
        out[col] = _hashable_series(subset[col])
    return out


def inspect_duplicates(
    frame: pd.DataFrame,
    feature_columns: Sequence[str] | None = None,
    label_column: str = "label",
) -> dict:
    """Inspect exact, feature-level, and conflicting-label duplicates before splitting."""
    if frame is None or frame.empty:
        raise ValueError("Dataset is empty")

    hashable_all = _hashable_frame(frame)
    exact_dups = int(hashable_all.duplicated().sum())

    if feature_columns is not None:
        feat_cols = list(feature_columns)
    else:
        feat_cols = [c for c in frame.columns if c != label_column]

    hashable_feats = _hashable_frame(frame, feat_cols)
    feature_dups = int(hashable_feats.duplicated().sum())

    conflicting_groups = 0
    if label_column in frame.columns and feat_cols:
        temp = hashable_feats.copy()
        temp["__label__"] = frame[label_column].astype(str)
        label_nunique = temp.groupby(feat_cols, dropna=False)["__label__"].nunique()
        conflicting_groups = int((label_nunique > 1).sum())

    return {
        "total_rows": len(frame),
        "exact_duplicate_rows": exact_dups,
        "feature_duplicate_rows": feature_dups,
        "conflicting_label_groups": conflicting_groups,
    }


def deduplicate_exact_rows(frame: pd.DataFrame) -> tuple[pd.DataFrame, int]:
    """Drop exact duplicate rows before splitting and return (deduped_df, removed_count)."""
    if frame is None or frame.empty:
        raise ValueError("Dataset is empty")
    hashable_all = _hashable_frame(frame)
    keep_mask = ~hashable_all.duplicated(keep="first")
    removed = int((~keep_mask).sum())
    deduped = frame.loc[keep_mask].reset_index(drop=True)
    return deduped, removed


def compute_feature_group_ids(
    frame: pd.DataFrame,
    key_columns: Sequence[str],
) -> pd.Series:
    """Compute deterministic group IDs from near-duplicate key columns for group splitting."""
    if not key_columns:
        raise ValueError("key_columns must not be empty")
    missing = set(key_columns) - set(frame.columns)
    if missing:
        raise ValueError(f"Missing group key columns: {sorted(missing)}")

    hashable = _hashable_frame(frame, key_columns)
    group_ids = [
        hashlib.sha256(
            json.dumps(list(row), sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()[:16]
        for row in hashable.itertuples(index=False, name=None)
    ]
    return pd.Series(group_ids, index=frame.index, name="group_id")
