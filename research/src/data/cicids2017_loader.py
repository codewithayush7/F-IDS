"""CICIDS-2017 CSV loader, schema cleaner, NaN/Inf auditor, and explicit F-IDS label mapper."""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
from typing import Any

import numpy as np
import pandas as pd

# Audited explicit mapping from CICIDS-2017 native labels to F-IDS 5 canonical classes.
# Provenance (original native label) is ALWAYS preserved in `native_label`.
CICIDS_TO_FIDS_MAP: dict[str, tuple[str, str]] = {
    "BENIGN": (
        "Normal",
        "Benign background network flows",
    ),
    "Web Attack - Sql Injection": (
        "SQL Injection",
        "Direct semantic match (HTTP SQL injection flows); note extreme scarcity (~21 rows)",
    ),
    "Web Attack - XSS": (
        "XSS",
        "Direct semantic match (HTTP cross-site scripting flows)",
    ),
    "Web Attack - Brute Force": (
        "Brute Force",
        "HTTP/web login brute-force attacks (provenance kept distinct from Patator)",
    ),
    "FTP-Patator": (
        "Brute Force",
        "Network credential brute-force attack against FTP (Decision 2; provenance preserved)",
    ),
    "SSH-Patator": (
        "Brute Force",
        "Network credential brute-force attack against SSH (Decision 2; provenance preserved)",
    ),
    "DDoS": (
        "Other/Anomaly",
        "Volumetric distributed denial-of-service anomaly (outside Normal/SQLi/XSS/Brute Force)",
    ),
    "DoS Hulk": (
        "Other/Anomaly",
        "HTTP flood DoS anomaly mapped to Other/Anomaly",
    ),
    "DoS GoldenEye": (
        "Other/Anomaly",
        "HTTP DoS anomaly mapped to Other/Anomaly",
    ),
    "DoS slowloris": (
        "Other/Anomaly",
        "Slow-rate HTTP DoS anomaly mapped to Other/Anomaly",
    ),
    "DoS Slowhttptest": (
        "Other/Anomaly",
        "Slow-rate HTTP DoS anomaly mapped to Other/Anomaly",
    ),
    "PortScan": (
        "Other/Anomaly",
        "Network reconnaissance/port scan anomaly mapped to Other/Anomaly",
    ),
    "Bot": (
        "Other/Anomaly",
        "Botnet C2/infection flow anomaly mapped to Other/Anomaly",
    ),
    "Infiltration": (
        "Other/Anomaly",
        "Network infiltration anomaly mapped to Other/Anomaly",
    ),
    "Heartbleed": (
        "Other/Anomaly",
        "TLS Heartbleed exploit anomaly mapped to Other/Anomaly",
    ),
}


def normalize_native_label(raw_label: Any) -> str:
    """Normalize known encoding/mojibake artifacts in CICIDS-2017 Web Attack labels."""
    if pd.isna(raw_label):
        raise ValueError("Encountered NaN label in CICIDS-2017")
    s = str(raw_label).strip()
    # Replace mojibake / replacement char / en-dash / double-space between 'Web Attack' and subtype
    s = re.sub(r"^Web Attack(?:\s*[^\w\s]+|\s{2,})\s*", "Web Attack - ", s)
    s = re.sub(r"^Web Attack\s+-\s+", "Web Attack - ", s)
    s = re.sub(r"\s+", " ", s)
    if s not in CICIDS_TO_FIDS_MAP:
        raise ValueError(
            f"Unmapped CICIDS-2017 native label encountered: {raw_label!r} (normalized={s!r})"
        )
    return s


def audit_cicids2017_csvs(csv_dir: Path) -> tuple[dict[str, Any], pd.DataFrame | None]:
    """Audit all CSV files in CICIDS-2017 for schema, NaN/Inf, duplicates, and labels.

    Returns (audit_summary_dict, None) to avoid holding 2.8M rows twice if only summary is needed,
    or can inspect file-by-file cleanly using float32 feature matrices.
    """
    csv_files = sorted(csv_dir.rglob("*.csv"))
    if not csv_files:
        raise FileNotFoundError(f"No CSV files found under {csv_dir}")

    file_summaries: list[dict[str, Any]] = []
    schema_set: dict[tuple[str, ...], list[str]] = {}
    native_counts: dict[str, int] = {}
    fids_counts: dict[str, int] = {}
    nan_by_col: dict[str, int] = {}
    inf_by_col: dict[str, int] = {}

    total_raw_rows = 0
    total_rows_with_nan = 0
    total_rows_with_inf = 0
    total_rows_with_nan_or_inf = 0
    row_hashes: list[np.ndarray] = []

    reference_feature_cols: list[str] | None = None

    for csv_path in csv_files:
        # Try UTF-8 first, fallback to latin-1 (Thursday WebAttacks CSV contains latin-1 0x96 dash)
        try:
            df = pd.read_csv(csv_path, encoding="utf-8", low_memory=False)
            encoding_used = "utf-8"
        except UnicodeDecodeError:
            df = pd.read_csv(csv_path, encoding="latin-1", low_memory=False)
            encoding_used = "latin-1"

        raw_columns = list(df.columns)
        cleaned_columns = [c.strip() for c in raw_columns]
        df.columns = cleaned_columns

        # Record schema variation
        schema_key = tuple(cleaned_columns)
        schema_set.setdefault(schema_key, []).append(csv_path.name)

        if "Label" not in df.columns:
            raise ValueError(f"Expected 'Label' column in {csv_path.name}, found {cleaned_columns}")

        # Check duplicate column names (e.g., if Fwd Header Length appears twice)
        dup_cols = [c for c in set(cleaned_columns) if cleaned_columns.count(c) > 1]

        feature_indices = [i for i, c in enumerate(cleaned_columns) if c != "Label"]
        feature_cols = [cleaned_columns[i] for i in feature_indices]
        if reference_feature_cols is None:
            reference_feature_cols = feature_cols

        n_rows = int(len(df))
        total_raw_rows += n_rows

        # Numeric conversion check & NaN/Inf audit using positional indices (safe if duplicate col names exist)
        X_df = df.iloc[:, feature_indices].apply(pd.to_numeric, errors="coerce")
        X_arr = X_df.to_numpy(dtype=np.float64)
        nan_mask_per_row = np.isnan(X_arr).any(axis=1)
        inf_mask_per_row = np.isinf(X_arr).any(axis=1)

        rows_nan = int(nan_mask_per_row.sum())
        rows_inf = int(inf_mask_per_row.sum())
        rows_nan_or_inf = int((nan_mask_per_row | inf_mask_per_row).sum())
        total_rows_with_nan += rows_nan
        total_rows_with_inf += rows_inf
        total_rows_with_nan_or_inf += rows_nan_or_inf

        for pos, col in enumerate(feature_cols):
            col_vals = X_arr[:, pos]
            col_nan = int(np.isnan(col_vals).sum())
            col_inf = int(np.isinf(col_vals).sum())
            if col_nan > 0:
                nan_by_col[col] = nan_by_col.get(col, 0) + col_nan
            if col_inf > 0:
                inf_by_col[col] = inf_by_col.get(col, 0) + col_inf

        # Label normalization & counts
        normalized_labels = df["Label"].map(normalize_native_label)
        vc_native = normalized_labels.value_counts().to_dict()
        for lbl, cnt in vc_native.items():
            native_counts[lbl] = native_counts.get(lbl, 0) + int(cnt)
            fids_lbl = CICIDS_TO_FIDS_MAP[lbl][0]
            fids_counts[fids_lbl] = fids_counts.get(fids_lbl, 0) + int(cnt)

        # Compute per-row hashes over numeric features + label for global duplicate audit
        # Rename columns positionally before concat so duplicate header names cannot collide
        X_f32 = X_df.astype(np.float32)
        X_f32.columns = [f"f_{i}" for i in range(X_f32.shape[1])]
        hashed = pd.util.hash_pandas_object(
            pd.concat([X_f32, normalized_labels.rename("Label")], axis=1),
            index=False,
        ).to_numpy(dtype=np.uint64)
        row_hashes.append(hashed)

        file_summaries.append(
            {
                "filename": csv_path.name,
                "encoding": encoding_used,
                "rows": n_rows,
                "columns": len(cleaned_columns),
                "duplicate_column_names": dup_cols,
                "rows_with_nan": rows_nan,
                "rows_with_inf": rows_inf,
                "native_label_counts": {str(k): int(v) for k, v in vc_native.items()},
            }
        )

    all_hashes = np.concatenate(row_hashes)
    unique_count = int(np.unique(all_hashes).size)
    exact_duplicate_rows = int(total_raw_rows - unique_count)

    # Check feature-only duplicate collisions (same features across potentially different labels)
    # Build label mapping table
    mapping_table = []
    for native_lbl, count in sorted(native_counts.items(), key=lambda kv: -kv[1]):
        fids_lbl, rationale = CICIDS_TO_FIDS_MAP[native_lbl]
        mapping_table.append(
            {
                "native_label": native_lbl,
                "raw_count": int(count),
                "fids_label": fids_lbl,
                "included": True,
                "justification": rationale,
            }
        )

    summary = {
        "csv_file_count": len(csv_files),
        "total_raw_rows": total_raw_rows,
        "unique_feature_label_rows_by_hash": unique_count,
        "exact_duplicate_rows": exact_duplicate_rows,
        "feature_count": len(reference_feature_cols or []),
        "feature_columns": reference_feature_cols or [],
        "schema_variants_count": len(schema_set),
        "total_rows_with_nan": total_rows_with_nan,
        "total_rows_with_inf": total_rows_with_inf,
        "total_rows_with_nan_or_inf": total_rows_with_nan_or_inf,
        "nan_by_column": nan_by_col,
        "inf_by_column": inf_by_col,
        "native_class_counts": dict(sorted(native_counts.items(), key=lambda kv: -kv[1])),
        "fids_class_counts": dict(sorted(fids_counts.items(), key=lambda kv: -kv[1])),
        "mapping_table": mapping_table,
        "files": file_summaries,
    }
    return summary, None
