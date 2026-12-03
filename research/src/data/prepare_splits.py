"""Prepare clean processed feature tables and deterministic split manifests.

Generates:
  - research/datasets/processed/csic2010_features.parquet
  - research/datasets/processed/cicids2017_features.parquet
  - research/datasets/processed/splits/<track>_seed_<seed>.npz (train/val/test row indices)
  - research/datasets/manifests/splits/<track>_split_manifest.json
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from src.data.cicids2017_loader import CICIDS_TO_FIDS_MAP, normalize_native_label
from src.data.csic2010_features import (
    SUPPORTED_CSIC_FEATURE_COLUMNS,
    extract_csic_feature_matrix,
)
from src.data.csic2010_parser import load_csic2010_raw
from src.data.partitioning import stratified_group_split_3way

RESEARCH_ROOT = Path(__file__).resolve().parents[2]
RAW_DIR = RESEARCH_ROOT / "datasets" / "raw"
PROCESSED_DIR = RESEARCH_ROOT / "datasets" / "processed"
SPLITS_DIR = PROCESSED_DIR / "splits"
SPLIT_MANIFEST_DIR = RESEARCH_ROOT / "datasets" / "manifests" / "splits"

DEFAULT_SEEDS = [42, 123, 456, 789, 1024]


def build_csic2010_processed(force: bool = False) -> Path:
    """Parse CSIC 2010 raw files and save 10-feature float32 Parquet with provenance & payload_hash."""
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    out_path = PROCESSED_DIR / "csic2010_features.parquet"
    if out_path.is_file() and not force:
        return out_path

    raw_df = load_csic2010_raw(RAW_DIR / "csic2010")
    X_f32 = extract_csic_feature_matrix(raw_df)
    feat_df = pd.DataFrame(X_f32, columns=SUPPORTED_CSIC_FEATURE_COLUMNS)
    meta_df = raw_df[
        [
            "source_file",
            "record_index_in_file",
            "native_label",
            "fids_label",
            "payload_hash",
            "exact_hash",
        ]
    ].reset_index(drop=True)
    combined = pd.concat([meta_df, feat_df], axis=1)
    combined.to_parquet(out_path, index=False)
    return out_path


def build_cicids2017_processed(force: bool = False) -> Path:
    """Load CICIDS-2017 CSVs into float32 Parquet preserving native_label, fids_label, and feature_hash."""
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    out_path = PROCESSED_DIR / "cicids2017_features.parquet"
    if out_path.is_file() and not force:
        return out_path

    csv_dir = RAW_DIR / "cicids2017" / "csv"
    csv_files = sorted(csv_dir.rglob("*.csv"))
    if not csv_files:
        raise FileNotFoundError(f"No CICIDS-2017 CSV files found in {csv_dir}")

    frames: list[pd.DataFrame] = []
    feature_cols: list[str] | None = None

    for f in csv_files:
        df = pd.read_csv(f, encoding="utf-8", low_memory=False)
        df.columns = [c.strip() for c in df.columns]
        cols_here = [c for c in df.columns if c != "Label"]
        if feature_cols is None:
            feature_cols = cols_here
        elif cols_here != feature_cols:
            raise ValueError(f"Schema mismatch in {f.name}")

        native_lbl = df["Label"].map(normalize_native_label)
        fids_lbl = native_lbl.map(lambda x: CICIDS_TO_FIDS_MAP[x][0])

        X_num = df[feature_cols].apply(pd.to_numeric, errors="coerce")
        # Compute stable feature hash preserving Inf vs NaN cleanly on float64 before float32 cast
        X_hash_arr = np.where(X_num.to_numpy(dtype=np.float64) == 0.0, 0.0, X_num.to_numpy(dtype=np.float64))
        f_hashes = pd.util.hash_pandas_object(pd.DataFrame(X_hash_arr), index=False).astype(str)

        X_f32 = X_num.astype(np.float32)
        chunk = pd.DataFrame(
            {
                "source_file": f.name,
                "native_label": native_lbl.values,
                "fids_label": fids_lbl.values,
                "feature_hash": f_hashes.values,
            }
        )
        frames.append(pd.concat([chunk, X_f32.reset_index(drop=True)], axis=1))

    full_df = pd.concat(frames, ignore_index=True)
    full_df.to_parquet(out_path, index=False)
    return out_path


def generate_track_split_manifests(
    track_name: str,
    df: pd.DataFrame,
    group_col: str,
    label_col: str,
    seeds: list[int],
) -> dict[str, Any]:
    """Generate and persist deterministic group-aware 70/10/20 splits for each seed."""
    SPLITS_DIR.mkdir(parents=True, exist_ok=True)
    SPLIT_MANIFEST_DIR.mkdir(parents=True, exist_ok=True)

    pre_split_counts = {str(k): int(v) for k, v in df[label_col].value_counts().items()}
    per_seed_audits: dict[str, Any] = {}

    for seed in seeds:
        train_idx, val_idx, test_idx, audit = stratified_group_split_3way(
            df,
            group_col=group_col,
            label_col=label_col,
            train_frac=0.70,
            val_frac=0.10,
            test_frac=0.20,
            seed=seed,
        )
        npz_path = SPLITS_DIR / f"{track_name}_seed_{seed}.npz"
        np.savez_compressed(npz_path, train_idx=train_idx, val_idx=val_idx, test_idx=test_idx)
        audit["split_indices_file"] = str(npz_path.relative_to(RESEARCH_ROOT)).replace("\\", "/")
        per_seed_audits[str(seed)] = audit

    manifest = {
        "track_name": track_name,
        "group_col": group_col,
        "label_col": label_col,
        "total_rows": int(len(df)),
        "total_unique_groups": int(df[group_col].nunique()),
        "pre_split_class_counts": pre_split_counts,
        "split_ratios": {"train": 0.70, "val": 0.10, "test": 0.20},
        "seeds": seeds,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "seed_audits": per_seed_audits,
    }
    manifest_path = SPLIT_MANIFEST_DIR / f"{track_name}_split_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description="Build processed Parquet tables and group-aware split manifests")
    parser.add_argument("--seeds", nargs="+", type=int, default=DEFAULT_SEEDS)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()

    print("[Prep] Building CSIC 2010 processed Parquet...")
    csic_path = build_csic2010_processed(force=args.force)
    csic_df = pd.read_parquet(csic_path)
    m_csic = generate_track_split_manifests(
        "csic2010_binary", csic_df, group_col="payload_hash", label_col="fids_label", seeds=args.seeds
    )
    print(f"[OK] csic2010_binary splits saved ({m_csic['total_rows']} rows, {m_csic['total_unique_groups']} unique payload groups).")

    print("[Prep] Building CICIDS-2017 processed Parquet...")
    cicids_path = build_cicids2017_processed(force=args.force)
    cicids_df = pd.read_parquet(cicids_path)
    m_native = generate_track_split_manifests(
        "cicids2017_native", cicids_df, group_col="feature_hash", label_col="native_label", seeds=args.seeds
    )
    print(f"[OK] cicids2017_native splits saved ({m_native['total_rows']} rows, {m_native['total_unique_groups']} unique feature groups).")

    m_fids5 = generate_track_split_manifests(
        "cicids2017_fids5", cicids_df, group_col="feature_hash", label_col="fids_label", seeds=args.seeds
    )
    print(f"[OK] cicids2017_fids5 splits saved ({m_fids5['total_rows']} rows, {m_fids5['total_unique_groups']} unique feature groups).")


if __name__ == "__main__":
    main()
