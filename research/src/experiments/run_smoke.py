"""One-seed, one-round smoke test runner on real CSIC 2010 and CICIDS-2017 datasets.

Smoke test artifacts are saved under research/results/smoke/ and clearly tagged
as non-final smoke verification runs.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from src.data.csic2010_features import SUPPORTED_CSIC_FEATURE_COLUMNS
from src.experiments.run_centralized import run_centralized_baselines, run_local_only_clients
from src.federated.runner import run_flower_fedavg_experiment

RESEARCH_ROOT = Path(__file__).resolve().parents[2]
PROCESSED_DIR = RESEARCH_ROOT / "datasets" / "processed"
SPLITS_DIR = PROCESSED_DIR / "splits"
SMOKE_RESULTS_DIR = RESEARCH_ROOT / "results" / "smoke"


def run_smoke_for_track(
    *,
    track_name: str,
    parquet_path: Path,
    split_npz_path: Path,
    feature_cols: list[str],
    label_col: str,
    seed: int = 42,
    subsample_cap: int | None = None,
) -> dict[str, Any]:
    """Execute a 1-seed, 1-round smoke test for a real dataset track."""
    df = pd.read_parquet(parquet_path)
    split_data = np.load(split_npz_path)
    train_idx = split_data["train_idx"]
    val_idx = split_data["val_idx"]
    test_idx = split_data["test_idx"]

    class_names = sorted(df[label_col].astype(str).unique().tolist())
    label_to_id = {name: i for i, name in enumerate(class_names)}

    train_df = df.iloc[train_idx].reset_index(drop=True)
    val_df = df.iloc[val_idx].reset_index(drop=True)
    test_df = df.iloc[test_idx].reset_index(drop=True)

    # Optional debug cap strictly for smoke test runtime check (never used in final runs)
    if subsample_cap is not None:
        rng = np.random.default_rng(seed)
        if len(train_df) > subsample_cap:
            # Ensure every class retains representation in smoke cap
            keep = []
            for lbl in class_names:
                idxs = np.flatnonzero(train_df[label_col].astype(str).to_numpy() == lbl)
                take = max(min(len(idxs), 25), int(len(idxs) * (subsample_cap / len(train_df))))
                take = min(len(idxs), take)
                keep.extend(rng.choice(idxs, size=take, replace=False).tolist())
            train_df = train_df.iloc[sorted(keep)].reset_index(drop=True)

    X_train_raw = train_df[feature_cols].to_numpy(dtype=np.float32)
    y_train = train_df[label_col].astype(str).map(label_to_id).to_numpy(dtype=np.int64)
    X_val_raw = val_df[feature_cols].to_numpy(dtype=np.float32)
    y_val = val_df[label_col].astype(str).map(label_to_id).to_numpy(dtype=np.int64)
    X_test_raw = test_df[feature_cols].to_numpy(dtype=np.float32)
    y_test = test_df[label_col].astype(str).map(label_to_id).to_numpy(dtype=np.int64)

    print(f"[Smoke:{track_name}] Running centralized baselines (seed={seed}, train={len(train_df)}, val={len(val_df)}, test={len(test_df)})...")
    cent = run_centralized_baselines(
        X_train_raw=X_train_raw,
        y_train=y_train,
        X_val_raw=X_val_raw,
        y_val=y_val,
        X_test_raw=X_test_raw,
        y_test=y_test,
        class_names=class_names,
        models_to_run=("majority", "logistic_regression", "random_forest", "torch_mlp"),
        torch_epochs=2,
        batch_size=1024,
        seed=seed,
        rf_n_estimators=50,
        rf_max_depth=16,
    )

    print(f"[Smoke:{track_name}] Running local-only clients (K=5, IID)...")
    local_iid = run_local_only_clients(
        X_train_raw=X_train_raw,
        y_train=y_train,
        X_test_raw=X_test_raw,
        y_test=y_test,
        train_df_for_partition=train_df,
        label_col=label_col,
        class_names=class_names,
        num_clients=5,
        partition_strategy="iid",
        models_to_run=("logistic_regression", "random_forest", "torch_mlp"),
        torch_epochs=2,
        batch_size=1024,
        seed=seed,
        rf_n_estimators=50,
        rf_max_depth=16,
    )

    print(f"[Smoke:{track_name}] Running Flower FedAvg (K=5, 1 round, IID)...")
    fl_iid_r1 = run_flower_fedavg_experiment(
        X_train_raw=X_train_raw,
        y_train=y_train,
        X_val_raw=X_val_raw,
        y_val=y_val,
        X_test_raw=X_test_raw,
        y_test=y_test,
        train_df_for_partition=train_df,
        label_col=label_col,
        class_names=class_names,
        num_clients=5,
        num_rounds=1,
        partition_strategy="iid",
        local_epochs=1,
        batch_size=1024,
        seed=seed,
    )

    print(f"[Smoke:{track_name}] Running Flower FedAvg (K=5, 1 round, Dirichlet alpha=0.5)...")
    fl_noniid_r1 = run_flower_fedavg_experiment(
        X_train_raw=X_train_raw,
        y_train=y_train,
        X_val_raw=X_val_raw,
        y_val=y_val,
        X_test_raw=X_test_raw,
        y_test=y_test,
        train_df_for_partition=train_df,
        label_col=label_col,
        class_names=class_names,
        num_clients=5,
        num_rounds=1,
        partition_strategy="dirichlet",
        dirichlet_alpha=0.5,
        local_epochs=1,
        batch_size=1024,
        seed=seed,
    )

    payload = {
        "is_smoke_test": True,
        "note": "One-seed, one-round verification smoke test only; NOT final research results.",
        "track_name": track_name,
        "seed": seed,
        "subsample_cap_applied": subsample_cap,
        "class_names": class_names,
        "feature_count": len(feature_cols),
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "centralized": cent,
        "local_only_iid": local_iid,
        "flower_fedavg_iid_1round": fl_iid_r1,
        "flower_fedavg_dirichlet_0_5_1round": fl_noniid_r1,
    }

    SMOKE_RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    out_file = SMOKE_RESULTS_DIR / f"smoke_{track_name}_seed{seed}.json"
    out_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"[OK] Saved smoke test output to {out_file}")
    return payload


def main() -> None:
    # 1. CSIC 2010 HTTP (100% of CSIC 2010 train/val/test — ~97k rows is fast)
    run_smoke_for_track(
        track_name="csic2010_binary",
        parquet_path=PROCESSED_DIR / "csic2010_features.parquet",
        split_npz_path=SPLITS_DIR / "csic2010_binary_seed_42.npz",
        feature_cols=SUPPORTED_CSIC_FEATURE_COLUMNS,
        label_col="fids_label",
        seed=42,
        subsample_cap=None,
    )

    # 2. CICIDS-2017 F-IDS 5-class & Native (smoke debug cap on train for 1-round speed check, while full Val/Test evaluated)
    import pyarrow.parquet as pq

    cicids_parquet = PROCESSED_DIR / "cicids2017_features.parquet"
    cicids_df_cols = pq.read_schema(cicids_parquet).names
    cicids_feature_cols = [
        c for c in cicids_df_cols if c not in ("source_file", "native_label", "fids_label", "feature_hash")
    ]

    run_smoke_for_track(
        track_name="cicids2017_fids5",
        parquet_path=cicids_parquet,
        split_npz_path=SPLITS_DIR / "cicids2017_fids5_seed_42.npz",
        feature_cols=cicids_feature_cols,
        label_col="fids_label",
        seed=42,
        subsample_cap=150_000,
    )

    run_smoke_for_track(
        track_name="cicids2017_native",
        parquet_path=cicids_parquet,
        split_npz_path=SPLITS_DIR / "cicids2017_native_seed_42.npz",
        feature_cols=cicids_feature_cols,
        label_col="native_label",
        seed=42,
        subsample_cap=150_000,
    )


if __name__ == "__main__":
    main()
