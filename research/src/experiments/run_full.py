"""Config-driven full 5-seed, 20-round experiment runner (100% of cleaned splits)."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import pyarrow.parquet as pq
import yaml

from src.experiments.aggregate_results import aggregate_track_results
from src.experiments.run_centralized import run_centralized_baselines, run_local_only_clients
from src.federated.runner import run_flower_fedavg_experiment
from src.utils.logging_utils import collect_runtime_info

RESEARCH_ROOT = Path(__file__).resolve().parents[2]
RESULTS_FULL_DIR = RESEARCH_ROOT / "results" / "full"


def run_from_config(config_path: Path, *, seeds_override: list[int] | None = None) -> dict[str, Any]:
    """Execute full reproducible experiment suite defined by a YAML config file."""
    cfg = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    track_name = cfg["track_name"]
    parquet_path = RESEARCH_ROOT / cfg["parquet_path"]
    splits_dir = RESEARCH_ROOT / cfg["splits_dir"]
    label_col = cfg["label_col"]
    feature_cols: list[str] | None = cfg.get("feature_cols")
    if not feature_cols:
        all_cols = pq.read_schema(parquet_path).names
        excluded = set(cfg.get("metadata_cols", ["source_file", "native_label", "fids_label", "feature_hash"]))
        feature_cols = [c for c in all_cols if c not in excluded]

    df = pd.read_parquet(parquet_path)
    class_names = sorted(df[label_col].astype(str).unique().tolist())
    label_to_id = {name: i for i, name in enumerate(class_names)}

    seeds = seeds_override if seeds_override is not None else list(cfg["seeds"])
    out_dir = RESULTS_FULL_DIR / track_name
    out_dir.mkdir(parents=True, exist_ok=True)

    runtime_info = collect_runtime_info()
    (out_dir / "runtime_environment.json").write_text(
        json.dumps(runtime_info, indent=2), encoding="utf-8"
    )

    cent_cfg = cfg["centralized"]
    fl_cfg = cfg["federated"]

    for seed in seeds:
        split_npz = splits_dir / f"{track_name}_seed_{seed}.npz"
        split_data = np.load(split_npz)
        train_idx = split_data["train_idx"]
        val_idx = split_data["val_idx"]
        test_idx = split_data["test_idx"]

        train_df = df.iloc[train_idx].reset_index(drop=True)
        val_df = df.iloc[val_idx].reset_index(drop=True)
        test_df = df.iloc[test_idx].reset_index(drop=True)

        X_train_raw = train_df[feature_cols].to_numpy(dtype=np.float32)
        y_train = train_df[label_col].astype(str).map(label_to_id).to_numpy(dtype=np.int64)
        X_val_raw = val_df[feature_cols].to_numpy(dtype=np.float32)
        y_val = val_df[label_col].astype(str).map(label_to_id).to_numpy(dtype=np.int64)
        X_test_raw = test_df[feature_cols].to_numpy(dtype=np.float32)
        y_test = test_df[label_col].astype(str).map(label_to_id).to_numpy(dtype=np.int64)

        print(f"[{track_name}][seed={seed}] Running centralized baselines...")
        cent_res = run_centralized_baselines(
            X_train_raw=X_train_raw,
            y_train=y_train,
            X_val_raw=X_val_raw,
            y_val=y_val,
            X_test_raw=X_test_raw,
            y_test=y_test,
            class_names=class_names,
            models_to_run=cent_cfg["models"],
            torch_epochs=cent_cfg["torch_epochs"],
            batch_size=cent_cfg["batch_size"],
            lr=cent_cfg["lr"],
            weight_decay=cent_cfg["weight_decay"],
            dropout=cent_cfg["dropout"],
            hidden_dims=cent_cfg["hidden_dims"],
            use_class_weights=cent_cfg["use_class_weights"],
            max_weight_cap=cent_cfg["max_weight_cap"],
            lr_solver=cent_cfg["lr_solver"],
            lr_max_iter=cent_cfg["lr_max_iter"],
            lr_tol=cent_cfg["lr_tol"],
            lr_class_weight=cent_cfg["lr_class_weight"],
            rf_class_weight=cent_cfg["rf_class_weight"],
            rf_n_estimators=cent_cfg["rf_n_estimators"],
            rf_max_depth=cent_cfg["rf_max_depth"],
            seed=seed,
        )

        # Local-only & Federated across IID + Dirichlet alphas
        local_results: dict[str, Any] = {}
        fed_results: dict[str, Any] = {}

        for part_spec in fl_cfg["partitions"]:
            pname = part_spec["name"]
            strategy_type = part_spec["strategy"]
            alpha = part_spec.get("alpha")

            print(f"[{track_name}][seed={seed}] Running local-only ({pname})...")
            local_results[pname] = run_local_only_clients(
                X_train_raw=X_train_raw,
                y_train=y_train,
                X_test_raw=X_test_raw,
                y_test=y_test,
                train_df_for_partition=train_df,
                label_col=label_col,
                class_names=class_names,
                num_clients=fl_cfg["num_clients"],
                partition_strategy=strategy_type,
                dirichlet_alpha=alpha,
                models_to_run=fl_cfg["local_only_models"],
                torch_epochs=cent_cfg["torch_epochs"],
                batch_size=fl_cfg["batch_size"],
                lr=fl_cfg["lr"],
                weight_decay=fl_cfg["weight_decay"],
                dropout=fl_cfg["dropout"],
                hidden_dims=fl_cfg["hidden_dims"],
                use_class_weights=fl_cfg["use_class_weights"],
                max_weight_cap=fl_cfg["max_weight_cap"],
                lr_solver=cent_cfg["lr_solver"],
                lr_max_iter=cent_cfg["lr_max_iter"],
                lr_tol=cent_cfg["lr_tol"],
                lr_class_weight=cent_cfg["lr_class_weight"],
                rf_class_weight=cent_cfg["rf_class_weight"],
                rf_n_estimators=cent_cfg["rf_n_estimators"],
                rf_max_depth=cent_cfg["rf_max_depth"],
                seed=seed,
            )

            print(f"[{track_name}][seed={seed}] Running Flower FedAvg ({pname}, {fl_cfg['num_rounds']} rounds)...")
            fed_results[pname] = run_flower_fedavg_experiment(
                X_train_raw=X_train_raw,
                y_train=y_train,
                X_val_raw=X_val_raw,
                y_val=y_val,
                X_test_raw=X_test_raw,
                y_test=y_test,
                train_df_for_partition=train_df,
                label_col=label_col,
                class_names=class_names,
                num_clients=fl_cfg["num_clients"],
                num_rounds=fl_cfg["num_rounds"],
                partition_strategy=strategy_type,
                dirichlet_alpha=alpha,
                hidden_dims=fl_cfg["hidden_dims"],
                dropout=fl_cfg["dropout"],
                local_epochs=fl_cfg["local_epochs"],
                batch_size=fl_cfg["batch_size"],
                lr=fl_cfg["lr"],
                weight_decay=fl_cfg["weight_decay"],
                use_class_weights=fl_cfg["use_class_weights"],
                max_weight_cap=fl_cfg["max_weight_cap"],
                seed=seed,
            )

        seed_payload = {
            "is_smoke_test": False,
            "track_name": track_name,
            "config_file": str(config_path.relative_to(RESEARCH_ROOT)).replace("\\", "/"),
            "config": cfg,
            "dataset_manifest": cfg["dataset_manifest"],
            "split_manifest": cfg["split_manifest"],
            "split_npz": str(split_npz.relative_to(RESEARCH_ROOT)).replace("\\", "/"),
            "seed": int(seed),
            "feature_count": len(feature_cols),
            "class_names": class_names,
            "split_sizes": {
                "train": int(len(train_df)),
                "val": int(len(val_df)),
                "test": int(len(test_df)),
            },
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "centralized": cent_res,
            "local_only": local_results,
            "federated": fed_results,
        }
        seed_file = out_dir / f"seed_{seed}.json"
        seed_file.write_text(json.dumps(seed_payload, indent=2), encoding="utf-8")
        print(f"[OK] Saved {seed_file}")

    return aggregate_track_results(out_dir)


def main() -> None:
    parser = argparse.ArgumentParser(description="Execute config-driven F-IDS full experiments")
    parser.add_argument("--config", required=True, help="Path to YAML experiment config")
    parser.add_argument("--seeds", nargs="*", type=int, default=None, help="Optional subset of seeds")
    args = parser.parse_args()
    run_from_config(Path(args.config), seeds_override=args.seeds)


if __name__ == "__main__":
    main()
