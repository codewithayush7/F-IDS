"""Seed-42 Validation-Only Tuning, Solver Comparison, Minority-Class & Conflict Audits.

STRICT INVARIANT:
This script NEVER loads or evaluates `test_idx`. All tuning, solver comparisons,
and sensitivity checks use strictly `train_idx` and `val_idx` of seed 42.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import time
from typing import Any

import numpy as np
import pandas as pd
import pyarrow.parquet as pq

from src.data.csic2010_features import SUPPORTED_CSIC_FEATURE_COLUMNS
from src.data.partitioning import (
    partition_train_clients_dirichlet,
    partition_train_clients_iid,
    summarize_client_distributions,
)
from src.data.preprocessing import FittedStandardPreprocessor
from src.evaluation.latency import (
    benchmark_csic_feature_extraction,
    benchmark_tabular_preprocessing,
)
from src.evaluation.metrics import evaluate_predictions
from src.models.baselines import create_baseline_model
from src.models.torch_mlp import (
    IDSMLP,
    compute_class_weights_from_train,
    get_model_parameters,
    predict_torch_proba,
    resolve_device,
    set_model_parameters,
    train_torch_epochs,
)
from src.utils.seed import set_global_seed

RESEARCH_ROOT = Path(__file__).resolve().parents[2]
PROCESSED_DIR = RESEARCH_ROOT / "datasets" / "processed"
SPLITS_DIR = PROCESSED_DIR / "splits"
VAL_RESULTS_DIR = RESEARCH_ROOT / "results" / "validation"


def _stratified_subset_indices(y: np.ndarray, target_size: int, seed: int = 42) -> np.ndarray:
    """Create a stratified training subset keeping at least all rows of ultra-rare classes."""
    rng = np.random.default_rng(seed)
    n_total = len(y)
    if target_size >= n_total:
        return np.arange(n_total, dtype=np.int64)
    ratio = target_size / n_total
    chosen: list[int] = []
    for cls in np.unique(y):
        cls_pos = np.flatnonzero(y == cls)
        k = max(min(len(cls_pos), 50), int(round(len(cls_pos) * ratio)))
        k = min(len(cls_pos), k)
        chosen.extend(rng.choice(cls_pos, size=k, replace=False).tolist())
    return np.sort(np.array(chosen, dtype=np.int64))


def _expand_sklearn_proba(clf, X: np.ndarray, num_classes: int) -> np.ndarray:
    raw = clf.predict_proba(X)
    out = np.zeros((len(X), num_classes), dtype=np.float32)
    for col_i, c in enumerate(clf.classes_):
        out[:, int(c)] = raw[:, col_i].astype(np.float32)
    return out


def run_csic_validation_tuning() -> dict[str, Any]:
    """Tune RF class_weight and MLP hyperparameters on CSIC 2010 seed-42 train/val ONLY."""
    df = pd.read_parquet(PROCESSED_DIR / "csic2010_features.parquet")
    split = np.load(SPLITS_DIR / "csic2010_binary_seed_42.npz")
    train_idx, val_idx = split["train_idx"], split["val_idx"]

    class_names = sorted(df["fids_label"].astype(str).unique().tolist())
    lbl2id = {n: i for i, n in enumerate(class_names)}

    X_tr = df.iloc[train_idx][SUPPORTED_CSIC_FEATURE_COLUMNS].to_numpy(dtype=np.float32)
    y_tr = df.iloc[train_idx]["fids_label"].astype(str).map(lbl2id).to_numpy(dtype=np.int64)
    X_va = df.iloc[val_idx][SUPPORTED_CSIC_FEATURE_COLUMNS].to_numpy(dtype=np.float32)
    y_va = df.iloc[val_idx]["fids_label"].astype(str).map(lbl2id).to_numpy(dtype=np.int64)

    prep = FittedStandardPreprocessor.fit(X_tr)
    X_tr_s, _ = prep.transform(X_tr)
    X_va_s, _ = prep.transform(X_va)

    rf_trials = []
    for cw in (None, "balanced"):
        for depth in (16, 24, None):
            set_global_seed(42)
            clf = create_baseline_model(
                "random_forest", seed=42, class_weight=cw, rf_n_estimators=100, rf_max_depth=depth
            )
            t0 = time.perf_counter()
            clf.fit(X_tr_s, y_tr)
            dt = time.perf_counter() - t0
            proba = _expand_sklearn_proba(clf, X_va_s, len(class_names))
            m = evaluate_predictions(y_va, np.argmax(proba, axis=1), class_names=class_names, y_proba=proba)
            rf_trials.append(
                {
                    "class_weight": str(cw),
                    "max_depth": depth,
                    "train_seconds": round(dt, 3),
                    "val_accuracy": round(m["accuracy"], 4),
                    "val_f1_macro": round(m["f1_macro"], 4),
                    "val_roc_auc": round(m["roc_auc_macro"] or 0.0, 4),
                }
            )

    lr_trials = []
    for cw in (None, "balanced"):
        set_global_seed(42)
        clf = create_baseline_model("logistic_regression", seed=42, class_weight=cw, lr_solver="lbfgs")
        t0 = time.perf_counter()
        clf.fit(X_tr_s, y_tr)
        dt = time.perf_counter() - t0
        proba = _expand_sklearn_proba(clf, X_va_s, len(class_names))
        m = evaluate_predictions(y_va, np.argmax(proba, axis=1), class_names=class_names, y_proba=proba)
        lr_trials.append(
            {
                "class_weight": str(cw),
                "train_seconds": round(dt, 3),
                "val_accuracy": round(m["accuracy"], 4),
                "val_f1_macro": round(m["f1_macro"], 4),
                "val_roc_auc": round(m["roc_auc_macro"] or 0.0, 4),
            }
        )

    device = resolve_device(prefer_cuda=True)
    mlp_trials = []
    for use_cw in (False, True):
        for lr_val in (1e-3, 2e-3):
            set_global_seed(42)
            mlp = IDSMLP(input_dim=X_tr_s.shape[1], num_classes=len(class_names), hidden_dims=(128, 64), dropout=0.1)
            cw = compute_class_weights_from_train(y_tr, num_classes=len(class_names)) if use_cw else None
            t0 = time.perf_counter()
            best_f1 = -1.0
            best_m: dict[str, Any] = {}
            best_ep = 0
            for ep in range(1, 11):
                train_torch_epochs(
                    mlp, X_tr_s, y_tr, epochs=1, batch_size=512, lr=lr_val, class_weights=cw, device=device, seed=42 + ep
                )
                proba = predict_torch_proba(mlp, X_va_s, device=device)
                m = evaluate_predictions(y_va, np.argmax(proba, axis=1), class_names=class_names, y_proba=proba)
                if m["f1_macro"] > best_f1:
                    best_f1 = m["f1_macro"]
                    best_m = m
                    best_ep = ep
            dt = time.perf_counter() - t0
            mlp_trials.append(
                {
                    "use_class_weights": use_cw,
                    "lr": lr_val,
                    "best_epoch": best_ep,
                    "train_seconds": round(dt, 3),
                    "val_accuracy": round(best_m["accuracy"], 4),
                    "val_f1_macro": round(best_m["f1_macro"], 4),
                    "val_roc_auc": round(best_m["roc_auc_macro"] or 0.0, 4),
                }
            )

    return {"rf_trials": rf_trials, "lr_trials": lr_trials, "mlp_trials": mlp_trials}


def run_cicids_validation_studies() -> dict[str, Any]:
    """Run solver comparison, MLP tuning, minority audit, and conflict sensitivity on seed-42 train/val ONLY."""
    parquet_path = PROCESSED_DIR / "cicids2017_features.parquet"
    all_cols = pq.read_schema(parquet_path).names
    feature_cols = [c for c in all_cols if c not in ("source_file", "native_label", "fids_label", "feature_hash")]
    df = pd.read_parquet(parquet_path)

    split_fids5 = np.load(SPLITS_DIR / "cicids2017_fids5_seed_42.npz")
    split_native = np.load(SPLITS_DIR / "cicids2017_native_seed_42.npz")

    # ------------------------------------------------------------------
    # A. Logistic Regression Solver Comparison (lbfgs vs saga on 200k subset)
    # ------------------------------------------------------------------
    solver_comparison: dict[str, Any] = {}
    for track_key, lbl_col, split_npz in (
        ("cicids2017_fids5", "fids_label", split_fids5),
        ("cicids2017_native", "native_label", split_native),
    ):
        tr_idx, va_idx = split_npz["train_idx"], split_npz["val_idx"]
        class_names = sorted(df[lbl_col].astype(str).unique().tolist())
        lbl2id = {n: i for i, n in enumerate(class_names)}

        X_tr_full = df.iloc[tr_idx][feature_cols].to_numpy(dtype=np.float32)
        y_tr_full = df.iloc[tr_idx][lbl_col].astype(str).map(lbl2id).to_numpy(dtype=np.int64)
        X_va = df.iloc[va_idx][feature_cols].to_numpy(dtype=np.float32)
        y_va = df.iloc[va_idx][lbl_col].astype(str).map(lbl2id).to_numpy(dtype=np.int64)

        sub_pos = _stratified_subset_indices(y_tr_full, 200_000, seed=42)
        X_sub = X_tr_full[sub_pos]
        y_sub = y_tr_full[sub_pos]

        prep = FittedStandardPreprocessor.fit(X_sub)
        X_sub_s, _ = prep.transform(X_sub)
        X_va_s, _ = prep.transform(X_va)

        track_solvers = []
        for solver_name, max_it, tol in (
            ("lbfgs", 500, 1e-4),
            ("lbfgs", 300, 1e-3),
            ("saga", 30, 1e-3),
        ):
            print(f"  [Solver:{track_key}] Running {solver_name} (max_iter={max_it}, tol={tol}) on {len(y_sub)} rows...", flush=True)
            set_global_seed(42)
            clf = create_baseline_model(
                "logistic_regression",
                seed=42,
                class_weight="balanced",
                lr_solver=solver_name,
                lr_max_iter=max_it,
                lr_tol=tol,
            )
            t0 = time.perf_counter()
            clf.fit(X_sub_s, y_sub)
            dt = time.perf_counter() - t0
            proba = _expand_sklearn_proba(clf, X_va_s, len(class_names))
            m = evaluate_predictions(y_va, np.argmax(proba, axis=1), class_names=class_names, y_proba=proba)
            n_iter = [int(x) for x in np.atleast_1d(clf.n_iter_).tolist()]
            print(f"    -> finished in {dt:.2f}s (iters={n_iter}, val_acc={m['accuracy']:.4f}, val_f1_macro={m['f1_macro']:.4f})", flush=True)
            track_solvers.append(
                {
                    "solver": solver_name,
                    "max_iter": max_it,
                    "tol": tol,
                    "subset_rows": int(len(y_sub)),
                    "fit_seconds": round(dt, 2),
                    "n_iter": n_iter,
                    "converged": bool(max(n_iter) < max_it),
                    "val_accuracy": round(m["accuracy"], 4),
                    "val_f1_macro": round(m["f1_macro"], 4),
                    "val_f1_weighted": round(m["f1_weighted"], 4),
                }
            )
        solver_comparison[track_key] = track_solvers

    # ------------------------------------------------------------------
    # B. Full-Split Validation Tuning on 100% of Seed-42 Train -> Val
    #    (PyTorch MLP class_weight_cap + lr, plus full-scale RF timing)
    # ------------------------------------------------------------------
    device = resolve_device(prefer_cuda=True)
    full_val_tuning: dict[str, Any] = {}
    latency_bench = None

    for track_key, lbl_col, split_npz in (
        ("cicids2017_fids5", "fids_label", split_fids5),
        ("cicids2017_native", "native_label", split_native),
    ):
        tr_idx, va_idx = split_npz["train_idx"], split_npz["val_idx"]
        class_names = sorted(df[lbl_col].astype(str).unique().tolist())
        lbl2id = {n: i for i, n in enumerate(class_names)}

        X_tr = df.iloc[tr_idx][feature_cols].to_numpy(dtype=np.float32)
        y_tr = df.iloc[tr_idx][lbl_col].astype(str).map(lbl2id).to_numpy(dtype=np.int64)
        X_va = df.iloc[va_idx][feature_cols].to_numpy(dtype=np.float32)
        y_va = df.iloc[va_idx][lbl_col].astype(str).map(lbl2id).to_numpy(dtype=np.int64)

        prep = FittedStandardPreprocessor.fit(X_tr)
        X_tr_s, _ = prep.transform(X_tr)
        X_va_s, _ = prep.transform(X_va)

        if latency_bench is None:
            latency_bench = benchmark_tabular_preprocessing(X_tr[:10_000], X_va[:5_000])

        mlp_grid = []
        for cap in (None, 50.0, 200.0):
            for lr_val in (1e-3, 2e-3):
                print(f"  [ValTune:{track_key}] Running IDSMLP (cap={cap}, lr={lr_val}) on {len(y_tr)} rows...", flush=True)
                set_global_seed(42)
                mlp = IDSMLP(input_dim=X_tr_s.shape[1], num_classes=len(class_names), hidden_dims=(128, 64), dropout=0.1)
                cw = compute_class_weights_from_train(y_tr, num_classes=len(class_names), max_weight_cap=cap)
                t0 = time.perf_counter()
                best_f1 = -1.0
                best_m: dict[str, Any] = {}
                best_ep = 0
                for ep in range(1, 9):
                    train_torch_epochs(
                        mlp, X_tr_s, y_tr, epochs=1, batch_size=2048, lr=lr_val, class_weights=cw, device=device, seed=42 + ep
                    )
                    proba = predict_torch_proba(mlp, X_va_s, device=device)
                    m = evaluate_predictions(y_va, np.argmax(proba, axis=1), class_names=class_names, y_proba=proba)
                    if m["f1_macro"] > best_f1:
                        best_f1 = m["f1_macro"]
                        best_m = m
                        best_ep = ep
                dt = time.perf_counter() - t0
                mlp_grid.append(
                    {
                        "max_weight_cap": str(cap),
                        "lr": lr_val,
                        "best_epoch": best_ep,
                        "train_seconds_8ep": round(dt, 2),
                        "val_accuracy": round(best_m["accuracy"], 4),
                        "val_f1_macro": round(best_m["f1_macro"], 4),
                        "val_f1_weighted": round(best_m["f1_weighted"], 4),
                    }
                )

        # Measure full-scale RandomForest timing on 100% of train -> val
        print(f"  [ValTune:{track_key}] Running RandomForest (100 trees, max_depth=24) on {len(y_tr)} rows...", flush=True)
        set_global_seed(42)
        rf = create_baseline_model(
            "random_forest", seed=42, class_weight="balanced", rf_n_estimators=100, rf_max_depth=24
        )
        t0 = time.perf_counter()
        rf.fit(X_tr_s, y_tr)
        rf_dt = time.perf_counter() - t0
        rf_proba = _expand_sklearn_proba(rf, X_va_s, len(class_names))
        rf_m = evaluate_predictions(y_va, np.argmax(rf_proba, axis=1), class_names=class_names, y_proba=rf_proba)

        full_val_tuning[track_key] = {
            "mlp_trials": mlp_grid,
            "rf_full_train": {
                "n_estimators": 100,
                "max_depth": 24,
                "train_seconds": round(rf_dt, 2),
                "val_accuracy": round(rf_m["accuracy"], 4),
                "val_f1_macro": round(rf_m["f1_macro"], 4),
                "val_f1_weighted": round(rf_m["f1_weighted"], 4),
            },
        }

    # ------------------------------------------------------------------
    # C. Minority-Class Reliability Analysis (Per-Client Client Skew)
    # ------------------------------------------------------------------
    tr_df_native = df.iloc[split_native["train_idx"]].reset_index(drop=True)
    minority_analysis: dict[str, Any] = {}
    for pname, strat, alpha in (
        ("iid", "iid", None),
        ("dirichlet_0.5", "dirichlet", 0.5),
        ("dirichlet_0.1", "dirichlet", 0.1),
    ):
        parts = (
            partition_train_clients_iid(tr_df_native, "native_label", num_clients=5, seed=42)
            if strat == "iid"
            else partition_train_clients_dirichlet(
                tr_df_native, "native_label", num_clients=5, alpha=float(alpha), seed=42
            )
        )
        dists = summarize_client_distributions(tr_df_native, parts, "native_label")
        rare_classes = [
            "Web Attack - Sql Injection",
            "Heartbleed",
            "Infiltration",
            "Web Attack - XSS",
            "Web Attack - Brute Force",
            "FTP-Patator",
            "SSH-Patator",
        ]
        rare_table = {}
        for rc in rare_classes:
            per_client_counts = [d["class_counts"].get(rc, 0) for d in dists]
            rare_table[rc] = {
                "per_client_train_counts": per_client_counts,
                "clients_with_zero_samples": int(sum(1 for c in per_client_counts if c == 0)),
            }
        minority_analysis[pname] = {
            "client_total_examples": [d["num_examples"] for d in dists],
            "rare_class_distribution": rare_table,
        }

    # ------------------------------------------------------------------
    # D. Conflicting-Label Sensitivity Analysis (seed-42 train -> val)
    # ------------------------------------------------------------------
    tr_idx_n, va_idx_n = split_native["train_idx"], split_native["val_idx"]
    tr_hashes = df.iloc[tr_idx_n]["feature_hash"]
    hash_label_nunique = df.iloc[tr_idx_n].groupby("feature_hash")["native_label"].nunique()
    conflicting_hashes = set(hash_label_nunique[hash_label_nunique > 1].index)
    non_conflict_mask = ~tr_hashes.isin(conflicting_hashes).to_numpy()

    class_names_n = sorted(df["native_label"].astype(str).unique().tolist())
    lbl2id_n = {n: i for i, n in enumerate(class_names_n)}
    X_tr_n = df.iloc[tr_idx_n][feature_cols].to_numpy(dtype=np.float32)
    y_tr_n = df.iloc[tr_idx_n]["native_label"].astype(str).map(lbl2id_n).to_numpy(dtype=np.int64)
    X_va_n = df.iloc[va_idx_n][feature_cols].to_numpy(dtype=np.float32)
    y_va_n = df.iloc[va_idx_n]["native_label"].astype(str).map(lbl2id_n).to_numpy(dtype=np.int64)

    # Compare RF with conflicts included vs excluded on identical val_idx
    prep_all = FittedStandardPreprocessor.fit(X_tr_n)
    X_tr_all_s, _ = prep_all.transform(X_tr_n)
    X_va_all_s, _ = prep_all.transform(X_va_n)

    prep_nc = FittedStandardPreprocessor.fit(X_tr_n[non_conflict_mask])
    X_tr_nc_s, _ = prep_nc.transform(X_tr_n[non_conflict_mask])
    X_va_nc_s, _ = prep_nc.transform(X_va_n)

    set_global_seed(42)
    rf_nc = create_baseline_model("random_forest", seed=42, class_weight="balanced", rf_n_estimators=100, rf_max_depth=24)
    rf_nc.fit(X_tr_nc_s, y_tr_n[non_conflict_mask])
    rf_nc_proba = _expand_sklearn_proba(rf_nc, X_va_nc_s, len(class_names_n))
    rf_nc_m = evaluate_predictions(y_va_n, np.argmax(rf_nc_proba, axis=1), class_names=class_names_n, y_proba=rf_nc_proba)

    rf_with_conflicts = full_val_tuning["cicids2017_native"]["rf_full_train"]

    conflict_sensitivity = {
        "train_conflicting_feature_hashes": int(len(conflicting_hashes)),
        "train_rows_in_conflicts": int((~non_conflict_mask).sum()),
        "train_rows_total": int(len(y_tr_n)),
        "rf_with_all_train_rows": rf_with_conflicts,
        "rf_excluding_conflicting_hashes_from_train": {
            "val_accuracy": round(rf_nc_m["accuracy"], 4),
            "val_f1_macro": round(rf_nc_m["f1_macro"], 4),
            "val_f1_weighted": round(rf_nc_m["f1_weighted"], 4),
        },
        "delta_accuracy": round(rf_nc_m["accuracy"] - rf_with_conflicts["val_accuracy"], 5),
        "delta_f1_macro": round(rf_nc_m["f1_macro"] - rf_with_conflicts["val_f1_macro"], 5),
    }

    return {
        "solver_comparison": solver_comparison,
        "full_validation_tuning": full_val_tuning,
        "minority_class_client_analysis": minority_analysis,
        "conflict_sensitivity_analysis": conflict_sensitivity,
        "tabular_preprocessing_latency": latency_bench,
    }


def main() -> None:
    VAL_RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    print("[ValStudy] Running CSIC 2010 feature-extraction latency benchmark...")
    csic_feat_bench = benchmark_csic_feature_extraction()

    print("[ValStudy] Running CSIC 2010 seed-42 validation tuning...")
    csic_val = run_csic_validation_tuning()

    print("[ValStudy] Running CICIDS-2017 solver comparison, validation tuning, minority & conflict audits...")
    cicids_val = run_cicids_validation_studies()

    payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "test_sets_touched": False,
        "seed": 42,
        "csic_feature_extraction_benchmark": csic_feat_bench,
        "csic2010_validation_tuning": csic_val,
        **cicids_val,
    }

    out_path = VAL_RESULTS_DIR / "validation_study_seed42.json"
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"[OK] Saved seed-42 validation study to {out_path}")


if __name__ == "__main__":
    main()
