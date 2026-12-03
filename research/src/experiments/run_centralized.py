"""Centralized and Local-Only baseline training & evaluation runner."""

from __future__ import annotations

import time
from typing import Any, Sequence

import numpy as np

from src.data.partitioning import (
    partition_train_clients_dirichlet,
    partition_train_clients_iid,
    summarize_client_distributions,
)
from src.data.preprocessing import FittedStandardPreprocessor
from src.evaluation.metrics import evaluate_predictions, measure_inference_latency
from src.models.baselines import create_baseline_model
from src.models.torch_mlp import (
    IDSMLP,
    compute_class_weights_from_train,
    get_model_parameters,
    model_payload_size_bytes,
    predict_torch_proba,
    resolve_device,
    train_torch_epochs,
)
from src.utils.seed import set_global_seed


def expand_sklearn_proba(
    model,
    X: np.ndarray,
    num_classes: int,
) -> np.ndarray:
    """Align sklearn predict_proba columns to global class indices [0 .. num_classes-1]."""
    raw_proba = model.predict_proba(X)
    full_proba = np.zeros((len(X), num_classes), dtype=np.float32)
    for col_idx, cls_id in enumerate(model.classes_):
        full_proba[:, int(cls_id)] = raw_proba[:, col_idx].astype(np.float32)
    return full_proba


def run_centralized_baselines(
    *,
    X_train_raw: np.ndarray,
    y_train: np.ndarray,
    X_val_raw: np.ndarray,
    y_val: np.ndarray,
    X_test_raw: np.ndarray,
    y_test: np.ndarray,
    class_names: Sequence[str],
    models_to_run: Sequence[str] = ("majority", "logistic_regression", "random_forest", "torch_mlp"),
    torch_epochs: int = 10,
    batch_size: int = 1024,
    lr: float = 1e-3,
    weight_decay: float = 1e-4,
    dropout: float = 0.1,
    hidden_dims: Sequence[int] = (128, 64),
    use_class_weights: bool = True,
    max_weight_cap: float | None = 50.0,
    lr_solver: str = "lbfgs",
    lr_max_iter: int = 500,
    lr_tol: float = 1e-4,
    lr_class_weight: str | None = "balanced",
    rf_class_weight: str | None = "balanced",
    seed: int = 42,
    prefer_cuda: bool = True,
    rf_n_estimators: int = 100,
    rf_max_depth: int | None = 24,
) -> dict[str, Any]:
    """Train & evaluate centralized baseline models strictly without test leakage."""
    set_global_seed(seed)
    num_classes = len(class_names)
    input_dim = int(X_train_raw.shape[1])

    preprocessor = FittedStandardPreprocessor.fit(X_train_raw)
    X_train_s, _ = preprocessor.transform(X_train_raw)
    X_val_s, val_san = preprocessor.transform(X_val_raw)
    X_test_s, test_san = preprocessor.transform(X_test_raw)

    results: dict[str, Any] = {
        "train_sanitization_stats": preprocessor.train_sanitization_stats,
        "val_sanitization_stats": val_san,
        "test_sanitization_stats": test_san,
        "models": {},
    }

    for model_name in models_to_run:
        set_global_seed(seed)
        if model_name in ("majority", "logistic_regression", "random_forest"):
            cw_sklearn = lr_class_weight if model_name == "logistic_regression" else rf_class_weight
            clf = create_baseline_model(
                model_name,
                seed=seed,
                class_weight=cw_sklearn,
                rf_n_estimators=rf_n_estimators,
                rf_max_depth=rf_max_depth,
                lr_solver=lr_solver,
                lr_max_iter=lr_max_iter,
                lr_tol=lr_tol,
            )
            t0 = time.perf_counter()
            clf.fit(X_train_s, y_train)
            train_seconds = time.perf_counter() - t0

            val_proba = expand_sklearn_proba(clf, X_val_s, num_classes)
            val_preds = np.argmax(val_proba, axis=1)
            val_metrics = evaluate_predictions(y_val, val_preds, class_names=class_names, y_proba=val_proba)

            test_proba = expand_sklearn_proba(clf, X_test_s, num_classes)
            test_preds = np.argmax(test_proba, axis=1)
            test_metrics = evaluate_predictions(y_test, test_preds, class_names=class_names, y_proba=test_proba)

            latency = measure_inference_latency(
                lambda batch, m=clf: expand_sklearn_proba(m, batch, num_classes),
                X_test_s,
                single_event_trials=200,
                batch_size=min(1024, len(X_test_s)),
                seed=seed,
            )

            results["models"][model_name] = {
                "regime": "centralized",
                "model": model_name,
                "train_seconds": float(train_seconds),
                "val_metrics": val_metrics,
                "test_metrics": test_metrics,
                "inference_latency": latency,
            }

        elif model_name == "torch_mlp":
            device = resolve_device(prefer_cuda=prefer_cuda)
            mlp = IDSMLP(
                input_dim=input_dim,
                num_classes=num_classes,
                hidden_dims=hidden_dims,
                dropout=dropout,
            )
            cw = (
                compute_class_weights_from_train(y_train, num_classes=num_classes, max_weight_cap=max_weight_cap)
                if use_class_weights
                else None
            )

            t0 = time.perf_counter()
            # Track per-epoch validation F1 and keep best validation checkpoint (zero test leakage)
            best_val_f1 = -1.0
            best_params = get_model_parameters(mlp)
            epoch_history: list[dict[str, Any]] = []

            for ep in range(1, torch_epochs + 1):
                ep_stats = train_torch_epochs(
                    mlp,
                    X_train_s,
                    y_train,
                    epochs=1,
                    batch_size=batch_size,
                    lr=lr,
                    weight_decay=weight_decay,
                    class_weights=cw,
                    device=device,
                    seed=seed + ep * 13,
                )
                val_proba = predict_torch_proba(mlp, X_val_s, batch_size=4096, device=device)
                val_preds = np.argmax(val_proba, axis=1)
                val_m = evaluate_predictions(y_val, val_preds, class_names=class_names, y_proba=val_proba)
                epoch_history.append(
                    {
                        "epoch": ep,
                        "train_loss": float(ep_stats["train_loss"]),
                        "val_accuracy": float(val_m["accuracy"]),
                        "val_f1_macro": float(val_m["f1_macro"]),
                    }
                )
                if val_m["f1_macro"] > best_val_f1:
                    best_val_f1 = float(val_m["f1_macro"])
                    best_params = get_model_parameters(mlp)

            train_seconds = time.perf_counter() - t0

            # Restore best-on-validation weights before final test evaluation
            from src.models.torch_mlp import set_model_parameters

            set_model_parameters(mlp, best_params)
            val_proba_best = predict_torch_proba(mlp, X_val_s, batch_size=4096, device=device)
            val_preds_best = np.argmax(val_proba_best, axis=1)
            val_metrics = evaluate_predictions(y_val, val_preds_best, class_names=class_names, y_proba=val_proba_best)

            test_proba = predict_torch_proba(mlp, X_test_s, batch_size=4096, device=device)
            test_preds = np.argmax(test_proba, axis=1)
            test_metrics = evaluate_predictions(y_test, test_preds, class_names=class_names, y_proba=test_proba)

            latency = measure_inference_latency(
                lambda batch: predict_torch_proba(mlp, batch, batch_size=len(batch), device=device),
                X_test_s,
                single_event_trials=200,
                batch_size=min(1024, len(X_test_s)),
                seed=seed,
            )

            results["models"][model_name] = {
                "regime": "centralized",
                "model": "torch_mlp",
                "device": str(device),
                "epochs": int(torch_epochs),
                "model_payload_bytes": model_payload_size_bytes(best_params),
                "train_seconds": float(train_seconds),
                "epoch_history": epoch_history,
                "val_metrics": val_metrics,
                "test_metrics": test_metrics,
                "inference_latency": latency,
            }
        else:
            raise ValueError(f"Unknown model name: {model_name!r}")

    return results


def run_local_only_clients(
    *,
    X_train_raw: np.ndarray,
    y_train: np.ndarray,
    X_test_raw: np.ndarray,
    y_test: np.ndarray,
    train_df_for_partition,
    label_col: str,
    class_names: Sequence[str],
    num_clients: int = 5,
    partition_strategy: str = "iid",
    dirichlet_alpha: float | None = None,
    models_to_run: Sequence[str] = ("logistic_regression", "random_forest", "torch_mlp"),
    torch_epochs: int = 10,
    batch_size: int = 1024,
    lr: float = 1e-3,
    weight_decay: float = 1e-4,
    dropout: float = 0.1,
    hidden_dims: Sequence[int] = (128, 64),
    use_class_weights: bool = True,
    max_weight_cap: float | None = 50.0,
    lr_solver: str = "lbfgs",
    lr_max_iter: int = 500,
    lr_tol: float = 1e-4,
    lr_class_weight: str | None = "balanced",
    rf_class_weight: str | None = "balanced",
    seed: int = 42,
    prefer_cuda: bool = True,
    rf_n_estimators: int = 100,
    rf_max_depth: int | None = 24,
) -> dict[str, Any]:
    """Train K isolated local-only models per client partition and evaluate on held-out X_test."""
    set_global_seed(seed)
    num_classes = len(class_names)
    input_dim = int(X_train_raw.shape[1])

    if partition_strategy == "iid":
        client_pos_lists = partition_train_clients_iid(
            train_df_for_partition, label_col, num_clients=num_clients, seed=seed
        )
    elif partition_strategy == "dirichlet":
        client_pos_lists = partition_train_clients_dirichlet(
            train_df_for_partition,
            label_col,
            num_clients=num_clients,
            alpha=float(dirichlet_alpha or 0.5),
            seed=seed,
        )
    else:
        raise ValueError(f"Unsupported partition_strategy: {partition_strategy!r}")

    client_distributions = summarize_client_distributions(
        train_df_for_partition, client_pos_lists, label_col
    )

    per_model_results: dict[str, Any] = {}
    for model_name in models_to_run:
        per_client_evals: list[dict[str, Any]] = []
        for cid, pos_arr in enumerate(client_pos_lists):
            X_c_raw = X_train_raw[pos_arr]
            y_c = y_train[pos_arr]

            # Fit preprocessing strictly on client k's own training data (true silo)
            prep_c = FittedStandardPreprocessor.fit(X_c_raw)
            X_c_s, _ = prep_c.transform(X_c_raw)
            X_test_c_s, _ = prep_c.transform(X_test_raw)

            unique_local_classes = np.unique(y_c)
            set_global_seed(seed + cid * 17)

            if len(unique_local_classes) < 2 and model_name == "logistic_regression":
                # Fallback dummy prediction if extreme Non-IID shard only contains 1 class
                pred_cls = int(unique_local_classes[0])
                test_proba = np.zeros((len(y_test), num_classes), dtype=np.float32)
                test_proba[:, pred_cls] = 1.0
                test_preds = np.full(len(y_test), pred_cls, dtype=np.int64)
                train_seconds = 0.0
                m = evaluate_predictions(y_test, test_preds, class_names=class_names, y_proba=test_proba)
            elif model_name in ("logistic_regression", "random_forest"):
                cw_sklearn = lr_class_weight if model_name == "logistic_regression" else rf_class_weight
                clf = create_baseline_model(
                    model_name,
                    seed=seed + cid * 17,
                    class_weight=cw_sklearn,
                    rf_n_estimators=rf_n_estimators,
                    rf_max_depth=rf_max_depth,
                    lr_solver=lr_solver,
                    lr_max_iter=lr_max_iter,
                    lr_tol=lr_tol,
                )
                t0 = time.perf_counter()
                clf.fit(X_c_s, y_c)
                train_seconds = time.perf_counter() - t0
                test_proba = expand_sklearn_proba(clf, X_test_c_s, num_classes)
                test_preds = np.argmax(test_proba, axis=1)
                m = evaluate_predictions(y_test, test_preds, class_names=class_names, y_proba=test_proba)
            elif model_name == "torch_mlp":
                device = resolve_device(prefer_cuda=prefer_cuda)
                mlp = IDSMLP(
                    input_dim=input_dim,
                    num_classes=num_classes,
                    hidden_dims=hidden_dims,
                    dropout=dropout,
                )
                cw = (
                    compute_class_weights_from_train(y_c, num_classes=num_classes, max_weight_cap=max_weight_cap)
                    if use_class_weights
                    else None
                )
                t0 = time.perf_counter()
                train_torch_epochs(
                    mlp,
                    X_c_s,
                    y_c,
                    epochs=torch_epochs,
                    batch_size=batch_size,
                    lr=lr,
                    weight_decay=weight_decay,
                    class_weights=cw,
                    device=device,
                    seed=seed + cid * 17,
                )
                train_seconds = time.perf_counter() - t0
                test_proba = predict_torch_proba(mlp, X_test_c_s, batch_size=4096, device=device)
                test_preds = np.argmax(test_proba, axis=1)
                m = evaluate_predictions(y_test, test_preds, class_names=class_names, y_proba=test_proba)
            else:
                raise ValueError(f"Unsupported local-only model: {model_name!r}")

            per_client_evals.append(
                {
                    "client_id": f"client_{cid}",
                    "num_examples": int(len(y_c)),
                    "local_classes_seen": int(len(unique_local_classes)),
                    "train_seconds": float(train_seconds),
                    "test_metrics": m,
                }
            )

        accs = [c["test_metrics"]["accuracy"] for c in per_client_evals]
        f1s = [c["test_metrics"]["f1_macro"] for c in per_client_evals]
        wf1s = [c["test_metrics"]["f1_weighted"] for c in per_client_evals]
        per_model_results[model_name] = {
            "regime": "local_only",
            "model": model_name,
            "partition_strategy": partition_strategy,
            "dirichlet_alpha": dirichlet_alpha,
            "mean_accuracy": float(np.mean(accs)),
            "std_accuracy": float(np.std(accs)),
            "mean_f1_macro": float(np.mean(f1s)),
            "std_f1_macro": float(np.std(f1s)),
            "mean_f1_weighted": float(np.mean(wf1s)),
            "std_f1_weighted": float(np.std(wf1s)),
            "per_client": per_client_evals,
        }

    return {
        "partition_strategy": partition_strategy,
        "dirichlet_alpha": dirichlet_alpha,
        "client_distributions": client_distributions,
        "models": per_model_results,
    }
