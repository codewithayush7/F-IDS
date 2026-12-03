"""Flower FedAvg experiment runner with held-out validation & final test evaluation."""

from __future__ import annotations

import logging
import time
from typing import Any, Sequence

import flwr as fl
from flwr.common import ndarrays_to_parameters
import numpy as np
import torch

from src.data.partitioning import (
    partition_train_clients_dirichlet,
    partition_train_clients_iid,
    summarize_client_distributions,
)
from src.data.preprocessing import FederatedSufficientStatsPreprocessor
from src.evaluation.metrics import evaluate_predictions, measure_inference_latency
from src.federated.flower_client import FIDSFlowerClient
from src.federated.flower_strategy import AuditedFedAvg
from src.models.torch_mlp import (
    IDSMLP,
    compute_class_weights_from_train,
    get_model_parameters,
    get_parameter_keys,
    model_payload_size_bytes,
    predict_torch_proba,
    resolve_device,
    set_model_parameters,
)
from src.utils.seed import set_global_seed

# Keep Ray / Flower logs informative without flooding test output
logging.getLogger("flwr").setLevel(logging.WARNING)


def run_flower_fedavg_experiment(
    *,
    X_train_raw: np.ndarray,
    y_train: np.ndarray,
    X_val_raw: np.ndarray,
    y_val: np.ndarray,
    X_test_raw: np.ndarray,
    y_test: np.ndarray,
    train_df_for_partition,
    label_col: str,
    class_names: Sequence[str],
    num_clients: int = 5,
    num_rounds: int = 20,
    partition_strategy: str = "iid",
    dirichlet_alpha: float | None = None,
    hidden_dims: Sequence[int] = (128, 64),
    dropout: float = 0.1,
    local_epochs: int = 1,
    batch_size: int = 1024,
    lr: float = 1e-3,
    weight_decay: float = 1e-4,
    use_class_weights: bool = True,
    max_weight_cap: float | None = 50.0,
    seed: int = 42,
    prefer_cuda: bool = True,
) -> dict[str, Any]:
    """Run an end-to-end Flower FedAvg simulation strictly without test-set leakage."""
    set_global_seed(seed)
    device = resolve_device(prefer_cuda=prefer_cuda)

    num_classes = len(class_names)
    input_dim = int(X_train_raw.shape[1])

    # 1. Partition strictly inside D_train
    if partition_strategy == "iid":
        client_pos_lists = partition_train_clients_iid(
            train_df_for_partition, label_col, num_clients=num_clients, seed=seed
        )
    elif partition_strategy == "dirichlet":
        if dirichlet_alpha is None:
            raise ValueError("dirichlet_alpha is required for partition_strategy='dirichlet'")
        client_pos_lists = partition_train_clients_dirichlet(
            train_df_for_partition,
            label_col,
            num_clients=num_clients,
            alpha=float(dirichlet_alpha),
            seed=seed,
        )
    else:
        raise ValueError(f"Unsupported partition_strategy: {partition_strategy!r}")

    client_distributions = summarize_client_distributions(
        train_df_for_partition, client_pos_lists, label_col
    )

    # 2. Privacy-preserving distributed normalization over training client partitions ONLY
    client_raw_Xs = [X_train_raw[pos] for pos in client_pos_lists]
    client_ys = [y_train[pos] for pos in client_pos_lists]

    fed_scaler = FederatedSufficientStatsPreprocessor.fit_from_client_partitions(client_raw_Xs)

    client_scaled_Xs = [fed_scaler.transform(Xc)[0] for Xc in client_raw_Xs]
    X_val_scaled, val_sanitization = fed_scaler.transform(X_val_raw)
    X_test_scaled, test_sanitization = fed_scaler.transform(X_test_raw)

    # 3. Compute class weights from training labels only (optional)
    class_weights_arr = (
        compute_class_weights_from_train(y_train, num_classes=num_classes, max_weight_cap=max_weight_cap)
        if use_class_weights
        else None
    )

    # 4. Initialize shared global model architecture & parameter schema
    set_global_seed(seed)
    global_model = IDSMLP(
        input_dim=input_dim,
        num_classes=num_classes,
        hidden_dims=hidden_dims,
        dropout=dropout,
    )
    init_ndarrays = get_model_parameters(global_model)
    expected_shapes = [a.shape for a in init_ndarrays]
    param_keys = get_parameter_keys(global_model)
    initial_parameters = ndarrays_to_parameters(init_ndarrays)
    payload_bytes_single = model_payload_size_bytes(init_ndarrays)

    # Track per-round validation convergence & hold best validation parameters without using X_test
    val_history: list[dict[str, Any]] = []
    latest_eval_weights: dict[str, Any] = {"round": 0, "ndarrays": init_ndarrays}

    def evaluate_fn(server_round: int, parameters: list[np.ndarray], config: dict[str, Any]):
        eval_model = IDSMLP(
            input_dim=input_dim,
            num_classes=num_classes,
            hidden_dims=hidden_dims,
            dropout=dropout,
        )
        set_model_parameters(eval_model, parameters)
        probs = predict_torch_proba(eval_model, X_val_scaled, batch_size=4096, device=device)
        preds = np.argmax(probs, axis=1)
        val_metrics = evaluate_predictions(y_val, preds, class_names=class_names, y_proba=probs)
        val_history.append(
            {
                "round": int(server_round),
                "val_accuracy": float(val_metrics["accuracy"]),
                "val_f1_macro": float(val_metrics["f1_macro"]),
                "val_f1_weighted": float(val_metrics["f1_weighted"]),
            }
        )
        latest_eval_weights["round"] = int(server_round)
        latest_eval_weights["ndarrays"] = [a.copy() for a in parameters]
        return float(1.0 - val_metrics["f1_macro"]), {
            "val_accuracy": float(val_metrics["accuracy"]),
            "val_f1_macro": float(val_metrics["f1_macro"]),
        }

    strategy = AuditedFedAvg(
        initial_parameters=initial_parameters,
        expected_shapes=expected_shapes,
        evaluate_fn=evaluate_fn,
        fraction_fit=1.0,
        min_fit_clients=num_clients,
        min_available_clients=num_clients,
        local_epochs=local_epochs,
    )

    def client_fn(cid: str):
        idx = int(cid)
        return FIDSFlowerClient(
            client_id=f"client_{idx}",
            X_train=client_scaled_Xs[idx],
            y_train=client_ys[idx],
            input_dim=input_dim,
            num_classes=num_classes,
            hidden_dims=hidden_dims,
            dropout=dropout,
            local_epochs=local_epochs,
            batch_size=batch_size,
            lr=lr,
            weight_decay=weight_decay,
            class_weights=class_weights_arr,
            device=device,
            seed=seed + idx * 17,
        ).to_client()

    # 5. Execute Flower Virtual Client Engine simulation
    t_start = time.perf_counter()
    ray_init_args = {
        "ignore_reinit_error": True,
        "include_dashboard": False,
        "logging_level": logging.ERROR,
    }
    client_resources = {"num_cpus": 1, "num_gpus": 0.2 if device.type == "cuda" else 0.0}
    if device.type == "cuda":
        ray_init_args["num_gpus"] = 1

    fl.simulation.start_simulation(
        client_fn=client_fn,
        num_clients=num_clients,
        config=fl.server.ServerConfig(num_rounds=num_rounds),
        strategy=strategy,
        client_resources=client_resources,
        ray_init_args=ray_init_args,
    )
    total_train_seconds = time.perf_counter() - t_start

    # 6. Final Evaluation strictly on held-out X_test using final global round weights
    final_model = IDSMLP(
        input_dim=input_dim,
        num_classes=num_classes,
        hidden_dims=hidden_dims,
        dropout=dropout,
    )
    set_model_parameters(final_model, latest_eval_weights["ndarrays"])

    test_probs = predict_torch_proba(final_model, X_test_scaled, batch_size=4096, device=device)
    test_preds = np.argmax(test_probs, axis=1)
    test_metrics = evaluate_predictions(y_test, test_preds, class_names=class_names, y_proba=test_probs)

    latency = measure_inference_latency(
        lambda batch: predict_torch_proba(final_model, batch, batch_size=len(batch), device=device),
        X_test_scaled,
        single_event_trials=200,
        batch_size=min(1024, len(X_test_scaled)),
        seed=seed,
    )

    total_payload_bytes = int(sum(r["total_payload_bytes"] for r in strategy.round_logs))
    total_wire_bytes = int(sum(r["total_serialized_wire_bytes"] for r in strategy.round_logs))

    return {
        "regime": "federated_fedavg",
        "framework": f"flower=={fl.__version__}",
        "device": str(device),
        "seed": int(seed),
        "partition_strategy": partition_strategy,
        "dirichlet_alpha": dirichlet_alpha,
        "num_clients": int(num_clients),
        "num_rounds": int(num_rounds),
        "local_epochs": int(local_epochs),
        "batch_size": int(batch_size),
        "parameter_keys": param_keys,
        "parameter_shapes": [list(s) for s in expected_shapes],
        "single_model_payload_bytes": int(payload_bytes_single),
        "total_training_seconds": float(total_train_seconds),
        "total_communication_payload_bytes": total_payload_bytes,
        "total_communication_serialized_wire_bytes": total_wire_bytes,
        "client_distributions": client_distributions,
        "federated_normalization_client_stats": fed_scaler.client_stats_summary,
        "val_sanitization_stats": val_sanitization,
        "test_sanitization_stats": test_sanitization,
        "round_communication_logs": strategy.round_logs,
        "val_round_history": val_history,
        "final_test_metrics": test_metrics,
        "inference_latency": latency,
    }
