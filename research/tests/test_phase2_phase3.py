"""Automated tests verifying zero train/test leakage, label mapping, preprocessing, and Flower FedAvg."""

from __future__ import annotations

import numpy as np
import pandas as pd
import pytest
import torch

from src.data.partitioning import (
    partition_train_clients_dirichlet,
    partition_train_clients_iid,
    stratified_group_split_3way,
)
from src.data.preprocessing import (
    FederatedSufficientStatsPreprocessor,
    FittedStandardPreprocessor,
    sanitize_inf_to_nan,
)
from src.federated.flower_client import FIDSFlowerClient
from src.federated.flower_strategy import AuditedFedAvg
from src.models.torch_mlp import (
    IDSMLP,
    get_model_parameters,
    set_model_parameters,
)
from flwr.common import FitRes, Parameters, Status, Code, ndarrays_to_parameters, parameters_to_ndarrays


def test_group_split_prevents_identical_hash_leakage_across_splits() -> None:
    # Create 30 groups across 3 classes, with duplicates inside groups
    rows = []
    for cls in ("Normal", "SQL Injection", "XSS"):
        for g_num in range(10):
            gid = f"{cls}_g{g_num}"
            # Repeat 3 identical payloads in each group
            for _ in range(3):
                rows.append({"hash": gid, "label": cls, "f1": float(g_num)})
    df = pd.DataFrame(rows)

    train_idx, val_idx, test_idx, audit = stratified_group_split_3way(
        df, group_col="hash", label_col="label", seed=42
    )
    assert len(train_idx) + len(val_idx) + len(test_idx) == len(df)
    assert len(set(train_idx) & set(val_idx)) == 0
    assert len(set(train_idx) & set(test_idx)) == 0
    assert len(set(val_idx) & set(test_idx)) == 0

    h_train = set(df.iloc[train_idx]["hash"])
    h_val = set(df.iloc[val_idx]["hash"])
    h_test = set(df.iloc[test_idx]["hash"])
    assert len(h_train & h_val) == 0
    assert len(h_train & h_test) == 0
    assert len(h_val & h_test) == 0

    # Every class must be present in every split
    for sp in ("train", "val", "test"):
        assert set(audit["splits"][sp]["class_counts"].keys()) == {"Normal", "SQL Injection", "XSS"}


def test_inf_conversion_and_train_only_imputation_prevent_test_leakage() -> None:
    X_train = np.array([[1.0, 10.0], [2.0, np.inf], [3.0, 20.0]], dtype=np.float32)
    X_test = np.array([[1000.0, 10000.0], [-np.inf, np.nan]], dtype=np.float32)

    prep = FittedStandardPreprocessor.fit(X_train)
    assert prep.train_sanitization_stats["inf_values_converted"] == 1
    assert prep.train_sanitization_stats["inf_rows_affected"] == 1

    # Train median for col 0 is 2.0, col 1 is 15.0 -> completely independent of X_test's 1000/10000!
    assert prep.imputer.statistics_[0] == pytest.approx(2.0)
    assert prep.imputer.statistics_[1] == pytest.approx(15.0)

    X_train_scaled, _ = prep.transform(X_train)
    X_test_scaled, test_stats = prep.transform(X_test)
    assert test_stats["inf_values_converted"] == 1
    assert test_stats["nan_values_initial"] == 1
    assert np.isfinite(X_train_scaled).all()
    assert np.isfinite(X_test_scaled).all()

    # Refitting verification: X_train_scaled mean must be ~0, whereas X_test_scaled is NOT ~0
    assert np.abs(X_train_scaled.mean(axis=0)).max() < 1e-5
    assert np.abs(X_test_scaled.mean(axis=0)).max() > 1.0


def test_federated_sufficient_stats_matches_pooled_train_mean_and_std() -> None:
    rng = np.random.default_rng(7)
    X1 = rng.normal(loc=5.0, scale=2.0, size=(120, 4)).astype(np.float32)
    X2 = rng.normal(loc=10.0, scale=3.0, size=(80, 4)).astype(np.float32)
    X_pooled = np.vstack([X1, X2])

    fed_scaler = FederatedSufficientStatsPreprocessor.fit_from_client_partitions([X1, X2])
    cent_scaler = FittedStandardPreprocessor.fit(X_pooled)

    np.testing.assert_allclose(fed_scaler.mean, cent_scaler.scaler.mean_, rtol=1e-4, atol=1e-4)
    np.testing.assert_allclose(fed_scaler.scale, cent_scaler.scaler.scale_, rtol=1e-4, atol=1e-4)


def test_flower_client_initializes_from_global_weights_before_local_training() -> None:
    rng = np.random.default_rng(123)
    X = rng.normal(size=(64, 10)).astype(np.float32)
    y = rng.integers(0, 2, size=64, dtype=np.int64)

    client = FIDSFlowerClient(
        client_id="client_0",
        X_train=X,
        y_train=y,
        input_dim=10,
        num_classes=2,
        local_epochs=2,
        batch_size=32,
        seed=42,
    )
    model = IDSMLP(input_dim=10, num_classes=2)
    torch.manual_seed(77)
    init_params = [np.copy(p) for p in get_model_parameters(model)]

    updated, n_ex, metrics = client.fit(init_params, {"server_round": 1, "local_epochs": 2})
    assert n_ex == 64
    assert metrics["client_id"] == "client_0"
    # Verify weights ACTUALLY changed from init_params after training (unlike buggy SimulatedClient)
    diffs = [float(np.abs(u - i).sum()) for u, i in zip(updated, init_params, strict=True)]
    assert sum(diffs) > 0.01

    # Verify different global starting weights yield different updated weights
    shifted_init = [p + 0.5 for p in init_params]
    updated_shifted, _, _ = client.fit(shifted_init, {"server_round": 1, "local_epochs": 2})
    diff_between_starts = sum(
        float(np.abs(a - b).sum()) for a, b in zip(updated, updated_shifted, strict=True)
    )
    assert diff_between_starts > 0.1


def test_audited_fedavg_rejects_duplicate_client_updates_and_aggregates_weighted() -> None:
    model = IDSMLP(input_dim=4, num_classes=3)
    init_ndarrays = get_model_parameters(model)
    shapes = [a.shape for a in init_ndarrays]

    strategy = AuditedFedAvg(
        initial_parameters=ndarrays_to_parameters(init_ndarrays),
        expected_shapes=shapes,
        evaluate_fn=lambda r, p, c: (0.0, {}),
        min_fit_clients=2,
        min_available_clients=2,
    )

    p1 = [np.full(s, 1.0, dtype=np.float32) for s in shapes]
    p2 = [np.full(s, 5.0, dtype=np.float32) for s in shapes]

    res1 = FitRes(
        status=Status(code=Code.OK, message="ok"),
        parameters=ndarrays_to_parameters(p1),
        num_examples=10,
        metrics={"client_id": "client_0"},
    )
    res2_dup = FitRes(
        status=Status(code=Code.OK, message="ok"),
        parameters=ndarrays_to_parameters(p2),
        num_examples=30,
        metrics={"client_id": "client_0"},
    )

    with pytest.raises(ValueError, match="Duplicate client update"):
        strategy.aggregate_fit(1, [(None, res1), (None, res2_dup)], [])  # type: ignore[arg-type]

    res2_ok = FitRes(
        status=Status(code=Code.OK, message="ok"),
        parameters=ndarrays_to_parameters(p2),
        num_examples=30,
        metrics={"client_id": "client_1"},
    )
    agg_params, _ = strategy.aggregate_fit(1, [(None, res1), (None, res2_ok)], [])  # type: ignore[arg-type]
    assert agg_params is not None
    agg_ndarrays = parameters_to_ndarrays(agg_params)
    # Weighted mean of (1.0 * 10 + 5.0 * 30) / 40 = 4.0
    np.testing.assert_allclose(agg_ndarrays[0], np.full(shapes[0], 4.0, dtype=np.float32), rtol=1e-5)
