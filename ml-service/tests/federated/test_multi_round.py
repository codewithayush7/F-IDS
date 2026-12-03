"""Comprehensive testing for multi-round Federated Learning and edge cases."""

import numpy as np
import pytest

import federated.rounds.coordinator as coordinator_module
from federated.aggregation.fedavg import aggregate_parameters
from federated.clients.simulated_client import SimulatedClient
from federated.models.parameters import CANONICAL_CLASS_ORDER
from federated.rounds.coordinator import FederatedCoordinator
from ml.dataset.synthetic import generate_http_samples
from ml.features.extractor import FEATURE_COLUMNS, extract_frame


def test_mismatched_parameter_shapes_rejected():
    updates = [
        ([[1.0, 2.0], [0.5]], 10),
        ([[1.0, 2.0, 3.0], [0.5]], 10),  # Mismatched column count
    ]
    with pytest.raises(ValueError, match="shapes do not match"):
        aggregate_parameters(updates)


def test_non_positive_example_count_rejected():
    updates = [
        ([[1.0, 2.0], [0.5]], 0),
    ]
    with pytest.raises(ValueError, match="must be positive"):
        aggregate_parameters(updates)


def test_consecutive_rounds_global_progression():
    dataset = generate_http_samples(rows_per_class=20, seed=42)
    coordinator = FederatedCoordinator(initial_model_version="v1.0.0")

    # Round 1
    res_r1 = coordinator.run_simulation(dataset, num_clients=3, partition_strategy="iid")
    assert res_r1["previous_model_version"] == "v1.0.0"
    assert res_r1["new_model_version"] == "v1.0.0-next"
    assert coordinator.global_parameters is not None

    # Round 2
    res_r2 = coordinator.run_simulation(dataset, num_clients=3, partition_strategy="non_iid")
    assert res_r2["previous_model_version"] == "v1.0.0-next"
    assert res_r2["new_model_version"] == "v1.0.0-next-next"
    assert res_r2["test_accuracy"] >= 0.8


def test_client_warm_start_updates_from_base_parameters():
    dataset = generate_http_samples(rows_per_class=10, seed=7)
    X = extract_frame(dataset)
    y = dataset["label"]

    client = SimulatedClient("client_1", random_seed=42, local_epochs=2)
    n_classes = len(CANONICAL_CLASS_ORDER)
    n_features = len(FEATURE_COLUMNS)
    base_params = [
        [0.5] * (n_classes * n_features),
        [-0.25] * n_classes,
    ]

    warm_update = client.fit(X, y, base_parameters=base_params)
    cold_update = client.fit(X, y, base_parameters=None)

    assert warm_update["parameters"] != base_params
    assert warm_update["parameters"] != cold_update["parameters"]


def test_missing_and_single_class_clients_align_to_canonical_classes():
    dataset = generate_http_samples(rows_per_class=10, seed=11)
    subsets = [
        dataset[dataset["label"] == "SQL Injection"],
        dataset[dataset["label"].isin(["Normal", "XSS"])],
        dataset[dataset["label"].isin(["Brute Force", "Other/Anomaly"])],
    ]

    coordinator = FederatedCoordinator("v1")
    preprocessor = coordinator.fit_global_preprocessor(subsets)

    updates = []
    for idx, df in enumerate(subsets):
        client = SimulatedClient(f"client_{idx + 1}", random_seed=100 + idx)
        update = client.fit(
            extract_frame(df),
            df["label"],
            preprocessor=preprocessor,
        )
        assert update["classes"] == list(CANONICAL_CLASS_ORDER)
        assert len(update["parameters"][0]) == len(CANONICAL_CLASS_ORDER) * len(FEATURE_COLUMNS)
        assert len(update["parameters"][1]) == len(CANONICAL_CLASS_ORDER)
        updates.append((update["parameters"], update["num_examples"]))

    aggregated = aggregate_parameters(updates)
    assert len(aggregated[0]) == len(CANONICAL_CLASS_ORDER) * len(FEATURE_COLUMNS)
    assert len(aggregated[1]) == len(CANONICAL_CLASS_ORDER)


def test_multi_round_simulation_splits_once_and_uses_federated_scaler(monkeypatch):
    dataset = generate_http_samples(rows_per_class=20, seed=42)
    split_calls = 0
    partition_calls = 0

    orig_split = coordinator_module.split_dataframe
    orig_non_iid = coordinator_module.create_non_iid_partitions

    def counted_split(*args, **kwargs):
        nonlocal split_calls
        split_calls += 1
        return orig_split(*args, **kwargs)

    def counted_non_iid(*args, **kwargs):
        nonlocal partition_calls
        partition_calls += 1
        return orig_non_iid(*args, **kwargs)

    monkeypatch.setattr(coordinator_module, "split_dataframe", counted_split)
    monkeypatch.setattr(coordinator_module, "create_non_iid_partitions", counted_non_iid)

    coordinator = FederatedCoordinator(initial_model_version="v1.0.0")
    result = coordinator.run_simulation(
        dataset,
        num_clients=5,
        partition_strategy="non_iid",
        num_rounds=3,
    )

    assert split_calls == 1
    assert partition_calls == 1
    assert result["num_rounds"] == 3
    assert len(result["round_history"]) == 3
    assert result["new_model_version"] == "v1.0.0-next-next-next"
    assert result["test_accuracy"] >= 0.8

    # Verify global preprocessor statistics match pooled training statistics
    train_df, _ = orig_split(
        dataset,
        label_column="label",
        test_size=0.2,
        random_seed=42,
        stratify=True,
    )
    X_train_pooled = extract_frame(train_df).to_numpy(dtype=float)
    scaler = coordinator.global_preprocessor.named_steps["scaler"]
    np.testing.assert_allclose(scaler.mean_, X_train_pooled.mean(axis=0), rtol=1e-6, atol=1e-6)
    np.testing.assert_allclose(scaler.var_, X_train_pooled.var(axis=0), rtol=1e-6, atol=1e-6)
