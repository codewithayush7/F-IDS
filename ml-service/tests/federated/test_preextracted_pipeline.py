"""Tests confirming pre-extracted CICIDS features bypass HTTP extraction unchanged."""

import numpy as np
import pandas as pd

import federated.rounds.coordinator as coordinator_module
from federated.clients.simulated_client import SimulatedClient
from federated.rounds.coordinator import FederatedCoordinator
from ml.dataset.adapters import prepare_cicids2017_frame


def _make_cicids_flow_sample(rows_per_class: int = 12, seed: int = 42) -> pd.DataFrame:
    """Create a synthetic CICIDS2017-shaped numeric flow DataFrame with raw headers."""
    rng = np.random.RandomState(seed)
    class_specs = [
        ("BENIGN", 80, 120.0, 2.0, 100.0),
        ("FTP-Patator", 21, 500.0, 15.0, 900.0),
        ("Web Attack - Sql Injection", 8080, 2200.0, 8.0, 1400.0),
        ("Web Attack \ufffd XSS", 8443, 3100.0, 10.0, 1800.0),
        ("DoS Hulk", 80, 9500.0, 120.0, 65000.0),
    ]
    rows = []
    for native_label, port, dur_base, pkt_base, bytes_base in class_specs:
        for i in range(rows_per_class):
            rows.append({
                " Flow ID": f"10.0.0.{i}-flow",
                " Destination Port": float(port),
                " Flow Duration": float(dur_base + rng.uniform(1.0, 50.0)),
                " Total Fwd Packets": float(pkt_base + rng.uniform(0.0, 5.0)),
                " Flow Bytes/s": float(bytes_base + rng.uniform(0.0, 25.0)),
                " Bwd PSH Flags": 0.0,  # Constant zero-variance column
                " Label": native_label,
            })
    return pd.DataFrame(rows)


def test_preextracted_cicids_features_reach_model_unchanged_without_preprocessing(monkeypatch):
    raw_cicids = _make_cicids_flow_sample(rows_per_class=6, seed=7)
    prepared = prepare_cicids2017_frame(raw_cicids)

    # Confirm HTTP extractor is never touched on the preextracted path
    def _forbid_http_extractor(*args, **kwargs):
        raise AssertionError("extract_frame must not be called for preextracted CICIDS features")

    monkeypatch.setattr(coordinator_module, "extract_frame", _forbid_http_extractor)

    feature_cols = ["Destination Port", "Flow Duration", "Total Fwd Packets", "Flow Bytes/s"]
    X_expected = prepared[feature_cols].to_numpy(dtype=float)

    observed_batches: list[np.ndarray] = []
    client = SimulatedClient("cicids_client", random_seed=42, local_epochs=1)

    orig_build = __import__(
        "federated.clients.simulated_client", fromlist=["build_federated_classifier"]
    ).build_federated_classifier

    def spy_build(*args, **kwargs):
        clf = orig_build(*args, **kwargs)
        orig_partial_fit = clf.partial_fit

        def tracked_partial_fit(X, y, classes=None):
            observed_batches.append(np.asarray(X, dtype=float).copy())
            return orig_partial_fit(X, y, classes=classes)

        clf.partial_fit = tracked_partial_fit
        return clf

    monkeypatch.setattr(
        "federated.clients.simulated_client.build_federated_classifier",
        spy_build,
    )

    client.fit(
        prepared[feature_cols],
        prepared["label"],
        preprocessor=None,
        use_preprocessing=False,
    )

    assert len(observed_batches) == 1
    # Client shuffles row order per epoch; sorting both arrays verifies exact feature values match.
    expected_sorted = np.sort(X_expected, axis=0)
    observed_sorted = np.sort(observed_batches[0], axis=0)
    np.testing.assert_array_equal(observed_sorted, expected_sorted)


def test_preextracted_cicids_coordinator_bypasses_http_extractor_and_scales_from_train_only(
    monkeypatch,
):
    raw_cicids = _make_cicids_flow_sample(rows_per_class=20, seed=42)
    prepared = prepare_cicids2017_frame(raw_cicids)

    def _forbid_http_extractor(*args, **kwargs):
        raise AssertionError("extract_frame must not be called in preextracted mode")

    monkeypatch.setattr(coordinator_module, "extract_frame", _forbid_http_extractor)

    coordinator = FederatedCoordinator(
        initial_model_version="v1.0.0",
        input_mode="preextracted",
    )
    result = coordinator.run_simulation(
        prepared,
        num_clients=3,
        partition_strategy="non_iid",
        num_rounds=5,
        random_seed=42,
        input_mode="preextracted",
        use_preprocessing=True,
        deduplicate=True,
    )

    assert result["input_mode"] == "preextracted"
    assert result["num_rounds"] == 5
    # Constant column "Bwd PSH Flags" and metadata "Flow ID" must be excluded by train-only selector
    assert result["selected_feature_columns"] == [
        "Destination Port",
        "Flow Duration",
        "Total Fwd Packets",
        "Flow Bytes/s",
    ]
    assert result["test_accuracy"] >= 0.7

    # Verify raw pre-extracted features are scaled using training-only stats (not HTTP features)
    train_df, test_df = coordinator_module.split_dataframe(
        prepared,
        label_column="label",
        test_size=0.2,
        random_seed=42,
        stratify=True,
    )
    cols = result["selected_feature_columns"]
    X_train_raw = train_df[cols].to_numpy(dtype=float)
    X_test_raw = test_df[cols].to_numpy(dtype=float)

    scaler = coordinator.global_preprocessor.named_steps["scaler"]
    np.testing.assert_allclose(scaler.mean_, X_train_raw.mean(axis=0), rtol=1e-6, atol=1e-6)
    np.testing.assert_allclose(scaler.var_, X_train_raw.var(axis=0), rtol=1e-6, atol=1e-6)

    transformed_test = coordinator.global_preprocessor.transform(test_df[cols])
    expected_test_scaled = (X_test_raw - X_train_raw.mean(axis=0)) / np.where(
        X_train_raw.std(axis=0) > 0, X_train_raw.std(axis=0), 1.0
    )
    np.testing.assert_allclose(transformed_test, expected_test_scaled, rtol=1e-6, atol=1e-6)
