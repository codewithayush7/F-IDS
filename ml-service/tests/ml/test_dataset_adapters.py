"""Tests for CICIDS2017/CSIC2010 adapters, training-only feature selection, and deduplication."""

import numpy as np
import pandas as pd

from ml.dataset.adapters import prepare_cicids2017_frame, prepare_csic2010_frame
from ml.dataset.deduplication import (
    compute_feature_group_ids,
    deduplicate_exact_rows,
    inspect_duplicates,
)
from ml.dataset.labels import CANONICAL_LABELS, normalize_label
from ml.dataset.loader import load_csv
from ml.features.extractor import extract_frame
from ml.features.preextracted import PreextractedFeatureSelector
from ml.training.splits import split_dataframe


def test_cicids2017_all_native_labels_and_dash_variants_map_to_canonical():
    expected = {
        "BENIGN": "Normal",
        "FTP-Patator": "Brute Force",
        "SSH-Patator": "Brute Force",
        "Web Attack - Brute Force": "Brute Force",
        "Web Attack \ufffd Brute Force": "Brute Force",
        "Web Attack \u2013 Sql Injection": "SQL Injection",
        "Web Attack  Sql Injection": "SQL Injection",
        "Web Attack - XSS": "XSS",
        "Web Attack \ufffd XSS": "XSS",
        "DoS Hulk": "Other/Anomaly",
        "DoS GoldenEye": "Other/Anomaly",
        "DoS slowloris": "Other/Anomaly",
        "DoS Slowhttptest": "Other/Anomaly",
        "DDoS": "Other/Anomaly",
        "PortScan": "Other/Anomaly",
        "Bot": "Other/Anomaly",
        "Infiltration": "Other/Anomaly",
        "Heartbleed": "Other/Anomaly",
    }
    for raw_label, canonical in expected.items():
        mapped = normalize_label(raw_label, dataset="cicids2017")
        assert mapped == canonical
        assert mapped in CANONICAL_LABELS


def test_csic2010_adapter_prepares_http_extractor_path_and_labels(tmp_path):
    raw_csic = pd.DataFrame([
        {
            "Method": "GET",
            "URL": "/tienda1/publico/anadir.jsp?id=1",
            "content": "",
            "User-Agent": "Mozilla/5.0 (compatible)",
            "classification": "Normal",
        },
        {
            "Method": "POST",
            "URL": "/tienda1/publico/autenticar.jsp?id=1' OR 1=1",
            "content": "<script>alert(1)</script>",
            "User-Agent": "sqlmap",
            "classification": "Anomalous",
        },
        {
            "Method": "GET",
            "URL": "/home",
            "content": "",
            "User-Agent": "Mozilla/5.0 (compatible)",
            "classification": "0",
        },
        {
            "Method": "POST",
            "URL": "/admin",
            "content": "bad=payload",
            "User-Agent": "curl/8.0",
            "classification": "1",
        },
    ])
    prepared = prepare_csic2010_frame(raw_csic)
    assert prepared["label"].tolist() == ["Normal", "Other/Anomaly", "Normal", "Other/Anomaly"]

    extracted = extract_frame(prepared)
    assert extracted.shape == (4, 12)
    assert extracted.loc[1, "has_script_tag"] == 1.0
    assert extracted.loc[1, "has_sql_operator_pattern"] == 1.0

    csv_file = tmp_path / "csic.csv"
    raw_csic.to_csv(csv_file, index=False)
    loaded = load_csv(csv_file, label_column="label", dataset="csic2010")
    assert len(loaded) == 4


def test_preextracted_feature_selector_decides_on_training_data_only():
    train_df = pd.DataFrame({
        " Flow ID": ["f1", "f2", "f3"],
        " Destination Port": [80, 443, 22],
        " Flow Duration": [100.0, 200.0, np.inf],
        " Constant In Train": [5.0, 5.0, 5.0],
        " All NaN In Train": [np.nan, np.nan, np.nan],
        "Label": ["BENIGN", "DDoS", "SSH-Patator"],
    })
    # Test has variation in "Constant In Train" and finite values in "All NaN In Train",
    # and zero variation in "Flow Duration"; train-only selection must ignore test stats.
    test_df = pd.DataFrame({
        " Flow ID": ["f4", "f5"],
        " Destination Port": [8080, 8080],
        " Flow Duration": [300.0, 300.0],
        " Constant In Train": [1.0, 99.0],
        " All NaN In Train": [10.0, 20.0],
        "Label": ["BENIGN", "PortScan"],
    })

    train_prep = prepare_cicids2017_frame(train_df)
    test_prep = prepare_cicids2017_frame(test_df)

    selector = PreextractedFeatureSelector().fit(train_prep, label_column="label")
    assert selector.selected_columns_ == ("Destination Port", "Flow Duration")

    X_train = selector.transform(train_prep)
    X_test = selector.transform(test_prep)
    assert list(X_train.columns) == ["Destination Port", "Flow Duration"]
    assert np.isnan(X_train.loc[2, "Flow Duration"])
    assert X_test["Destination Port"].tolist() == [8080.0, 8080.0]
    assert X_test["Flow Duration"].tolist() == [300.0, 300.0]


def test_deduplication_and_group_splitting_prevent_cross_split_leakage():
    df = pd.DataFrame({
        "url": ["/a", "/a", "/a", "/b", "/b", "/c", "/c", "/d", "/d", "/e"],
        "method": ["GET"] * 10,
        "body": [""] * 10,
        "headers": [{"User-Agent": "Mozilla/5.0"}] * 10,
        "ip_request_rate": [1, 1, 5, 2, 6, 3, 7, 4, 8, 9],
        "label": [
            "Normal", "Normal", "Normal",
            "Normal", "Normal",
            "Other/Anomaly", "Other/Anomaly",
            "Other/Anomaly", "Other/Anomaly",
            "Other/Anomaly",
        ],
    })
    summary = inspect_duplicates(df, feature_columns=["url", "method", "body", "headers"])
    assert summary["exact_duplicate_rows"] == 1

    deduped, removed = deduplicate_exact_rows(df)
    assert removed == 1
    assert len(deduped) == 9

    deduped["group_id"] = compute_feature_group_ids(deduped, ["url", "method", "body"])
    train_df, test_df = split_dataframe(
        deduped,
        label_column="label",
        test_size=0.25,
        random_seed=42,
        groups=deduped["group_id"],
    )
    assert set(train_df["group_id"]).isdisjoint(set(test_df["group_id"]))
