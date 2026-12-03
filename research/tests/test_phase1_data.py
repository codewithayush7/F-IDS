"""Unit tests for Phase 1 CSIC 2010 parser, CICIDS-2017 label normalizer, and hashing."""

from __future__ import annotations

from pathlib import Path
import tempfile

import pytest

from src.data.cicids2017_loader import CICIDS_TO_FIDS_MAP, normalize_native_label
from src.data.csic2010_parser import (
    SUPPORTED_CSIC_HTTP_FEATURES,
    UNSUPPORTED_CSIC_HTTP_FEATURES,
    parse_csic_raw_file,
)
from src.utils.hashing import md5_file, sha256_file


def test_hashing_roundtrip(tmp_path: Path) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"fids-research-check")
    assert len(sha256_file(sample)) == 64
    assert len(md5_file(sample)) == 32


def test_csic2010_parser_preserves_provenance_and_post_body(tmp_path: Path) -> None:
    raw_file = tmp_path / "anomalousTrafficTest.txt"
    raw_file.write_text(
        "GET http://localhost:8080/tienda1/publico/anadir.jsp?id=1%20OR%201=1 HTTP/1.1\n"
        "User-Agent: Mozilla/5.0\n"
        "Host: localhost:8080\n"
        "\n"
        "POST http://localhost:8080/tienda1/publico/autenticar.jsp HTTP/1.1\n"
        "User-Agent: Mozilla/5.0\n"
        "Content-Length: 27\n"
        "\n"
        "login=admin&pass=<script>1\n"
        "\n",
        encoding="latin-1",
    )

    records = parse_csic_raw_file(raw_file, native_label="anomalous")
    assert len(records) == 2
    assert records[0]["method"] == "GET"
    assert records[0]["source_file"] == "anomalousTrafficTest.txt"
    assert records[0]["record_index_in_file"] == 0
    assert records[0]["native_label"] == "anomalous"
    assert records[0]["fids_label"] == "Other/Anomaly"
    assert records[0]["body"] == ""

    assert records[1]["method"] == "POST"
    assert records[1]["record_index_in_file"] == 1
    assert records[1]["body"] == "login=admin&pass=<script>1"
    assert records[1]["has_ip_request_rate"] is False
    assert records[1]["has_failed_login_count"] is False


def test_csic_supported_feature_split_accounts_for_all_12_features() -> None:
    assert len(SUPPORTED_CSIC_HTTP_FEATURES) == 10
    assert len(UNSUPPORTED_CSIC_HTTP_FEATURES) == 2
    assert set(UNSUPPORTED_CSIC_HTTP_FEATURES) == {"ip_request_rate", "failed_login_count"}


def test_cicids_native_label_normalization_and_mapping() -> None:
    assert normalize_native_label("BENIGN") == "BENIGN"
    assert normalize_native_label("  Web Attack \x96 Sql Injection ") == "Web Attack - Sql Injection"
    assert normalize_native_label("Web Attack  XSS") == "Web Attack - XSS"
    assert normalize_native_label("Web Attack – Brute Force") == "Web Attack - Brute Force"

    assert CICIDS_TO_FIDS_MAP["FTP-Patator"][0] == "Brute Force"
    assert CICIDS_TO_FIDS_MAP["SSH-Patator"][0] == "Brute Force"
    assert CICIDS_TO_FIDS_MAP["Web Attack - Brute Force"][0] == "Brute Force"
    assert CICIDS_TO_FIDS_MAP["Web Attack - Sql Injection"][0] == "SQL Injection"
    assert CICIDS_TO_FIDS_MAP["Web Attack - XSS"][0] == "XSS"
    assert CICIDS_TO_FIDS_MAP["PortScan"][0] == "Other/Anomaly"

    with pytest.raises(ValueError, match="Unmapped CICIDS-2017"):
        normalize_native_label("UNKNOWN_FUTURE_ATTACK")
