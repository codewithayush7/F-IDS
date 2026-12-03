"""Parser and feature compatibility inspector for CSIC 2010 HTTP raw files.

CSIC 2010 distributes HTTP requests in plain text files:
- normalTrafficTraining.txt (native label: normal)
- normalTrafficTest.txt     (native label: normal)
- anomalousTrafficTest.txt  (native label: anomalous)

Note on F-IDS feature compatibility (Decision 5):
The existing ml-service 12-feature extractor defines:
  1. url_length               (supported from CSIC 2010)
  2. query_parameter_count    (supported from CSIC 2010)
  3. special_character_count  (supported from CSIC 2010)
  4. sql_keyword_score        (supported from CSIC 2010)
  5. payload_entropy          (supported from CSIC 2010)
  6. http_method_code         (supported from CSIC 2010)
  7. ip_request_rate          (UNAVAILABLE in CSIC 2010 raw requests)
  8. failed_login_count       (UNAVAILABLE in CSIC 2010 raw requests)
  9. ua_anomaly               (supported from CSIC 2010 User-Agent header)
 10. body_length              (supported from CSIC 2010)
 11. has_script_tag           (supported from CSIC 2010)
 12. has_sql_operator_pattern (supported from CSIC 2010)

Unsupported features MUST NOT be silently fabricated or treated as meaningful zeros.
They are explicitly excluded in CSIC 2010 experiments (leaving the 10 genuinely
derivable HTTP features).
"""

from __future__ import annotations

from collections import Counter
import hashlib
from pathlib import Path
import re
from typing import Any

import pandas as pd

SUPPORTED_CSIC_HTTP_FEATURES = [
    "url_length",
    "query_parameter_count",
    "special_character_count",
    "sql_keyword_score",
    "payload_entropy",
    "http_method_code",
    "ua_anomaly",
    "body_length",
    "has_script_tag",
    "has_sql_operator_pattern",
]

UNSUPPORTED_CSIC_HTTP_FEATURES = [
    "ip_request_rate",
    "failed_login_count",
]

CSIC_NATIVE_TO_FIDS = {
    "normal": "Normal",
    "anomalous": "Other/Anomaly",
}

_REQUEST_LINE_RE = re.compile(
    r"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE|CONNECT)\s+(\S+)\s+(HTTP/\d\.\d)$"
)


def parse_csic_raw_file(file_path: Path, native_label: str) -> list[dict[str, Any]]:
    """Parse raw CSIC 2010 HTTP request blocks preserving provenance.

    In CSIC 2010 raw files, GET requests are separated by blank lines, while
    POST/PUT requests contain headers, a single blank line, the body line,
    and trailing blank lines before the next request line.
    """
    raw_text = file_path.read_text(encoding="latin-1")
    lines = raw_text.splitlines()

    records: list[dict[str, Any]] = []
    n = len(lines)
    idx = 0
    req_index = 0

    while idx < n:
        line = lines[idx].strip()
        if not line:
            idx += 1
            continue

        match = _REQUEST_LINE_RE.match(line)
        if not match:
            raise ValueError(
                f"Unexpected non-request line at {file_path.name}:{idx + 1}: {line[:120]!r}"
            )

        method, url, http_version = match.groups()
        idx += 1
        headers: dict[str, str] = {}

        # Read HTTP headers until blank line or EOF or next request line
        while idx < n:
            hdr_line = lines[idx]
            if not hdr_line.strip():
                idx += 1
                break
            if _REQUEST_LINE_RE.match(hdr_line.strip()):
                break
            if ":" in hdr_line:
                k, v = hdr_line.split(":", 1)
                headers[k.strip()] = v.strip()
            idx += 1

        # Read optional body lines before the next HTTP request line
        body_lines: list[str] = []
        content_length = 0
        for hk, hv in headers.items():
            if hk.lower() == "content-length":
                try:
                    content_length = int(hv)
                except ValueError:
                    content_length = 0
                break

        if method in {"POST", "PUT", "PATCH"} or content_length > 0:
            # Skip any extra empty separator line if Content-Length > 0 or look ahead
            while idx < n and not lines[idx].strip():
                # Peek if next non-empty line is a request line -> no body
                peek = idx + 1
                while peek < n and not lines[peek].strip():
                    peek += 1
                if peek < n and _REQUEST_LINE_RE.match(lines[peek].strip()) and content_length == 0:
                    idx = peek
                    break
                idx += 1

            while idx < n:
                curr = lines[idx]
                if not curr.strip():
                    idx += 1
                    # Body ends on blank line
                    break
                if _REQUEST_LINE_RE.match(curr.strip()):
                    break
                body_lines.append(curr)
                idx += 1

        body = "\n".join(body_lines)
        canonical_sig = f"{method}|{url}|{body}|{headers.get('User-Agent', '')}"
        exact_sig = f"{method}|{url}|{body}|{sorted((k.lower(), v) for k, v in headers.items())}"

        records.append(
            {
                "source_file": file_path.name,
                "record_index_in_file": req_index,
                "method": method,
                "url": url,
                "http_version": http_version,
                "headers": headers,
                "user_agent": headers.get("User-Agent", headers.get("user-agent", "")),
                "body": body,
                "has_ip_request_rate": False,
                "has_failed_login_count": False,
                "native_label": native_label,
                "fids_label": CSIC_NATIVE_TO_FIDS[native_label],
                "exact_hash": hashlib.sha256(exact_sig.encode("utf-8", errors="replace")).hexdigest(),
                "payload_hash": hashlib.sha256(canonical_sig.encode("utf-8", errors="replace")).hexdigest(),
            }
        )
        req_index += 1

    return records


def load_csic2010_raw(raw_dir: Path) -> pd.DataFrame:
    """Load all three CSIC 2010 HTTP source files into a single provenance-tracked DataFrame."""
    specs = [
        ("normalTrafficTraining.txt", "normal"),
        ("normalTrafficTest.txt", "normal"),
        ("anomalousTrafficTest.txt", "anomalous"),
    ]
    all_records: list[dict[str, Any]] = []
    for fname, native_label in specs:
        fpath = raw_dir / fname
        if not fpath.is_file():
            raise FileNotFoundError(f"Missing CSIC 2010 source file: {fpath}")
        all_records.extend(parse_csic_raw_file(fpath, native_label))

    return pd.DataFrame(all_records)


def summarize_csic2010(df: pd.DataFrame) -> dict[str, Any]:
    """Produce a thorough data and feature-compatibility audit summary."""
    by_file = (
        df.groupby(["source_file", "native_label", "fids_label"])
        .size()
        .reset_index(name="count")
        .to_dict(orient="records")
    )
    methods = Counter(df["method"].tolist())

    exact_dups = int(df["exact_hash"].duplicated().sum())
    payload_dups = int(df["payload_hash"].duplicated().sum())

    # Check label conflicts among identical payload_hash values
    conflict_groups = df.groupby("payload_hash")["native_label"].nunique()
    conflicting_payload_hashes = int((conflict_groups > 1).sum())

    # Check cross-file overlap between normalTrafficTraining and normalTrafficTest
    train_norm_hashes = set(
        df.loc[df["source_file"] == "normalTrafficTraining.txt", "payload_hash"]
    )
    test_norm_hashes = set(
        df.loc[df["source_file"] == "normalTrafficTest.txt", "payload_hash"]
    )
    overlap_norm = len(train_norm_hashes & test_norm_hashes)

    return {
        "total_raw_records": int(len(df)),
        "by_source_file": by_file,
        "native_class_counts": {str(k): int(v) for k, v in df["native_label"].value_counts().items()},
        "fids_class_counts": {str(k): int(v) for k, v in df["fids_label"].value_counts().items()},
        "http_methods": {str(k): int(v) for k, v in methods.items()},
        "exact_request_duplicates": exact_dups,
        "normalized_payload_duplicates": payload_dups,
        "unique_payload_hashes": int(df["payload_hash"].nunique()),
        "conflicting_label_payload_hashes": conflicting_payload_hashes,
        "normal_train_vs_normal_test_payload_overlap": overlap_norm,
        "supported_features_from_12": SUPPORTED_CSIC_HTTP_FEATURES,
        "unsupported_features_from_12": UNSUPPORTED_CSIC_HTTP_FEATURES,
        "header_keys_observed": sorted(
            {k for hdrs in df["headers"] if isinstance(hdrs, dict) for k in hdrs.keys()}
        ),
    }
