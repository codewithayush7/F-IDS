"""10-feature HTTP request extractor for CSIC 2010 experiments.

Matches the exact definitions of the 10 supported features in
`ml-service/ml/features/extractor.py`, while explicitly EXCLUDING the two
unsupported context features (`ip_request_rate`, `failed_login_count`) rather
than fabricating default zeros (Decision 5).
"""

from __future__ import annotations

from collections import Counter
import math
import re
from typing import Any
from urllib.parse import unquote, urlparse

import numpy as np
import pandas as pd

SUPPORTED_CSIC_FEATURE_COLUMNS = [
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

METHOD_CODES = {
    "GET": 1,
    "POST": 2,
    "PUT": 3,
    "DELETE": 4,
    "PATCH": 5,
    "HEAD": 6,
    "OPTIONS": 7,
}

_SQL_KEYWORDS = [
    "select",
    "insert",
    "update",
    "delete",
    "drop",
    "union",
    "where",
    "or",
    "and",
    "from",
    "table",
    "information_schema",
    "exec",
    "concat",
]

_SPECIAL_CHARS_RE = re.compile(r"['\";<>()=#*|&%\$\\]")
_SCRIPT_TAG_RE = re.compile(r"<\s*script\b|javascript\s*:", re.IGNORECASE)
_SQL_OPERATOR_RE = re.compile(
    r"\b(or|and)\b\s+['\"\d]+\s*=\s*['\"\d]+|union\s+select",
    re.IGNORECASE,
)
_SQL_KW_PATTERNS = [
    re.compile(rf"\b{re.escape(kw)}\b") for kw in _SQL_KEYWORDS
]


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def extract_csic_http_features(record: dict[str, Any]) -> dict[str, float]:
    """Extract the 10 CSIC-compatible HTTP features from a parsed request record."""
    url = str(record.get("url") or "")
    method = str(record.get("method") or "GET").upper()
    body = str(record.get("body") or "")
    user_agent = str(record.get("user_agent") or "")
    if not user_agent and isinstance(record.get("headers"), dict):
        for k, v in record["headers"].items():
            if str(k).lower() == "user-agent":
                user_agent = str(v)
                break

    parsed = urlparse(url)
    query = parsed.query
    query_count = len(query.split("&")) if query else 0

    decoded_url = unquote(url)
    decoded_body = unquote(body)
    combined = f"{url} {body} {decoded_url} {decoded_body}"
    special_chars = len(_SPECIAL_CHARS_RE.findall(combined))

    lower_content = combined.lower()
    keyword_score = sum(1 for pat in _SQL_KW_PATTERNS if pat.search(lower_content))

    ua_anomaly = 1 if (not user_agent or len(user_agent) < 10) else 0
    script_tag = int(bool(_SCRIPT_TAG_RE.search(combined)))
    sql_pattern = int(bool(_SQL_OPERATOR_RE.search(combined)))

    return {
        "url_length": float(len(url)),
        "query_parameter_count": float(query_count),
        "special_character_count": float(special_chars),
        "sql_keyword_score": float(keyword_score),
        "payload_entropy": float(shannon_entropy(body or url)),
        "http_method_code": float(METHOD_CODES.get(method, 7)),
        "ua_anomaly": float(ua_anomaly),
        "body_length": float(len(body)),
        "has_script_tag": float(script_tag),
        "has_sql_operator_pattern": float(sql_pattern),
    }


def extract_csic_feature_matrix(df: pd.DataFrame) -> np.ndarray:
    """Convert a parsed CSIC 2010 DataFrame into a float32 feature matrix (N, 10)."""
    records = df[["method", "url", "body", "user_agent"]].to_dict(orient="records")
    rows = [
        [feat[col] for col in SUPPORTED_CSIC_FEATURE_COLUMNS]
        for feat in (extract_csic_http_features(r) for r in records)
    ]
    return np.asarray(rows, dtype=np.float32)
