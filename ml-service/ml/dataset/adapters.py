"""Dataset-specific preparation adapters for CSIC2010 and CICIDS2017."""

import numpy as np
import pandas as pd

from ml.dataset.labels import normalize_label


def _resolve_column(columns: pd.Index, candidates: tuple[str, ...]) -> str | None:
    lower_map = {str(col).strip().lower(): str(col) for col in columns}
    for candidate in candidates:
        if candidate.lower() in lower_map:
            return lower_map[candidate.lower()]
    return None


def prepare_csic2010_frame(
    frame: pd.DataFrame,
    label_column: str = "label",
) -> pd.DataFrame:
    """Normalize CSIC2010 HTTP columns for the existing 12-feature HTTP extractor.

    CSIC2010 remains on the raw HTTP extraction path (``extract_frame``).
    Only deterministic schema normalization and label mapping happen here.
    """
    if frame is None or frame.empty:
        raise ValueError("CSIC2010 dataset is empty")

    df = frame.copy()
    df.columns = [str(c).strip() for c in df.columns]

    url_col = _resolve_column(df.columns, ("url", "URL"))
    method_col = _resolve_column(df.columns, ("method", "Method"))
    body_col = _resolve_column(df.columns, ("body", "content", "payload"))
    ua_col = _resolve_column(df.columns, ("user_agent", "user-agent", "User-Agent"))
    source_label_col = _resolve_column(
        df.columns,
        (label_column, "classification", "class", "Label"),
    )

    if url_col is None:
        raise ValueError("CSIC2010 frame requires a URL column ('url' or 'URL')")
    if source_label_col is None:
        raise ValueError(f"Missing label column in CSIC2010 frame (expected {label_column!r})")

    urls = df[url_col].fillna("").astype(str)
    methods = df[method_col].fillna("GET").astype(str) if method_col else pd.Series("GET", index=df.index)
    bodies = df[body_col].fillna("").astype(str) if body_col else pd.Series("", index=df.index)

    if "headers" in df.columns:
        headers = df["headers"]
    elif ua_col:
        headers = df[ua_col].fillna("").astype(str).map(
            lambda ua: {"User-Agent": ua} if ua else {}
        )
    else:
        headers = pd.Series([{} for _ in range(len(df))], index=df.index)

    prepared = pd.DataFrame({
        "url": urls,
        "method": methods,
        "body": bodies,
        "headers": headers,
        "ip_request_rate": pd.to_numeric(df["ip_request_rate"], errors="coerce").fillna(0.0)
        if "ip_request_rate" in df.columns
        else 0.0,
        "failed_login_count": pd.to_numeric(df["failed_login_count"], errors="coerce").fillna(0.0)
        if "failed_login_count" in df.columns
        else 0.0,
        label_column: df[source_label_col].map(
            lambda v: normalize_label(v, dataset="csic2010")
        ),
    })
    return prepared.reset_index(drop=True)


def prepare_cicids2017_frame(
    frame: pd.DataFrame,
    source_label_column: str = "Label",
    target_label_column: str = "label",
) -> pd.DataFrame:
    """Prepare a CICIDS2017 flow DataFrame on the pre-extracted feature path.

    Strips CICIDS CSV header whitespace, normalizes native labels to the 5
    canonical classes, and converts +/-inf numeric entries to NaN without
    passing flow features through the HTTP feature extractor.
    """
    if frame is None or frame.empty:
        raise ValueError("CICIDS2017 dataset is empty")

    df = frame.copy()
    df.columns = [str(c).strip() for c in df.columns]

    resolved_label = _resolve_column(df.columns, (source_label_column, target_label_column, "Label", "label"))
    if resolved_label is None:
        raise ValueError(f"Missing label column in CICIDS2017 frame (expected {source_label_column!r})")

    normalized_labels = df[resolved_label].map(
        lambda v: normalize_label(v, dataset="cicids2017")
    )

    feature_df = df.drop(columns=[resolved_label]).copy()
    for col in feature_df.columns:
        if pd.api.types.is_numeric_dtype(feature_df[col]):
            feature_df[col] = feature_df[col].replace([np.inf, -np.inf], np.nan)

    feature_df[target_label_column] = normalized_labels
    return feature_df.reset_index(drop=True)

