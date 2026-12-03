"""Canonical class labels and dataset-specific label mappings used throughout FL-IDS."""

import re

CANONICAL_LABELS = (
    "Normal",
    "SQL Injection",
    "XSS",
    "Brute Force",
    "Other/Anomaly",
)

# Exact native label -> canonical class mapping for CICIDS2017 (all 15 classes).
CICIDS2017_LABEL_MAP: dict[str, str] = {
    "benign": "Normal",
    "ftp-patator": "Brute Force",
    "ssh-patator": "Brute Force",
    "web attack - brute force": "Brute Force",
    "web attack - sql injection": "SQL Injection",
    "web attack - xss": "XSS",
    "dos hulk": "Other/Anomaly",
    "dos goldeneye": "Other/Anomaly",
    "dos slowloris": "Other/Anomaly",
    "dos slowhttptest": "Other/Anomaly",
    "ddos": "Other/Anomaly",
    "portscan": "Other/Anomaly",
    "bot": "Other/Anomaly",
    "infiltration": "Other/Anomaly",
    "heartbleed": "Other/Anomaly",
}

# Exact native label -> canonical class mapping for CSIC2010 (binary HTTP dataset).
CSIC2010_LABEL_MAP: dict[str, str] = {
    "normal": "Normal",
    "0": "Normal",
    "anomalous": "Other/Anomaly",
    "1": "Other/Anomaly",
}

# Map common labels from external datasets to our project labels.
_LABEL_ALIASES: dict[str, str] = {
    "normal": "Normal",
    "benign": "Normal",
    "legitimate": "Normal",
    "sql injection": "SQL Injection",
    "sql_injection": "SQL Injection",
    "sqli": "SQL Injection",
    "xss": "XSS",
    "cross site scripting": "XSS",
    "cross-site scripting": "XSS",
    "brute force": "Brute Force",
    "brute_force": "Brute Force",
    "login brute force": "Brute Force",
    "anomaly": "Other/Anomaly",
    "anomalous": "Other/Anomaly",
    "other": "Other/Anomaly",
    "other/anomaly": "Other/Anomaly",
    "dos": "Other/Anomaly",
    **CICIDS2017_LABEL_MAP,
}


def _clean_label_key(value: str) -> str:
    """Normalize whitespace and unicode/corrupted dashes (common in CICIDS2017 CSVs)."""
    text = str(value).strip().lower()
    # CICIDS2017 Web Attack labels frequently contain en-dash or replacement char (U+FFFD),
    # or double spaces when non-ASCII dashes are stripped.
    text = re.sub(r"[\u2013\u2014\ufffd]+", "-", text)
    text = re.sub(r"\s*-\s*", " - ", text)
    text = re.sub(r"\s+", " ", text).strip()
    text = re.sub(r"^web attack\s+(?!-\s)", "web attack - ", text)
    # Restore hyphenated tokens like ftp-patator / ssh-patator / cross-site
    text = text.replace("ftp - patator", "ftp-patator").replace("ssh - patator", "ssh-patator")
    text = text.replace("cross - site", "cross-site")
    return text


def normalize_label(value: str, dataset: str | None = None) -> str:
    """Convert a recognized source label to its canonical FL-IDS label."""
    if value is None:
        raise ValueError("Label cannot be empty")
    raw_str = str(value).strip()
    if not raw_str or raw_str.lower() == "nan":
        raise ValueError("Label cannot be empty")

    key = _clean_label_key(raw_str)
    if dataset == "cicids2017":
        label = CICIDS2017_LABEL_MAP.get(key)
    elif dataset == "csic2010":
        label = CSIC2010_LABEL_MAP.get(key) or _LABEL_ALIASES.get(key)
    elif dataset is None:
        label = _LABEL_ALIASES.get(key)
    else:
        raise ValueError(f"Unsupported dataset label policy: {dataset!r}")

    if label is None:
        # Fail explicitly rather than silently assigning the wrong class.
        raise ValueError(
            f"Unsupported label {value!r}. "
            "Add a reviewed mapping for this source label."
        )
    return label
