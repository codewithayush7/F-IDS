"""Load and prepare local CSV datasets."""

from pathlib import Path

import pandas as pd

from ml.dataset.adapters import prepare_cicids2017_frame, prepare_csic2010_frame
from ml.dataset.labels import normalize_label
from ml.dataset.validation import validate_dataframe


def load_csv(
    path: str | Path,
    label_column: str = "label",
    dataset: str | None = None,
) -> pd.DataFrame:
    """Load a CSV, apply optional dataset adapter, and normalize target labels."""
    dataset_path = Path(path)
    if not dataset_path.is_file():
        raise FileNotFoundError(
            f"Dataset file not found: {dataset_path}"
        )
    frame = pd.read_csv(dataset_path, low_memory=False)
    if dataset == "cicids2017":
        prepared = prepare_cicids2017_frame(
            frame,
            source_label_column=label_column,
            target_label_column=label_column,
        )
        return validate_dataframe(prepared, label_column=label_column)
    if dataset == "csic2010":
        prepared = prepare_csic2010_frame(frame, label_column=label_column)
        return validate_dataframe(prepared, label_column=label_column)

    if label_column not in frame.columns:
        raise ValueError(
            f"CSV must contain label column {label_column!r}"
        )
    # Map source labels into the five FL-IDS classes.
    frame[label_column] = frame[label_column].map(normalize_label)
    return validate_dataframe(
        frame,
        label_column=label_column,
    )
