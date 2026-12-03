"""Pre-extracted tabular feature selection fitted strictly on training data."""

from collections.abc import Sequence

import numpy as np
import pandas as pd

# Non-feature metadata/identifier columns commonly found in CICIDS2017 exports.
DEFAULT_METADATA_COLUMNS: frozenset[str] = frozenset({
    "flow id",
    "source ip",
    "src ip",
    "destination ip",
    "dst ip",
    "source port",
    "src port",
    "timestamp",
})


class PreextractedFeatureSelector:
    """Select numeric pre-extracted features using training data only.

    Unlike ``extract_frame``, this never runs HTTP regex/entropy extraction and
    passes selected numeric columns unchanged into downstream preprocessing.
    """

    def __init__(
        self,
        feature_columns: Sequence[str] | None = None,
        exclude_columns: Sequence[str] = (),
        drop_constant: bool = True,
        drop_all_nan: bool = True,
    ):
        self.feature_columns = tuple(feature_columns) if feature_columns is not None else None
        self.exclude_columns = tuple(exclude_columns)
        self.drop_constant = drop_constant
        self.drop_all_nan = drop_all_nan
        self.selected_columns_: tuple[str, ...] | None = None

    def fit(
        self,
        train_frame: pd.DataFrame,
        label_column: str = "label",
    ) -> "PreextractedFeatureSelector":
        """Determine selected feature columns exclusively from train_frame."""
        if train_frame is None or train_frame.empty:
            raise ValueError("Training DataFrame cannot be empty")

        excluded_lower = {
            c.strip().lower()
            for c in (*self.exclude_columns, label_column)
        } | DEFAULT_METADATA_COLUMNS

        if self.feature_columns is not None:
            missing = set(self.feature_columns) - set(train_frame.columns)
            if missing:
                raise ValueError(f"Missing pre-extracted feature columns: {sorted(missing)}")
            candidates = list(self.feature_columns)
        else:
            candidates = [
                col
                for col in train_frame.columns
                if str(col).strip().lower() not in excluded_lower
                and pd.api.types.is_numeric_dtype(train_frame[col])
            ]

        if not candidates:
            raise ValueError("No numeric pre-extracted feature columns available")

        selected: list[str] = []
        for col in candidates:
            values = pd.to_numeric(train_frame[col], errors="coerce").to_numpy(dtype=float)
            values = np.where(np.isfinite(values), values, np.nan)
            finite_vals = values[~np.isnan(values)]

            if self.drop_all_nan and finite_vals.size == 0:
                continue
            if self.drop_constant and finite_vals.size > 0 and float(np.std(finite_vals)) == 0.0:
                continue
            selected.append(col)

        if not selected:
            raise ValueError("All candidate pre-extracted features were filtered out on training data")

        self.selected_columns_ = tuple(selected)
        return self

    def transform(self, frame: pd.DataFrame) -> pd.DataFrame:
        """Extract selected numeric columns unchanged (converting +/-inf to NaN)."""
        if self.selected_columns_ is None:
            raise RuntimeError("PreextractedFeatureSelector must be fitted before transform")

        missing = set(self.selected_columns_) - set(frame.columns)
        if missing:
            raise ValueError(f"Input frame missing selected columns: {sorted(missing)}")

        out = pd.DataFrame(index=frame.index)
        for col in self.selected_columns_:
            arr = pd.to_numeric(frame[col], errors="coerce").to_numpy(dtype=float)
            arr = np.where(np.isfinite(arr), arr, np.nan)
            out[col] = arr
        return out

    def fit_transform(
        self,
        train_frame: pd.DataFrame,
        label_column: str = "label",
    ) -> pd.DataFrame:
        """Fit on train_frame and return transformed training features."""
        return self.fit(train_frame, label_column=label_column).transform(train_frame)

