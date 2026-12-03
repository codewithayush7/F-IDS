"""Reproducible dataset splitting, including group-aware splits."""

from collections.abc import Sequence

import numpy as np
import pandas as pd
from sklearn.model_selection import (
    GroupShuffleSplit,
    StratifiedGroupKFold,
    train_test_split,
)


def split_dataset(
    X,
    y,
    test_size: float = 0.2,
    random_seed: int = 42,
    stratify: bool = True,
):
    """Split features and labels into train and test partitions.

    Stratification preserves class proportions when possible.
    Federated IID and non-IID client partitioning is implemented
    separately in the federated module.
    """
    if not 0.05 <= test_size <= 0.5:
        raise ValueError(
            "test_size must be between 0.05 and 0.5"
        )
    stratify_values = None
    if stratify and y.value_counts().min() >= 2:
        stratify_values = y
    return train_test_split(
        X,
        y,
        test_size=test_size,
        random_state=random_seed,
        stratify=stratify_values,
    )


def split_dataframe(
    frame: pd.DataFrame,
    label_column: str = "label",
    test_size: float = 0.2,
    random_seed: int = 42,
    stratify: bool = True,
    groups: Sequence | pd.Series | None = None,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Split a DataFrame into train and test DataFrames with optional group awareness.

    When ``groups`` is provided, no group spans both train and test.
    """
    if not 0.05 <= test_size <= 0.5:
        raise ValueError("test_size must be between 0.05 and 0.5")

    if groups is None:
        stratify_values = (
            frame[label_column]
            if stratify and frame[label_column].value_counts().min() >= 2
            else None
        )
        train_df, test_df = train_test_split(
            frame,
            test_size=test_size,
            random_state=random_seed,
            stratify=stratify_values,
        )
        return train_df.reset_index(drop=True), test_df.reset_index(drop=True)

    group_arr = np.asarray(groups)
    n_groups = int(pd.Series(group_arr).nunique())
    if n_groups < 2:
        raise ValueError("At least 2 distinct groups are required for group splitting")

    n_splits = max(2, min(n_groups, round(1.0 / test_size)))
    y = frame[label_column]

    if stratify and y.nunique() > 1 and n_groups >= n_splits:
        splitter = StratifiedGroupKFold(
            n_splits=n_splits,
            shuffle=True,
            random_state=random_seed,
        )
        best_train_idx = None
        best_test_idx = None
        best_diff = float("inf")
        target_test_count = test_size * len(frame)
        for tr_idx, te_idx in splitter.split(frame, y, groups=group_arr):
            diff = abs(len(te_idx) - target_test_count)
            if diff < best_diff:
                best_diff = diff
                best_train_idx = tr_idx
                best_test_idx = te_idx
        train_idx, test_idx = best_train_idx, best_test_idx
    else:
        splitter = GroupShuffleSplit(
            n_splits=1,
            test_size=test_size,
            random_state=random_seed,
        )
        train_idx, test_idx = next(splitter.split(frame, y, groups=group_arr))

    return (
        frame.iloc[train_idx].reset_index(drop=True),
        frame.iloc[test_idx].reset_index(drop=True),
    )
