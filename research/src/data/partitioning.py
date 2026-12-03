"""Deterministic group-aware Train/Val/Test splitting and IID/Dirichlet client partitioning.

Guarantees:
- Identical canonical hashes (CSIC normalized payload_hash or CICIDS feature_hash) NEVER
  cross between Train, Validation, and Test splits.
- All records belonging to a group stay inside their assigned split.
- No records or minority classes are silently dropped.
- Explicit failure if a class with >= 3 unique groups fails to appear in all 3 splits.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

import numpy as np
import pandas as pd


def stratified_group_split_3way(
    df: pd.DataFrame,
    group_col: str,
    label_col: str,
    *,
    train_frac: float = 0.70,
    val_frac: float = 0.10,
    test_frac: float = 0.20,
    seed: int = 42,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, dict[str, Any]]:
    """Deterministically partition row indices into Train/Val/Test respecting group boundaries.

    Every unique value in `group_col` is assigned atomically to exactly one split.
    """
    if not np.isclose(train_frac + val_frac + test_frac, 1.0):
        raise ValueError("train_frac + val_frac + test_frac must equal 1.0")

    rng = np.random.default_rng(seed)

    # Map each group to its row indices and its primary (rarest/dominant) label
    label_counts_global = df[label_col].value_counts().to_dict()
    group_to_rows: dict[Any, list[int]] = defaultdict(list)
    group_to_labels: dict[Any, set[str]] = defaultdict(set)

    groups_arr = df[group_col].to_numpy()
    labels_arr = df[label_col].astype(str).to_numpy()
    for row_idx in range(len(df)):
        g = groups_arr[row_idx]
        lbl = labels_arr[row_idx]
        group_to_rows[g].append(row_idx)
        group_to_labels[g].add(lbl)

    # For groups with label conflicts, assign primary label = rarest label inside that group
    # so minority coverage constraints remain accurate; report conflicts explicitly.
    conflicted_groups = sum(1 for s in group_to_labels.values() if len(s) > 1)

    class_to_groups: dict[str, list[Any]] = defaultdict(list)
    for g, lbl_set in group_to_labels.items():
        primary_lbl = min(lbl_set, key=lambda l: label_counts_global.get(l, 0))
        class_to_groups[primary_lbl].append(g)

    split_groups: dict[str, list[Any]] = {"train": [], "val": [], "test": []}
    split_row_counts: dict[str, int] = {"train": 0, "val": 0, "test": 0}
    target_fracs = {"train": train_frac, "val": val_frac, "test": test_frac}

    # Process classes from rarest to most common so minority constraints are met cleanly
    sorted_classes = sorted(class_to_groups.keys(), key=lambda c: len(class_to_groups[c]))

    for cls in sorted_classes:
        g_list = list(class_to_groups[cls])
        rng.shuffle(g_list)
        n_groups = len(g_list)

        if n_groups < 3:
            raise ValueError(
                f"Class {cls!r} has only {n_groups} unique groups (< 3), "
                "so it cannot appear in Train, Val, and Test without group leakage."
            )

        # Ensure at least 1 group per split for classes with >= 3 groups,
        # and allocate remaining groups matching target row/group proportions
        cls_rows_total = sum(len(group_to_rows[g]) for g in g_list)
        cls_split_rows = {"train": 0, "val": 0, "test": 0}

        # Seed 1 group into val, 1 into test, 1 into train (smallest groups first? no, random first 3)
        split_groups["val"].append(g_list[0])
        cls_split_rows["val"] += len(group_to_rows[g_list[0]])
        split_row_counts["val"] += len(group_to_rows[g_list[0]])

        split_groups["test"].append(g_list[1])
        cls_split_rows["test"] += len(group_to_rows[g_list[1]])
        split_row_counts["test"] += len(group_to_rows[g_list[1]])

        split_groups["train"].append(g_list[2])
        cls_split_rows["train"] += len(group_to_rows[g_list[2]])
        split_row_counts["train"] += len(group_to_rows[g_list[2]])

        # Allocate remaining groups greedily to whichever split has largest negative deficit
        for g in g_list[3:]:
            g_size = len(group_to_rows[g])
            total_cls_so_far = sum(cls_split_rows.values()) + g_size
            best_split = max(
                ("train", "val", "test"),
                key=lambda sp: (target_fracs[sp] * total_cls_so_far) - cls_split_rows[sp],
            )
            split_groups[best_split].append(g)
            cls_split_rows[best_split] += g_size
            split_row_counts[best_split] += g_size

    train_idx = np.sort(np.array([i for g in split_groups["train"] for i in group_to_rows[g]], dtype=np.int64))
    val_idx = np.sort(np.array([i for g in split_groups["val"] for i in group_to_rows[g]], dtype=np.int64))
    test_idx = np.sort(np.array([i for g in split_groups["test"] for i in group_to_rows[g]], dtype=np.int64))

    # Strict invariants verification
    assert len(train_idx) + len(val_idx) + len(test_idx) == len(df)
    g_train = set(groups_arr[train_idx])
    g_val = set(groups_arr[val_idx])
    g_test = set(groups_arr[test_idx])
    assert len(g_train & g_val) == 0, "Group leakage detected between train and val!"
    assert len(g_train & g_test) == 0, "Group leakage detected between train and test!"
    assert len(g_val & g_test) == 0, "Group leakage detected between val and test!"

    audit = {
        "seed": seed,
        "group_col": group_col,
        "label_col": label_col,
        "total_rows": int(len(df)),
        "total_unique_groups": int(len(group_to_rows)),
        "conflicted_label_groups": int(conflicted_groups),
        "splits": {
            "train": {
                "rows": int(len(train_idx)),
                "unique_groups": int(len(g_train)),
                "class_counts": {str(k): int(v) for k, v in df.iloc[train_idx][label_col].value_counts().items()},
            },
            "val": {
                "rows": int(len(val_idx)),
                "unique_groups": int(len(g_val)),
                "class_counts": {str(k): int(v) for k, v in df.iloc[val_idx][label_col].value_counts().items()},
            },
            "test": {
                "rows": int(len(test_idx)),
                "unique_groups": int(len(g_test)),
                "class_counts": {str(k): int(v) for k, v in df.iloc[test_idx][label_col].value_counts().items()},
            },
        },
    }

    return train_idx, val_idx, test_idx, audit


def partition_train_clients_iid(
    train_df: pd.DataFrame,
    label_col: str,
    *,
    num_clients: int = 5,
    seed: int = 42,
) -> list[np.ndarray]:
    """Create balanced stratified IID positional index partitions strictly within train_df."""
    rng = np.random.default_rng(seed)
    labels_arr = train_df[label_col].astype(str).to_numpy()
    client_indices: list[list[int]] = [[] for _ in range(num_clients)]

    for lbl in sorted(np.unique(labels_arr)):
        idx_arr = np.flatnonzero(labels_arr == lbl).astype(np.int64)
        rng.shuffle(idx_arr)
        for pos, row_pos in enumerate(idx_arr):
            client_indices[pos % num_clients].append(int(row_pos))

    return [np.sort(np.array(lst, dtype=np.int64)) for lst in client_indices]


def partition_train_clients_dirichlet(
    train_df: pd.DataFrame,
    label_col: str,
    *,
    num_clients: int = 5,
    alpha: float = 0.5,
    min_client_size: int = 50,
    seed: int = 42,
) -> list[np.ndarray]:
    """Create deterministic Dirichlet(alpha) Non-IID positional partitions strictly within train_df."""
    if alpha <= 0:
        raise ValueError("Dirichlet alpha must be > 0")

    labels_arr = train_df[label_col].astype(str).to_numpy()
    class_groups = {
        str(lbl): np.flatnonzero(labels_arr == lbl).astype(np.int64)
        for lbl in sorted(np.unique(labels_arr))
    }

    # Retry with deterministic seed offsets only if any client violates min_client_size
    effective_min = min(min_client_size, max(1, len(train_df) // (num_clients * 4)))

    for attempt in range(50):
        attempt_rng = np.random.default_rng(seed + attempt * 997)
        client_indices: list[list[int]] = [[] for _ in range(num_clients)]

        for _, idx_arr in sorted(class_groups.items()):
            perm = idx_arr.copy()
            attempt_rng.shuffle(perm)
            proportions = attempt_rng.dirichlet(np.repeat(alpha, num_clients))
            counts = (proportions * len(perm)).astype(int)
            # Distribute remainder deterministically
            remainder = len(perm) - int(counts.sum())
            if remainder > 0:
                top_clients = np.argsort(-proportions)[:remainder]
                counts[top_clients] += 1

            cursor = 0
            for cid in range(num_clients):
                c = int(counts[cid])
                if c > 0:
                    client_indices[cid].extend(perm[cursor : cursor + c].tolist())
                    cursor += c

        if all(len(c) >= effective_min for c in client_indices):
            return [np.sort(np.array(lst, dtype=np.int64)) for lst in client_indices]

    raise RuntimeError(
        f"Could not satisfy min_client_size={effective_min} across {num_clients} clients "
        f"with Dirichlet alpha={alpha}"
    )


def summarize_client_distributions(
    train_df: pd.DataFrame,
    client_row_positions: list[np.ndarray],
    label_col: str,
) -> list[dict[str, Any]]:
    """Summarize exact per-client sample counts and class distributions."""
    summary = []
    for cid, pos_arr in enumerate(client_row_positions):
        sub = train_df.iloc[pos_arr]
        counts = {str(k): int(v) for k, v in sub[label_col].value_counts().items()}
        summary.append(
            {
                "client_id": f"client_{cid}",
                "num_examples": int(len(sub)),
                "class_counts": counts,
            }
        )
    return summary
