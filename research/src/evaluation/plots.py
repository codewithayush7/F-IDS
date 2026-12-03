"""Publication-grade figure generation strictly from saved experiment JSON logs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import seaborn as sns

RESEARCH_ROOT = Path(__file__).resolve().parents[2]
FIGURES_DIR = RESEARCH_ROOT / "figures"


def plot_federated_convergence(
    summary_json: dict[str, Any],
    *,
    output_dir: Path = FIGURES_DIR,
) -> Path:
    """Plot Macro-F1 convergence across rounds (mean +/- std) vs centralized & local baselines."""
    output_dir.mkdir(parents=True, exist_ok=True)
    track = summary_json["track_name"]

    fig, axes = plt.subplots(1, 2, figsize=(12, 4.8))
    palette = {"iid": "#1f77b4", "dirichlet_0.5": "#ff7f0e", "dirichlet_0.1": "#d62728"}
    labels_pretty = {
        "iid": "FedAvg (IID)",
        "dirichlet_0.5": "FedAvg (Non-IID α=0.5)",
        "dirichlet_0.1": "FedAvg (Non-IID α=0.1)",
    }

    for fed_key, fed_data in summary_json["federated"].items():
        curve = fed_data.get("round_convergence", [])
        if not curve:
            continue
        rounds = [pt["round"] for pt in curve]
        acc_mean = np.array([pt["val_accuracy"]["mean"] for pt in curve])
        acc_std = np.array([pt["val_accuracy"]["std"] for pt in curve])
        f1_mean = np.array([pt["val_f1_macro"]["mean"] for pt in curve])
        f1_std = np.array([pt["val_f1_macro"]["std"] for pt in curve])

        color = palette.get(fed_key, None)
        lbl = labels_pretty.get(fed_key, fed_key)

        axes[0].plot(rounds, acc_mean, label=lbl, color=color, linewidth=2.0)
        axes[0].fill_between(rounds, acc_mean - acc_std, acc_mean + acc_std, alpha=0.18, color=color)

        axes[1].plot(rounds, f1_mean, label=lbl, color=color, linewidth=2.0)
        axes[1].fill_between(rounds, f1_mean - f1_std, f1_mean + f1_std, alpha=0.18, color=color)

    # Centralized MLP horizontal reference
    if "torch_mlp" in summary_json["centralized"]:
        c_acc = summary_json["centralized"]["torch_mlp"]["accuracy"]["mean"]
        c_f1 = summary_json["centralized"]["torch_mlp"]["f1_macro"]["mean"]
        axes[0].axhline(c_acc, linestyle="--", color="black", label=f"Centralized MLP ({c_acc:.3f})")
        axes[1].axhline(c_f1, linestyle="--", color="black", label=f"Centralized MLP ({c_f1:.3f})")

    axes[0].set_title(f"{track} — Validation Accuracy vs. Round")
    axes[0].set_xlabel("Communication Round")
    axes[0].set_ylabel("Accuracy")
    axes[0].grid(True, alpha=0.3)
    axes[0].legend(fontsize=8)

    axes[1].set_title(f"{track} — Validation Macro-F1 vs. Round")
    axes[1].set_xlabel("Communication Round")
    axes[1].set_ylabel("Macro-F1")
    axes[1].grid(True, alpha=0.3)
    axes[1].legend(fontsize=8)

    fig.tight_layout()
    out_path = output_dir / f"{track}_convergence.png"
    fig.savefig(out_path, dpi=220)
    plt.close(fig)
    return out_path


def plot_client_distribution_heatmap(
    seed_json: dict[str, Any],
    *,
    output_dir: Path = FIGURES_DIR,
) -> Path:
    """Plot client class-proportion heatmaps across IID and Non-IID regimes."""
    output_dir.mkdir(parents=True, exist_ok=True)
    track = seed_json["track_name"]
    class_names = seed_json["class_names"]
    fed_keys = list(seed_json["federated"].keys())

    fig, axes = plt.subplots(1, len(fed_keys), figsize=(5.2 * len(fed_keys), 4.5))
    if len(fed_keys) == 1:
        axes = [axes]

    for ax, fed_key in zip(axes, fed_keys, strict=True):
        dists = seed_json["federated"][fed_key]["client_distributions"]
        matrix = np.zeros((len(dists), len(class_names)), dtype=np.float64)
        for i, cinfo in enumerate(dists):
            total = max(1, cinfo["num_examples"])
            for j, cname in enumerate(class_names):
                matrix[i, j] = cinfo["class_counts"].get(cname, 0) / total

        sns.heatmap(
            matrix,
            ax=ax,
            annot=len(class_names) <= 6,
            fmt=".2f",
            cmap="YlGnBu",
            xticklabels=class_names,
            yticklabels=[d["client_id"] for d in dists],
            vmin=0.0,
            vmax=1.0,
        )
        ax.set_title(f"{fed_key}")
        ax.tick_params(axis="x", rotation=40, labelsize=8)

    fig.suptitle(f"{track} — Per-Client Class Share (Seed {seed_json['seed']})", y=1.02)
    fig.tight_layout()
    out_path = output_dir / f"{track}_client_distributions.png"
    fig.savefig(out_path, dpi=220, bbox_inches="tight")
    plt.close(fig)
    return out_path


def plot_confusion_matrix_normalized(
    cm: list[list[int]],
    class_names: list[str],
    title: str,
    filename: str,
    *,
    output_dir: Path = FIGURES_DIR,
) -> Path:
    """Plot row-normalized confusion matrix with raw counts in annotations when compact."""
    output_dir.mkdir(parents=True, exist_ok=True)
    arr = np.asarray(cm, dtype=np.float64)
    row_sums = arr.sum(axis=1, keepdims=True)
    norm = np.divide(arr, np.where(row_sums > 0, row_sums, 1.0))

    size = max(5.5, 0.55 * len(class_names) + 2.0)
    fig, ax = plt.subplots(figsize=(size, size * 0.85))
    sns.heatmap(
        norm,
        ax=ax,
        cmap="Blues",
        annot=len(class_names) <= 6,
        fmt=".2f",
        xticklabels=class_names,
        yticklabels=class_names,
        vmin=0.0,
        vmax=1.0,
    )
    ax.set_xlabel("Predicted Label")
    ax.set_ylabel("True Label")
    ax.set_title(title)
    ax.tick_params(axis="x", rotation=45, labelsize=8)
    ax.tick_params(axis="y", rotation=0, labelsize=8)
    fig.tight_layout()

    out_path = output_dir / filename
    fig.savefig(out_path, dpi=220)
    plt.close(fig)
    return out_path
