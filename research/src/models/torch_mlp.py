"""PyTorch MLP classifier and deterministic parameter helpers for Flower FedAvg."""

from __future__ import annotations

from collections import OrderedDict
import time
from typing import Sequence

import numpy as np
import torch
from torch import nn
from torch.utils.data import DataLoader, TensorDataset


def resolve_device(prefer_cuda: bool = True) -> torch.device:
    """Resolve PyTorch compute device with automatic CPU fallback."""
    if prefer_cuda and torch.cuda.is_available():
        return torch.device("cuda")
    return torch.device("cpu")


class IDSMLP(nn.Module):
    """Feed-forward tabular MLP with LayerNorm (FedAvg-safe; no BatchNorm buffers)."""

    def __init__(
        self,
        input_dim: int,
        num_classes: int,
        hidden_dims: Sequence[int] = (128, 64),
        dropout: float = 0.1,
    ) -> None:
        super().__init__()
        self.input_dim = int(input_dim)
        self.num_classes = int(num_classes)

        layers: list[nn.Module] = []
        in_features = self.input_dim
        for h in hidden_dims:
            layers.append(nn.Linear(in_features, int(h)))
            layers.append(nn.LayerNorm(int(h)))
            layers.append(nn.ReLU())
            if dropout > 0:
                layers.append(nn.Dropout(p=float(dropout)))
            in_features = int(h)
        layers.append(nn.Linear(in_features, self.num_classes))
        self.net = nn.Sequential(*layers)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.net(x)


def get_model_parameters(model: nn.Module) -> list[np.ndarray]:
    """Export trainable model parameters in deterministic state_dict order."""
    return [
        tensor.detach().cpu().numpy().copy()
        for tensor in model.state_dict().values()
    ]


def get_parameter_keys(model: nn.Module) -> list[str]:
    """Return exact ordered parameter keys for shape/schema verification."""
    return list(model.state_dict().keys())


def set_model_parameters(model: nn.Module, parameters: list[np.ndarray]) -> None:
    """Validate shapes/finiteness and load parameters into a PyTorch model."""
    state_keys = list(model.state_dict().keys())
    if len(parameters) != len(state_keys):
        raise ValueError(
            f"Parameter count mismatch: expected {len(state_keys)}, got {len(parameters)}"
        )

    current_state = model.state_dict()
    new_state: OrderedDict[str, torch.Tensor] = OrderedDict()
    for key, arr in zip(state_keys, parameters, strict=True):
        np_arr = np.asarray(arr, dtype=np.float32)
        expected_shape = tuple(current_state[key].shape)
        if np_arr.shape != expected_shape:
            raise ValueError(
                f"Shape mismatch for parameter '{key}': expected {expected_shape}, got {np_arr.shape}"
            )
        if not np.isfinite(np_arr).all():
            raise ValueError(f"Non-finite values in parameter '{key}'")
        new_state[key] = torch.from_numpy(np_arr.copy()).to(dtype=current_state[key].dtype)

    model.load_state_dict(new_state, strict=True)


def model_payload_size_bytes(parameters: list[np.ndarray]) -> int:
    """Exact raw tensor payload size in bytes across all parameters."""
    return int(sum(np.asarray(p, dtype=np.float32).nbytes for p in parameters))


def compute_class_weights_from_train(
    y_train: np.ndarray,
    num_classes: int,
    max_weight_cap: float | None = 50.0,
) -> np.ndarray:
    """Compute balanced inverse-frequency weights from training labels only.

    A gentle cap (default 50.0) prevents extreme instability when a class has ~10-15 training rows
    out of ~2M rows while still amplifying minority gradient signal.
    """
    counts = np.bincount(y_train.astype(np.int64), minlength=num_classes).astype(np.float64)
    total = float(counts.sum())
    weights = np.ones(num_classes, dtype=np.float32)
    nonzero = counts > 0
    raw = np.zeros(num_classes, dtype=np.float64)
    raw[nonzero] = total / (float(np.sum(nonzero)) * counts[nonzero])
    if max_weight_cap is not None:
        raw = np.minimum(raw, float(max_weight_cap))
    weights[nonzero] = raw[nonzero].astype(np.float32)
    return weights


def train_torch_epochs(
    model: nn.Module,
    X_train: np.ndarray,
    y_train: np.ndarray,
    *,
    epochs: int = 1,
    batch_size: int = 1024,
    lr: float = 1e-3,
    weight_decay: float = 1e-4,
    class_weights: np.ndarray | None = None,
    device: torch.device | None = None,
    seed: int = 42,
) -> dict[str, float]:
    """Run deterministic mini-batch training on X_train/y_train."""
    if device is None:
        device = resolve_device()
    model.to(device)
    model.train()

    X_tensor = torch.from_numpy(np.array(X_train, dtype=np.float32, copy=True))
    y_tensor = torch.from_numpy(np.array(y_train, dtype=np.int64, copy=True))
    dataset = TensorDataset(X_tensor, y_tensor)

    generator = torch.Generator()
    generator.manual_seed(int(seed))
    loader = DataLoader(
        dataset,
        batch_size=min(int(batch_size), max(1, len(dataset))),
        shuffle=True,
        generator=generator,
    )

    weight_tensor = (
        torch.from_numpy(np.array(class_weights, dtype=np.float32, copy=True)).to(device)
        if class_weights is not None
        else None
    )
    criterion = nn.CrossEntropyLoss(weight=weight_tensor)
    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=weight_decay)

    t0 = time.perf_counter()
    total_loss = 0.0
    total_samples = 0

    for _ in range(int(epochs)):
        for xb, yb in loader:
            xb = xb.to(device, non_blocking=False)
            yb = yb.to(device, non_blocking=False)
            optimizer.zero_grad(set_to_none=True)
            logits = model(xb)
            loss = criterion(logits, yb)
            loss.backward()
            optimizer.step()
            bs = int(xb.size(0))
            total_loss += float(loss.item()) * bs
            total_samples += bs

    duration_s = time.perf_counter() - t0
    avg_loss = total_loss / max(1, total_samples)
    return {"train_loss": avg_loss, "train_seconds": duration_s}


@torch.no_grad()
def predict_torch_proba(
    model: nn.Module,
    X: np.ndarray,
    batch_size: int = 4096,
    device: torch.device | None = None,
) -> np.ndarray:
    """Predict class probabilities for numpy array X using mini-batches."""
    if device is None:
        device = resolve_device()
    model.to(device)
    model.eval()

    X_arr = np.asarray(X, dtype=np.float32)
    probs_chunks: list[np.ndarray] = []
    n = len(X_arr)
    for start in range(0, n, int(batch_size)):
        xb = torch.from_numpy(X_arr[start : start + int(batch_size)]).to(device)
        logits = model(xb)
        probs = torch.softmax(logits, dim=1).cpu().numpy()
        probs_chunks.append(probs)

    if not probs_chunks:
        return np.empty((0, model.num_classes), dtype=np.float32)
    return np.vstack(probs_chunks)
