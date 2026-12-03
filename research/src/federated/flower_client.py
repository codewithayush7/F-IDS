"""Flower NumPyClient for F-IDS PyTorch MLP federated training.

Strict protocol invariants:
- Every client constructs an identical IDSMLP(input_dim, num_classes) matching the global schema.
- At the beginning of every fit() round, incoming global parameters are applied BEFORE local training.
- Only local client training data (X_train_k, y_train_k) is touched during fit().
- Never evaluates or reads global test splits during training rounds.
"""

from __future__ import annotations

from typing import Any, Sequence

import flwr as fl
import numpy as np
import torch

from src.models.torch_mlp import (
    IDSMLP,
    get_model_parameters,
    set_model_parameters,
    train_torch_epochs,
)


class FIDSFlowerClient(fl.client.NumPyClient):
    """Flower NumPyClient executing local mini-batch SGD/AdamW on a private data partition."""

    def __init__(
        self,
        *,
        client_id: str,
        X_train: np.ndarray,
        y_train: np.ndarray,
        input_dim: int,
        num_classes: int,
        hidden_dims: Sequence[int] = (128, 64),
        dropout: float = 0.1,
        local_epochs: int = 1,
        batch_size: int = 1024,
        lr: float = 1e-3,
        weight_decay: float = 1e-4,
        class_weights: np.ndarray | None = None,
        device: torch.device | None = None,
        seed: int = 42,
    ) -> None:
        self.client_id = client_id
        self.X_train = np.asarray(X_train, dtype=np.float32)
        self.y_train = np.asarray(y_train, dtype=np.int64)
        self.input_dim = int(input_dim)
        self.num_classes = int(num_classes)
        self.hidden_dims = tuple(hidden_dims)
        self.dropout = float(dropout)
        self.local_epochs = int(local_epochs)
        self.batch_size = int(batch_size)
        self.lr = float(lr)
        self.weight_decay = float(weight_decay)
        self.class_weights = class_weights
        self.device = device
        self.seed = int(seed)

    def _build_model(self) -> IDSMLP:
        torch.manual_seed(self.seed)
        return IDSMLP(
            input_dim=self.input_dim,
            num_classes=self.num_classes,
            hidden_dims=self.hidden_dims,
            dropout=self.dropout,
        )

    def get_parameters(self, config: dict[str, Any]) -> list[np.ndarray]:
        model = self._build_model()
        return get_model_parameters(model)

    def fit(
        self,
        parameters: list[np.ndarray],
        config: dict[str, Any],
    ) -> tuple[list[np.ndarray], int, dict[str, Any]]:
        model = self._build_model()
        # 1. Initialize strictly from current global parameters before local training
        set_model_parameters(model, parameters)

        round_num = int(config.get("server_round", 1))
        local_epochs = int(config.get("local_epochs", self.local_epochs))

        # 2. Train on local client data partition only
        train_stats = train_torch_epochs(
            model,
            self.X_train,
            self.y_train,
            epochs=local_epochs,
            batch_size=self.batch_size,
            lr=self.lr,
            weight_decay=self.weight_decay,
            class_weights=self.class_weights,
            device=self.device,
            seed=self.seed + round_num * 31,
        )

        updated_params = get_model_parameters(model)
        metrics: dict[str, Any] = {
            "client_id": self.client_id,
            "server_round": round_num,
            "train_loss": float(train_stats["train_loss"]),
            "train_seconds": float(train_stats["train_seconds"]),
        }
        return updated_params, int(len(self.y_train)), metrics

    def evaluate(
        self,
        parameters: list[np.ndarray],
        config: dict[str, Any],
    ) -> tuple[float, int, dict[str, Any]]:
        # Evaluation is centralized on held-out val/test splits at the server only;
        # return a minimal protocol stub if called.
        return 0.0, int(len(self.y_train)), {"client_id": self.client_id}
