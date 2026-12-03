"""A simulated federated client for local experiments."""

from collections.abc import Sequence

import numpy as np
from sklearn.pipeline import Pipeline

from federated.models.parameters import (
    CANONICAL_CLASS_ORDER,
    build_federated_classifier,
    get_parameters,
    set_parameters,
)
from federated.models.preprocessing import compute_local_scaler_stats
from ml.features.preprocessing import build_preprocessor


class SimulatedClient:
    """Train a local federated classifier on one data partition."""

    def __init__(
        self,
        client_id: str,
        random_seed: int = 42,
        local_epochs: int = 5,
        learning_rate: float = 0.05,
        alpha: float = 1e-4,
        classes: Sequence[str] = CANONICAL_CLASS_ORDER,
    ):
        if local_epochs < 1:
            raise ValueError("local_epochs must be at least 1")
        self.client_id = client_id
        self.random_seed = random_seed
        self.local_epochs = local_epochs
        self.learning_rate = learning_rate
        self.alpha = alpha
        self.classes = tuple(classes)

    def compute_scaler_stats(self, X) -> dict:
        """Compute local feature statistics for federated scaling."""
        return compute_local_scaler_stats(X)

    def fit(
        self,
        X,
        y,
        base_parameters: list[list[float]] | None = None,
        preprocessor: Pipeline | None = None,
        round_index: int = 0,
        use_preprocessing: bool = True,
    ) -> dict:
        """Train a local model starting from base_parameters and return its update."""
        y_arr = np.asarray(y, dtype=object)
        if len(y_arr) == 0:
            raise ValueError(f"Client {self.client_id} received an empty training partition")
        if len(X) != len(y_arr):
            raise ValueError("Feature matrix and target labels must have the same length")

        unknown_labels = set(y_arr.tolist()) - set(self.classes)
        if unknown_labels:
            raise ValueError(f"Unknown labels in client {self.client_id}: {sorted(unknown_labels)}")

        if preprocessor is not None:
            X_scaled = preprocessor.transform(X)
        elif use_preprocessing:
            X_scaled = build_preprocessor().fit_transform(X)
        else:
            X_scaled = np.asarray(X, dtype=float)

        n_features = int(X_scaled.shape[1])
        classifier = build_federated_classifier(
            random_seed=self.random_seed,
            alpha=self.alpha,
            eta0=self.learning_rate,
        )

        # Initialize from global parameters BEFORE local training so local SGD steps
        # update from the global model rather than overwriting local training afterward.
        if base_parameters is not None:
            set_parameters(
                classifier,
                base_parameters,
                classes=self.classes,
                n_features=n_features,
            )

        canonical_classes = np.asarray(self.classes, dtype=object)
        for epoch in range(self.local_epochs):
            rng = np.random.RandomState(self.random_seed + round_index * 100 + epoch)
            perm = rng.permutation(len(y_arr))
            X_epoch = X_scaled[perm]
            y_epoch = y_arr[perm]

            if epoch == 0 and base_parameters is None:
                classifier.partial_fit(X_epoch, y_epoch, classes=canonical_classes)
            else:
                classifier.partial_fit(X_epoch, y_epoch)

        return {
            "client_id": self.client_id,
            "num_examples": len(y_arr),
            "parameters": get_parameters(classifier),
            "classes": list(self.classes),
            "n_features": n_features,
        }
