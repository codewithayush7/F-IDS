"""Extract and apply parameters for compatible federated models."""

from collections.abc import Sequence

import numpy as np
from sklearn.linear_model import LogisticRegression, SGDClassifier

from ml.dataset.labels import CANONICAL_LABELS

# Sorted lexicographically to match scikit-learn's internal classes_ ordering
# and evaluation metrics (e.g., roc_auc_score multi_class='ovr').
CANONICAL_CLASS_ORDER: tuple[str, ...] = tuple(sorted(CANONICAL_LABELS))

FederatedClassifier = LogisticRegression | SGDClassifier


def build_federated_classifier(
    random_seed: int = 42,
    alpha: float = 1e-4,
    eta0: float = 0.05,
) -> SGDClassifier:
    """Create the canonical federated linear classifier supporting partial_fit."""
    return SGDClassifier(
        loss="log_loss",
        alpha=alpha,
        learning_rate="constant",
        eta0=eta0,
        random_state=random_seed,
    )


def get_parameters(model: FederatedClassifier) -> list[list[float]]:
    """Export model coefficients and intercepts as flat 2D JSON-friendly arrays.

    Returns ``[coef_flat, intercept]`` so the payload strictly conforms to
    ``list[list[float]]`` while preserving row-major ``(n_classes, n_features)``
    coefficient layout.
    """
    if not hasattr(model, "coef_") or not hasattr(model, "intercept_"):
        raise ValueError("Model must be fitted before exporting parameters")
    return [
        model.coef_.ravel().astype(float).tolist(),
        model.intercept_.astype(float).tolist(),
    ]


def validate_parameters(
    parameters: list[list[float]],
    expected_classes: int | None = None,
    expected_features: int | None = None,
) -> tuple[int, int]:
    """Reject malformed, empty, non-finite, or shape-mismatched parameter arrays."""
    if len(parameters) != 2:
        raise ValueError("Expected coefficient and intercept arrays")

    coefficients = np.asarray(parameters[0], dtype=float)
    intercepts = np.asarray(parameters[1], dtype=float)

    if coefficients.size == 0 or intercepts.size == 0:
        raise ValueError("Parameter arrays cannot be empty")
    if not np.isfinite(coefficients).all():
        raise ValueError("Coefficients contain non-finite values")
    if not np.isfinite(intercepts).all():
        raise ValueError("Intercepts contain non-finite values")

    if intercepts.ndim != 1:
        raise ValueError("Intercept array must be 1-dimensional")

    n_classes = int(intercepts.shape[0])
    if coefficients.ndim == 1:
        if coefficients.size % n_classes != 0:
            raise ValueError(
                f"Flattened coefficient size ({coefficients.size}) is not divisible "
                f"by class count ({n_classes})"
            )
        n_features = int(coefficients.size // n_classes)
    elif coefficients.ndim == 2:
        if coefficients.shape[0] != n_classes:
            raise ValueError(
                f"Coefficient row count ({coefficients.shape[0]}) does not match "
                f"intercept count ({n_classes})"
            )
        n_features = int(coefficients.shape[1])
    else:
        raise ValueError("Coefficient array must be 1-dimensional or 2-dimensional")

    if expected_classes is not None and n_classes != expected_classes:
        raise ValueError(
            f"Expected {expected_classes} classes, got {n_classes}"
        )
    if expected_features is not None and n_features != expected_features:
        raise ValueError(
            f"Expected {expected_features} features, got {n_features}"
        )

    return n_classes, n_features


def set_parameters(
    model: FederatedClassifier,
    parameters: list[list[float]],
    classes: Sequence[str] | None = None,
    n_features: int | None = None,
) -> None:
    """Apply aggregated parameter arrays directly to a classifier."""
    expected_classes = len(classes) if classes is not None else None
    n_classes, resolved_features = validate_parameters(
        parameters,
        expected_classes=expected_classes,
        expected_features=n_features,
    )

    intercepts = np.asarray(parameters[1], dtype=float)
    coefficients = np.asarray(parameters[0], dtype=float)
    if coefficients.ndim == 1:
        coefficients = coefficients.reshape(n_classes, resolved_features)

    model.coef_ = coefficients.copy()
    model.intercept_ = intercepts.copy()
    model.n_features_in_ = resolved_features

    if classes is not None:
        model.classes_ = np.asarray(tuple(classes), dtype=object)
    elif not hasattr(model, "classes_") and n_classes == len(CANONICAL_CLASS_ORDER):
        model.classes_ = np.asarray(CANONICAL_CLASS_ORDER, dtype=object)

    if isinstance(model, SGDClassifier):
        model.t_ = 1.0
