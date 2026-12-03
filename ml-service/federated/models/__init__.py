"""Federated model parameter and preprocessing utilities."""

from federated.models.parameters import (
    CANONICAL_CLASS_ORDER,
    build_federated_classifier,
    get_parameters,
    set_parameters,
    validate_parameters,
)
from federated.models.preprocessing import (
    aggregate_scaler_stats,
    build_federated_preprocessor,
    compute_local_scaler_stats,
)

__all__ = [
    "CANONICAL_CLASS_ORDER",
    "aggregate_scaler_stats",
    "build_federated_classifier",
    "build_federated_preprocessor",
    "compute_local_scaler_stats",
    "get_parameters",
    "set_parameters",
    "validate_parameters",
]
