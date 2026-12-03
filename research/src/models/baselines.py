"""Scikit-learn baseline classifiers (Majority, Logistic Regression, Random Forest).

Important: Random Forest is strictly a Centralized and Local-Only comparison model;
it is NEVER aggregated via FedAvg.
"""

from __future__ import annotations

from sklearn.dummy import DummyClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression


def create_baseline_model(
    model_name: str,
    seed: int = 42,
    class_weight: str | dict | None = "balanced",
    rf_n_estimators: int = 100,
    rf_max_depth: int | None = 24,
    lr_solver: str = "lbfgs",
    lr_max_iter: int = 500,
    lr_tol: float = 1e-4,
    n_jobs: int = -1,
):
    """Instantiate a reproducible scikit-learn baseline classifier."""
    if model_name == "majority":
        return DummyClassifier(strategy="most_frequent")
    if model_name == "logistic_regression":
        return LogisticRegression(
            solver=lr_solver,
            max_iter=lr_max_iter,
            tol=lr_tol,
            class_weight=class_weight,
            random_state=seed,
        )
    if model_name == "random_forest":
        return RandomForestClassifier(
            n_estimators=rf_n_estimators,
            max_depth=rf_max_depth,
            class_weight=class_weight,
            n_jobs=n_jobs,
            random_state=seed,
        )
    raise ValueError(f"Unsupported baseline model: {model_name!r}")
