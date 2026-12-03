"""Federated round coordination, version validation, and simulation orchestration."""

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Literal
from uuid import uuid4

import pandas as pd
from sklearn.pipeline import Pipeline

from federated.aggregation.fedavg import aggregate_parameters
from federated.clients.simulated_client import SimulatedClient
from federated.models.parameters import (
    CANONICAL_CLASS_ORDER,
    build_federated_classifier,
    set_parameters,
    validate_parameters,
)
from federated.models.preprocessing import (
    aggregate_scaler_stats,
    build_federated_preprocessor,
    compute_local_scaler_stats,
)
from federated.rounds.partitioning import (
    create_iid_partitions,
    create_non_iid_partitions,
)
from ml.dataset.deduplication import deduplicate_exact_rows
from ml.evaluation.metrics import evaluate_classifier
from ml.features.extractor import FEATURE_COLUMNS, extract_frame
from ml.features.preextracted import PreextractedFeatureSelector
from ml.training.splits import split_dataframe

InputMode = Literal["http_raw", "preextracted"]


@dataclass
class FederatedRound:
    """State for one local simulation round."""

    round_id: str = field(default_factory=lambda: str(uuid4()))
    base_model_version: str = "v1"
    status: str = "pending"
    accepted_updates: list[dict] = field(default_factory=list)
    submitted_client_ids: set[str] = field(default_factory=set)


class FederatedCoordinator:
    """Coordinate version-checked client updates and FedAvg aggregation."""

    def __init__(
        self,
        initial_model_version: str = "v1",
        classes: Sequence[str] = CANONICAL_CLASS_ORDER,
        input_mode: InputMode = "http_raw",
    ):
        self.current_model_version = initial_model_version
        self.current_round: FederatedRound | None = None
        self.global_parameters: list[list[float]] | None = None
        self.global_preprocessor: Pipeline | None = None
        self.classes: tuple[str, ...] = tuple(classes)
        self.input_mode: InputMode = input_mode
        self.feature_selector: PreextractedFeatureSelector | None = None
        self.selected_feature_columns: tuple[str, ...] | None = None

    def _extract_features(self, frame: pd.DataFrame) -> pd.DataFrame:
        """Select pre-extracted features or run HTTP extraction depending on input_mode."""
        if self.input_mode == "preextracted":
            if self.feature_selector is None:
                raise RuntimeError(
                    "PreextractedFeatureSelector must be fitted on training data before feature extraction"
                )
            return self.feature_selector.transform(frame)
        return extract_frame(frame)

    def start_round(self) -> FederatedRound:
        """Start a round pinned to the current global model version."""
        if self.current_round and self.current_round.status in {
            "pending",
            "running",
            "aggregating",
        }:
            raise RuntimeError("A federated round is already active")
        self.current_round = FederatedRound(
            base_model_version=self.current_model_version,
            status="running",
        )
        return self.current_round

    def submit_update(
        self,
        client_id: str,
        base_model_version: str,
        parameters: list[list[float]],
        num_examples: int,
        metrics: dict | None = None,
        classes: Sequence[str] | None = None,
    ) -> None:
        """Submit and validate a local client update for the active round."""
        if not self.current_round or self.current_round.status != "running":
            raise RuntimeError("No active running federated round")

        if client_id in self.current_round.submitted_client_ids:
            raise ValueError(
                f"Duplicate update from client {client_id} in round {self.current_round.round_id}"
            )

        if base_model_version != self.current_round.base_model_version:
            raise ValueError(
                f"Stale model update from client {client_id}: "
                f"expected base version '{self.current_round.base_model_version}', "
                f"got '{base_model_version}'"
            )

        if num_examples <= 0:
            raise ValueError("num_examples must be greater than zero")

        if classes is not None and tuple(classes) != self.classes:
            raise ValueError(
                f"Class ordering mismatch from client {client_id}: "
                f"expected {self.classes}, got {tuple(classes)}"
            )

        validate_parameters(
            parameters,
            expected_classes=len(self.classes) if classes is not None else None,
        )

        self.current_round.submitted_client_ids.add(client_id)
        self.current_round.accepted_updates.append({
            "client_id": client_id,
            "parameters": parameters,
            "num_examples": num_examples,
            "metrics": metrics or {},
        })

    def aggregate(self) -> dict:
        """Aggregate all accepted updates using FedAvg."""
        if not self.current_round or not self.current_round.accepted_updates:
            raise RuntimeError("No updates available to aggregate")

        self.current_round.status = "aggregating"

        updates_to_aggregate = [
            (update["parameters"], update["num_examples"])
            for update in self.current_round.accepted_updates
        ]

        aggregated = aggregate_parameters(updates_to_aggregate)
        self.global_parameters = aggregated

        previous_version = self.current_model_version
        new_version = f"{previous_version}-next"
        self.current_model_version = new_version
        self.current_round.status = "completed"

        client_count = len(self.current_round.accepted_updates)

        return {
            "round_id": self.current_round.round_id,
            "clients_aggregated": client_count,
            "previous_model_version": previous_version,
            "new_model_version": new_version,
            "aggregated_parameters": aggregated,
        }

    def fit_global_preprocessor(self, client_datasets: list[pd.DataFrame]) -> Pipeline:
        """Build a federated preprocessor from aggregated client feature statistics."""
        local_stats = [
            compute_local_scaler_stats(self._extract_features(client_df))
            for client_df in client_datasets
            if not client_df.empty
        ]
        global_stats = aggregate_scaler_stats(local_stats)
        feature_names = self.selected_feature_columns or tuple(FEATURE_COLUMNS)
        self.global_preprocessor = build_federated_preprocessor(
            global_stats,
            feature_names=feature_names,
        )
        return self.global_preprocessor

    def evaluate_global_model(
        self,
        test_data: pd.DataFrame,
        label_column: str = "label",
        preprocessor: Pipeline | None = None,
        use_preprocessing: bool = True,
    ) -> dict:
        """Evaluate current global parameters on held-out test data using federated scaling."""
        if self.global_parameters is None:
            raise RuntimeError("No global parameters available to evaluate")

        X_test = self._extract_features(test_data)
        y_test = test_data[label_column]

        classifier = build_federated_classifier()
        set_parameters(
            classifier,
            self.global_parameters,
            classes=self.classes,
            n_features=int(X_test.shape[1]),
        )

        if not use_preprocessing:
            return evaluate_classifier(classifier, X_test.to_numpy(dtype=float), y_test)

        active_preprocessor = preprocessor or self.global_preprocessor
        if active_preprocessor is None:
            raise RuntimeError("No federated preprocessor available for evaluation")

        eval_pipeline = Pipeline([
            ("preprocessor", active_preprocessor),
            ("classifier", classifier),
        ])
        return evaluate_classifier(eval_pipeline, X_test, y_test)

    def run_round(
        self,
        client_datasets: list[pd.DataFrame],
        test_data: pd.DataFrame,
        label_column: str = "label",
        random_seed: int = 42,
        local_epochs: int = 5,
        round_index: int = 0,
        use_preprocessing: bool = True,
    ) -> dict:
        """Execute a single federated round over pre-partitioned client datasets."""
        if use_preprocessing and self.global_preprocessor is None:
            self.fit_global_preprocessor(client_datasets)

        round_info = self.start_round()
        active_clients = 0

        for i, client_df in enumerate(client_datasets):
            if client_df.empty:
                continue

            active_clients += 1
            client_id = f"client_{i + 1}"
            client = SimulatedClient(
                client_id=client_id,
                random_seed=random_seed + i,
                local_epochs=local_epochs,
                classes=self.classes,
            )

            X_client = self._extract_features(client_df)
            y_client = client_df[label_column]

            update = client.fit(
                X_client,
                y_client,
                base_parameters=self.global_parameters,
                preprocessor=self.global_preprocessor if use_preprocessing else None,
                round_index=round_index,
                use_preprocessing=use_preprocessing,
            )

            self.submit_update(
                client_id=client_id,
                base_model_version=round_info.base_model_version,
                parameters=update["parameters"],
                num_examples=update["num_examples"],
                classes=update["classes"],
            )

        aggregation_result = self.aggregate()
        eval_metrics = self.evaluate_global_model(
            test_data,
            label_column=label_column,
            preprocessor=self.global_preprocessor if use_preprocessing else None,
            use_preprocessing=use_preprocessing,
        )

        return {
            "round_id": aggregation_result["round_id"],
            "round_index": round_index + 1,
            "clients_participated": active_clients,
            "previous_model_version": aggregation_result["previous_model_version"],
            "new_model_version": aggregation_result["new_model_version"],
            "test_accuracy": eval_metrics["accuracy"],
            "test_f1_macro": eval_metrics["f1_macro"],
            "metrics": eval_metrics,
        }

    def run_simulation(
        self,
        dataset: pd.DataFrame,
        num_clients: int = 3,
        partition_strategy: Literal["iid", "non_iid"] = "iid",
        label_column: str = "label",
        random_seed: int = 42,
        num_rounds: int = 1,
        local_epochs: int = 5,
        input_mode: InputMode | None = None,
        feature_columns: Sequence[str] | None = None,
        use_preprocessing: bool = True,
        deduplicate: bool = False,
        group_column: str | None = None,
    ) -> dict:
        """Run an end-to-end multi-round simulation with fixed train/test split and partitions."""
        if num_rounds < 1:
            raise ValueError("num_rounds must be at least 1")

        active_mode = input_mode or self.input_mode
        self.input_mode = active_mode

        working_df = dataset
        duplicates_removed = 0
        if deduplicate:
            working_df, duplicates_removed = deduplicate_exact_rows(working_df)

        groups = working_df[group_column] if group_column is not None else None

        # 1. Split global evaluation set vs training set once for the simulation
        train_data, test_data = split_dataframe(
            working_df,
            label_column=label_column,
            test_size=0.2,
            random_seed=random_seed,
            stratify=True,
            groups=groups,
        )

        # 2. Decide feature columns using training data ONLY
        if active_mode == "preextracted":
            exclude_cols = (group_column,) if group_column is not None else ()
            self.feature_selector = PreextractedFeatureSelector(
                feature_columns=feature_columns,
                exclude_columns=exclude_cols,
            ).fit(train_data, label_column=label_column)
            self.selected_feature_columns = self.feature_selector.selected_columns_
        else:
            self.feature_selector = None
            self.selected_feature_columns = tuple(FEATURE_COLUMNS)

        # 3. Partition training data across edge clients once so partitions stay fixed across rounds
        if partition_strategy == "iid":
            client_datasets = create_iid_partitions(
                train_data, num_clients=num_clients, seed=random_seed
            )
        else:
            client_datasets = create_non_iid_partitions(
                train_data,
                num_clients=num_clients,
                label_column=label_column,
                seed=random_seed,
            )

        # 4. Fit federated preprocessing statistics once on training partitions only
        if use_preprocessing:
            self.fit_global_preprocessor(client_datasets)
        else:
            self.global_preprocessor = None

        # 5. Run sequential federated rounds on fixed partitions and frozen test set
        round_history = [
            self.run_round(
                client_datasets=client_datasets,
                test_data=test_data,
                label_column=label_column,
                random_seed=random_seed,
                local_epochs=local_epochs,
                round_index=round_idx,
                use_preprocessing=use_preprocessing,
            )
            for round_idx in range(num_rounds)
        ]

        final_round = round_history[-1]
        return {
            "round_id": final_round["round_id"],
            "strategy": partition_strategy,
            "input_mode": active_mode,
            "num_clients": num_clients,
            "num_rounds": num_rounds,
            "duplicates_removed": duplicates_removed,
            "selected_feature_columns": list(self.selected_feature_columns or ()),
            "previous_model_version": final_round["previous_model_version"],
            "new_model_version": final_round["new_model_version"],
            "test_accuracy": final_round["test_accuracy"],
            "test_f1_macro": final_round["test_f1_macro"],
            "metrics": final_round["metrics"],
            "round_history": round_history,
        }
