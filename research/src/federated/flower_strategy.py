"""Audited Flower FedAvg strategy enforcing security/ML invariants and byte accounting."""

from __future__ import annotations

import time
from typing import Any, Callable

import flwr as fl
from flwr.common import (
    EvaluateRes,
    FitIns,
    FitRes,
    Parameters,
    Scalar,
    ndarrays_to_parameters,
    parameters_to_ndarrays,
)
from flwr.server.client_manager import ClientManager
from flwr.server.client_proxy import ClientProxy
import numpy as np


def serialized_parameters_wire_bytes(parameters: Parameters) -> int:
    """Actual serialized byte size of Flower Parameters wire protobuf payload (tensors list)."""
    return int(sum(len(t) for t in parameters.tensors))


def raw_ndarrays_payload_bytes(ndarrays: list[np.ndarray]) -> int:
    """Theoretical raw float32 tensor byte size of model parameters."""
    return int(sum(np.asarray(a, dtype=np.float32).nbytes for a in ndarrays))


class AuditedFedAvg(fl.server.strategy.FedAvg):
    """Flower FedAvg strategy with duplicate-client rejection, shape/finiteness checks,
    exact communication-byte accounting, and per-round convergence history.
    """

    def __init__(
        self,
        *,
        initial_parameters: Parameters,
        expected_shapes: list[tuple[int, ...]],
        evaluate_fn: Callable[[int, list[np.ndarray], dict[str, Scalar]], tuple[float, dict[str, Scalar]] | None],
        fraction_fit: float = 1.0,
        min_fit_clients: int = 5,
        min_available_clients: int = 5,
        local_epochs: int = 1,
    ) -> None:
        super().__init__(
            fraction_fit=fraction_fit,
            fraction_evaluate=0.0,
            min_fit_clients=min_fit_clients,
            min_evaluate_clients=0,
            min_available_clients=min_available_clients,
            initial_parameters=initial_parameters,
            evaluate_fn=evaluate_fn,
            on_fit_config_fn=lambda server_round: {
                "server_round": server_round,
                "local_epochs": local_epochs,
            },
        )
        self.expected_shapes = list(expected_shapes)
        self.round_logs: list[dict[str, Any]] = []
        self._round_start_times: dict[int, float] = {}
        self._round_download_wire_bytes: dict[int, int] = {}
        self._round_download_payload_bytes: dict[int, int] = {}

    def configure_fit(
        self,
        server_round: int,
        parameters: Parameters,
        client_manager: ClientManager,
    ) -> list[tuple[ClientProxy, FitIns]]:
        self._round_start_times[server_round] = time.perf_counter()
        instructions = super().configure_fit(server_round, parameters, client_manager)
        n_clients = len(instructions)
        wire_per_client = serialized_parameters_wire_bytes(parameters)
        payload_per_client = raw_ndarrays_payload_bytes(parameters_to_ndarrays(parameters))
        self._round_download_wire_bytes[server_round] = wire_per_client * n_clients
        self._round_download_payload_bytes[server_round] = payload_per_client * n_clients
        return instructions

    def aggregate_fit(
        self,
        server_round: int,
        results: list[tuple[ClientProxy, FitRes]],
        failures: list[tuple[ClientProxy, FitRes] | BaseException],
    ) -> tuple[Parameters | None, dict[str, Scalar]]:
        if failures:
            raise RuntimeError(
                f"Federated round {server_round} failed on {len(failures)} clients: {failures}"
            )

        seen_client_ids: set[str] = set()
        upload_wire_bytes = 0
        upload_payload_bytes = 0
        total_examples = 0
        client_losses: list[float] = []
        client_examples: dict[str, int] = {}

        for proxy, fit_res in results:
            logical_cid = str(
                fit_res.metrics.get("client_id")
                or (proxy.cid if proxy is not None else "unknown")
            )
            if logical_cid in seen_client_ids:
                raise ValueError(
                    f"Duplicate client update rejected in round {server_round}: {logical_cid}"
                )
            seen_client_ids.add(logical_cid)

            if fit_res.num_examples <= 0:
                raise ValueError(
                    f"Client {logical_cid} reported non-positive num_examples={fit_res.num_examples}"
                )

            ndarrays = parameters_to_ndarrays(fit_res.parameters)
            shapes = [a.shape for a in ndarrays]
            if shapes != self.expected_shapes:
                raise ValueError(
                    f"Parameter shape mismatch from client {logical_cid} in round {server_round}: "
                    f"expected {self.expected_shapes}, got {shapes}"
                )
            for idx, arr in enumerate(ndarrays):
                if not np.isfinite(arr).all():
                    raise ValueError(
                        f"Non-finite parameter weights from client {logical_cid} at tensor {idx}"
                    )

            upload_wire_bytes += serialized_parameters_wire_bytes(fit_res.parameters)
            upload_payload_bytes += raw_ndarrays_payload_bytes(ndarrays)
            total_examples += int(fit_res.num_examples)
            client_examples[logical_cid] = int(fit_res.num_examples)
            if "train_loss" in fit_res.metrics:
                client_losses.append(float(fit_res.metrics["train_loss"]))

        aggregated_params, metrics = super().aggregate_fit(server_round, results, failures)

        round_duration_s = time.perf_counter() - self._round_start_times.get(
            server_round, time.perf_counter()
        )
        dl_wire = self._round_download_wire_bytes.get(server_round, 0)
        dl_payload = self._round_download_payload_bytes.get(server_round, 0)

        self.round_logs.append(
            {
                "round": int(server_round),
                "clients_aggregated": len(seen_client_ids),
                "total_examples": int(total_examples),
                "client_examples": client_examples,
                "mean_client_train_loss": float(np.mean(client_losses)) if client_losses else None,
                "download_payload_bytes": int(dl_payload),
                "upload_payload_bytes": int(upload_wire_bytes if upload_payload_bytes == 0 else upload_payload_bytes),
                "download_serialized_wire_bytes": int(dl_wire),
                "upload_serialized_wire_bytes": int(upload_wire_bytes),
                "total_payload_bytes": int(dl_payload + upload_payload_bytes),
                "total_serialized_wire_bytes": int(dl_wire + upload_wire_bytes),
                "protocol_framing_overhead_bytes": int((dl_wire + upload_wire_bytes) - (dl_payload + upload_payload_bytes)),
                "round_seconds": float(round_duration_s),
            }
        )
        return aggregated_params, metrics
