"""Micro-benchmarks for HTTP feature extraction and tabular preprocessing latency."""

from __future__ import annotations

import json
from pathlib import Path
import time
from typing import Any

import numpy as np

from src.data.csic2010_features import extract_csic_http_features
from src.data.csic2010_parser import load_csic2010_raw
from src.data.preprocessing import FittedStandardPreprocessor

RESEARCH_ROOT = Path(__file__).resolve().parents[2]
RAW_DIR = RESEARCH_ROOT / "datasets" / "raw"
BENCH_RESULTS_DIR = RESEARCH_ROOT / "results" / "benchmarks"


def benchmark_csic_feature_extraction(
    *,
    num_trials: int = 2000,
    warmup: int = 100,
    seed: int = 42,
) -> dict[str, Any]:
    """Measure per-request HTTP feature extraction latency on real CSIC 2010 records."""
    df = load_csic2010_raw(RAW_DIR / "csic2010")
    records = df[["method", "url", "body", "user_agent"]].to_dict(orient="records")

    rng = np.random.default_rng(seed)
    indices = rng.integers(0, len(records), size=warmup + num_trials)

    for idx in indices[:warmup]:
        _ = extract_csic_http_features(records[int(idx)])

    latencies_ms: list[float] = []
    t_total_start = time.perf_counter()
    for idx in indices[warmup:]:
        rec = records[int(idx)]
        t0 = time.perf_counter()
        _ = extract_csic_http_features(rec)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
    t_total_s = time.perf_counter() - t_total_start

    arr = np.asarray(latencies_ms, dtype=np.float64)
    return {
        "benchmark": "csic2010_10feature_http_extraction",
        "trials": int(num_trials),
        "median_ms": float(np.percentile(arr, 50)),
        "p95_ms": float(np.percentile(arr, 95)),
        "p99_ms": float(np.percentile(arr, 99)),
        "mean_ms": float(np.mean(arr)),
        "throughput_requests_per_sec": float(num_trials / max(1e-9, t_total_s)),
    }


def benchmark_tabular_preprocessing(
    X_train_sample: np.ndarray,
    X_eval_sample: np.ndarray,
    *,
    single_trials: int = 1000,
    batch_size: int = 1024,
    seed: int = 42,
) -> dict[str, Any]:
    """Measure median/P95/P99 latency of Sanitize + Impute + Scale on CICIDS-2017 flow vectors."""
    prep = FittedStandardPreprocessor.fit(X_train_sample)
    rng = np.random.default_rng(seed)
    indices = rng.integers(0, len(X_eval_sample), size=100 + single_trials)

    for idx in indices[:100]:
        _ = prep.transform(X_eval_sample[int(idx) : int(idx) + 1])

    latencies_ms: list[float] = []
    for idx in indices[100:]:
        row = X_eval_sample[int(idx) : int(idx) + 1]
        t0 = time.perf_counter()
        _ = prep.transform(row)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    arr = np.asarray(latencies_ms, dtype=np.float64)

    batch = X_eval_sample[: min(batch_size, len(X_eval_sample))]
    t0 = time.perf_counter()
    _ = prep.transform(batch)
    batch_s = max(1e-9, time.perf_counter() - t0)

    return {
        "benchmark": "cicids2017_78feature_preprocessing_transform",
        "single_trials": int(single_trials),
        "median_ms": float(np.percentile(arr, 50)),
        "p95_ms": float(np.percentile(arr, 95)),
        "p99_ms": float(np.percentile(arr, 99)),
        "batch_size": int(len(batch)),
        "batch_total_ms": float(batch_s * 1000.0),
        "batch_throughput_samples_per_sec": float(len(batch) / batch_s),
    }


def save_latency_benchmark(results: dict[str, Any], filename: str = "feature_latency_benchmark.json") -> Path:
    BENCH_RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    out = BENCH_RESULTS_DIR / filename
    out.write_text(json.dumps(results, indent=2), encoding="utf-8")
    return out
