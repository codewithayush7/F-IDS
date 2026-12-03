# F-IDS Repository Audit & Experimental Readiness Report

**Audit Date:** 2026-12-03  
**Scope:** Read-only repository audit (no application source code, datasets, or configurations modified).  
**Target Artifact:** `research/reports/repository_audit.md`

---

## 1. Executive Summary

The F-IDS repository contains a production-oriented **Node.js/TypeScript backend** (`backend/`, Milestones 1.0–4.0 complete) and a **Python/FastAPI ML & AI service** (`ml-service/`) built around a 5-class HTTP/web attack taxonomy (`Normal`, `SQL Injection`, `XSS`, `Brute Force`, `Other/Anomaly`).

However, from a **machine learning research and reproducibility standpoint**, the repository is **not yet ready to produce valid, publishable federated-learning benchmarks**:

1. **No genuine datasets exist in the repository.** Only a small synthetic HTTP template generator (`ml-service/ml/dataset/synthetic.py`) is present.
2. **Flower (`flwr`) is not installed or implemented.** Federated learning currently consists of a custom in-memory Python/NumPy prototype (`ml-service/federated/`) restricted to `LogisticRegression`.
3. **The current multi-round federated simulation (`SimulatedClient` + `FederatedCoordinator`) has critical algorithmic and evaluation defects** that invalidate multi-round FedAvg convergence claims:
   - `SimulatedClient.fit()` trains a fresh `LogisticRegression` first and then *overwrites* its fitted weights with `base_parameters` (`ml-service/federated/clients/simulated_client.py`).
   - `FederatedCoordinator.run_simulation()` evaluates the aggregated model using a scaler (`StandardScaler` + `SimpleImputer`) fitted on pooled centralized training data, while clients fit separate local scalers (`ml-service/federated/rounds/coordinator.py`).
   - Missing classes in Non-IID client shards cause `LogisticRegression.coef_` shape mismatches (`(k_classes, 12)` vs. `(5, 12)`) or silent class-row misalignment.
4. **Several FastAPI adapters (`ml-service/api/adapters.py`) return hardcoded placeholder metrics or train on synthetic data**, rather than real persisted datasets or tracked experiment artifacts.
5. **Frontend (`frontend/`), Edge IDS Client (`ids-client/`), Docker orchestration (`docker-compose.yml`), and backend ML/Alert/Model integration modules remain empty scaffolds.**

---

## 2. Repository Structure Overview

| Top-Level Directory / File | Status | Purpose & Observed Contents |
| :--- | :--- | :--- |
| `backend/` | **Implemented (M1.0–M4.0)** | Node.js + TypeScript + Express modular monolith; MongoDB + Mongoose; Redis + BullMQ; Jest + Supertest. |
| `backend/src/modules/alert/`, `model/` | **0-byte Scaffolds** | Planned alert processing and model orchestration modules (10 files, 0 bytes each). |
| `backend/src/services/` | **Partial** | `ca.service.ts` and `socket.service.ts` implemented; `ml.service.ts`, `metrics.service.ts`, `redis.service.ts` are 0-byte scaffolds. |
| `ml-service/` | **Implemented (Prototype/Service)** | Python 3.12 (`uv`) FastAPI service with `ml/`, `federated/`, `ai/`, `api/`, `shared/`, `tests/`. No `.venv` present locally yet. |
| `frontend/` | **Empty Scaffold** | Contains only `.gitkeep` (0 bytes). Planned React dashboard is not implemented. |
| `ids-client/` | **Empty Scaffold** | Contains only `.gitkeep` (0 bytes). Planned local edge IDS agent is not implemented. |
| `docker/` & `docker-compose.yml` | **Empty Scaffolds** | `docker/.gitkeep` and `docker-compose.yml` are 0 bytes. Only `ml-service/Dockerfile` exists. |
| `research/` | **Empty Skeleton** | Pre-created directories (`configs/`, `datasets/`, `experiments/`, `figures/`, `reports/`, `results/`, `src/`) and 0-byte `README.md`. |
| `docs/` | **Populated** | Architecture docs, API contracts, requirement PDFs (`Q1-Q75`), preflight docs, and ML Phase-6 audit/test reports. |

---

## 3. Audit of Existing ML, FL, Feature, and AI Components

### 3.1 Python Runtime & Dependencies (`ml-service/pyproject.toml`, `ml-service/uv.lock`)
- **Python constraint:** `>=3.12,<3.13` (`uv.lock` specifies `==3.12.*`).
- **Core locked ML/API libraries:**
  - `fastapi==0.141.1`, `uvicorn==0.52.4`, `pydantic==2.13.4`, `pydantic-settings==2.15.0`
  - `scikit-learn==1.9.0`, `scipy==1.18.1`, `numpy==2.5.2`, `pandas==3.0.5`, `joblib==1.5.3`
  - `boto3==1.43.79`, `redis==8.1.0`, `httpx==0.28.1`
  - Dev: `pytest==9.1.1`, `pytest-asyncio==1.4.0`, `ruff==0.16.4`
- **Absent frameworks:** `flwr` (Flower), `torch` (PyTorch), `tensorflow`, `shap`, and `lime` are **not** listed in `pyproject.toml` or `uv.lock`.

### 3.2 Implemented Feature Extraction & Preprocessing
- **Feature schema (`ml-service/ml/features/schema.py`):** `FEATURE_SCHEMA_VERSION = "1.0.0"`.
- **Feature extractor (`ml-service/ml/features/extractor.py`):** Extracts **12 numeric HTTP request features**:
  1. `url_length`
  2. `query_parameter_count`
  3. `special_character_count` (regex over URL + body + URL-decoded forms)
  4. `sql_keyword_score` (exact word-boundary match count across 14 SQL keywords)
  5. `payload_entropy` (Shannon entropy of `body or url`)
  6. `http_method_code` (`GET:1, POST:2, PUT:3, DELETE:4, PATCH:5, HEAD:6, OPTIONS:7`)
  7. `ip_request_rate` (passed-through numeric metadata, default `0.0`)
  8. `failed_login_count` (passed-through numeric metadata, default `0.0`)
  9. `ua_anomaly` (`1.0` if User-Agent missing or `< 10` chars, else `0.0`)
  10. `body_length`
  11. `has_script_tag` (regex `<script` / `javascript:`)
  12. `has_sql_operator_pattern` (regex for `or/and X=Y` or `union select`)
- **Preprocessing (`ml-service/ml/features/preprocessing.py`):**
  - `Pipeline([("imputer", SimpleImputer(strategy="median")), ("scaler", StandardScaler())])`
  - Inside `ml/training/train.py`, preprocessing is bundled inside the training `Pipeline` and fitted on `X_train` only (no centralized train/test leakage).
- **Important limitation:** There is **no network-flow feature extractor** (e.g., packet counts, byte counts, flow duration, inter-arrival times, TCP flags). Although `backend/src/modules/attack/attack.model.ts` defines optional `flowMetrics` (`flowDurationMs`, `packetCount`, `byteCount`, `packetDropRatio`), `ml-service` does not extract or consume them.

### 3.3 Implemented Models (`ml-service/ml/models/factory.py`)
Only three `scikit-learn` classifiers are implemented:
1. `logistic_regression` — `LogisticRegression(max_iter=1000, class_weight="balanced", random_state=random_seed)` *(baseline; only model wired into `federated/`)*
2. `random_forest` — `RandomForestClassifier(n_estimators=200, class_weight="balanced", random_state=random_seed)` *(centralized only)*
3. `mlp` — `MLPClassifier(hidden_layer_sizes=(64, 32), max_iter=500, random_state=random_seed)` *(centralized only)*

### 3.4 Inference, Training, & Tracking Services
- **Training CLI (`ml-service/ml/training/train.py`):** Functional centralized `train_from_csv()` using stratified 80/20 `train_test_split`, `evaluate_classifier()`, `joblib` model export, `metadata.json`, and `metrics.json`.
- **Evaluation (`ml-service/ml/evaluation/metrics.py`):** Computes `accuracy`, `precision_macro`, `recall_macro`, `f1_macro`, `f1_weighted`, `confusion_matrix`, `per_class` (`classification_report`), and `roc_auc_ovr` (when supported).
- **Explainability stubs (`ml-service/ml/evaluation/explainability.py`):** `explain_with_shap()` and `explain_with_lime()` raise `NotImplementedError`.
- **LLM Explanation (`ml-service/ai/`):** Implemented (`GeminiProvider`, `HuggingFaceProvider`, `OllamaProvider`, `AIProviderManager` fallback, Redis caching, sensitive header/key redaction).
- **FastAPI Adapters (`ml-service/api/adapters.py`) — Placeholder/Mock Behavior:**
  - `PredictionAdapter`: Trains an in-memory `LogisticRegression` on `generate_http_samples(rows_per_class=50, seed=42)` on first call.
  - `TrainingAdapter`: Ignores `req.dataset_id`; generates 30 synthetic rows/class into `/tmp/{job_id}.csv` and trains on that.
  - `ModelsAdapter.get_latest()`: Returns hardcoded `metrics={"accuracy": 1.0, "f1_macro": 1.0}` and `dataset_version="synthetic-v1"`.
  - `DatasetsAdapter`: Returns hardcoded `ds_synthetic_v1` metadata and validates 10-row synthetic data.
  - `ExperimentsAdapter`: `.list()` and `.compare()` return hardcoded placeholder metrics (`0.985` vs `0.979`).
  - Additionally, `ml-service/api/routes/prediction.py` (`/api/v1/predict`) is an unmounted duplicate route; `api/router.py` mounts `intelligence.py` (`/api/v1/predictions`).

---

## 4. Existing Datasets & Supported Attack Labels

### 4.1 Dataset Inventory
- **Genuine/Public Datasets Found:** **None (0 files)**. A repository-wide scan for `.csv`, `.parquet`, `.arff`, `.pcap`, `.zip`, and saved model artifacts (`.joblib`, `.pkl`, `.pt`, `.pth`, `.h5`, `.onnx`) found **zero files**.
- **Synthetic Generator (`ml-service/ml/dataset/synthetic.py`):** Generates deterministic HTTP samples (`generate_http_samples(rows_per_class, seed)`) from a small set of hardcoded URL/body/rate templates. As the module docstring explicitly warns, these examples are strictly for code smoke tests and cannot support accuracy claims.

### 4.2 Supported Attack Labels
Across both backend and ML service, the project enforces a strict **5-class canonical taxonomy**:

| Canonical Label (`ml-service`) | Backend Enum (`backend/.../attack.constants.ts`) | Aliases Accepted in `ml/dataset/labels.py` |
| :--- | :--- | :--- |
| `"Normal"` | `NORMAL` | `normal`, `benign`, `legitimate` |
| `"SQL Injection"` | `SQL_INJECTION` | `sql injection`, `sql_injection`, `sqli` |
| `"XSS"` | `XSS` | `xss`, `cross site scripting`, `cross-site scripting` |
| `"Brute Force"` | `BRUTE_FORCE` | `brute force`, `brute_force`, `login brute force` |
| `"Other/Anomaly"` | `OTHER_ANOMALY` | `anomaly`, `other`, `other/anomaly`, `ddos`, `dos` |

- `normalize_label()` (`ml-service/ml/dataset/labels.py`) raises `ValueError` for any unrecognized label rather than silently discarding or relabeling records.
- `validate_dataframe()` (`ml-service/ml/dataset/validation.py`) drops rows with missing labels and calls global `drop_duplicates()`. Note: for experimental pipelines, raw vs. deduplicated counts must be explicitly logged (and deduplication audited to avoid silent record loss or train/test duplicate leakage).

---

## 5. Deep Audit: Does Current Code Genuinely Support FedAvg and Multiple Clients?

**Short Answer: No — only the weighted-averaging arithmetic (`aggregate_parameters`) is sound; the client training, multi-round state propagation, Non-IID handling, and evaluation pipeline are broken for genuine federated experiments.**

### 5.1 What Works
- **`ml-service/federated/aggregation/fedavg.py` (`aggregate_parameters`):** Correctly computes weighted average $\theta_{\text{global}} = \sum_{k=1}^K \frac{n_k}{N} \theta_k$ over `[coef_, intercept_]`, rejects non-positive `num_examples`, rejects mismatched tensor shapes, and rejects `NaN`/`Inf`.
- **`ml-service/federated/rounds/partitioning.py`:** Implements basic `create_iid_partitions()` and class-shard `create_non_iid_partitions()` (assigns class shards across clients).

### 5.2 Critical Defects Preventing Genuine Federated Learning Experiments

| # | Location | Defect Description | Scientific / Experimental Impact |
| :-: | :--- | :--- | :--- |
| **1** | `federated/clients/simulated_client.py:26-38` | `SimulatedClient.fit()` calls `pipeline.fit(X, y)` first and **afterward** calls `set_parameters(classifier, base_parameters)` (silently swallowing exceptions). | From Round 2 onward, every client **overwrites its locally trained weights with `base_parameters`** and sends `base_parameters` back unchanged. No multi-round federated learning actually occurs. |
| **2** | `federated/clients/simulated_client.py` + `ml/models/factory.py` | Uses `LogisticRegression` (L-BFGS full batch convergence, `warm_start=False`) instead of iterative gradient steps (`SGDClassifier` / PyTorch `SGD` with $E$ local epochs and batch size $B$) initialized from $\theta^{(t)}$. | Naive averaging of independent L-BFGS optima without shared iterative initialization does not implement standard FedAvg (McMahan et al., 2017) and fails to converge across rounds on heterogeneous data. |
| **3** | `federated/rounds/coordinator.py:176-181` | Evaluates the aggregated model by calling `eval_pipeline.fit(extract_frame(train_data), ...)` on **pooled centralized `train_data`** before overwriting `coef_` and `intercept_`. | (a) Leaks centralized training statistics into the evaluation scaler; (b) Evaluates FedAvg weights using a *centralized* `StandardScaler` while clients trained with *separate local* `StandardScaler`s $(\mu_k, \sigma_k)$ — creating feature-space mismatch. |
| **4** | `federated/models/parameters.py` + `coordinator.py` | No alignment of `classes_` across clients; `LogisticRegression` infers `coef_` row count from classes present in local `y_client`. | Under Non-IID skew, if any client lacks 1 of the classes, `coef_` shape differs and `aggregate_parameters` crashes (`ValueError`); if two clients share the same class *count* but *different* class subsets, parameters for different classes are silently averaged together. |
| **5** | `federated/rounds/coordinator.py:125-130` | `run_simulation()` executes `train_test_split` *inside every round* and executes only 1 round per call. | Multi-round callers re-split and re-partition data each round, breaking fixed client identities and risking test-set leakage across rounds. |
| **6** | `federated/rounds/coordinator.py:56-83` | `submit_update()` does not reject duplicate `client_id` submissions within the same round. | A client submitting twice would double-weight its parameters in FedAvg. |
| **7** | `ml-service/pyproject.toml` & `federated/` | Flower (`flwr`) is completely absent; `MLPClassifier` and tree models cannot be serialized/aggregated; no local-only client baseline evaluation exists. | Cannot execute Flower-based multi-client FL (`flwr` simulation or networked clients) or evaluate neural networks (`MLP` / PyTorch) under FedAvg without adding support. |

---

## 6. Gap Analysis: Missing Components for Reproducible Research

To conduct rigorous, leak-free, reproducible ML/FL experiments suitable for a B.Tech research paper:

1. **Genuine Public Datasets + Integrity Manifests:**
   - Currently missing. Need downloaded, checksummed (`SHA-256`), immutable raw datasets in `research/datasets/raw/` paired with dataset-specific adapters that explicitly document every label mapping and record count (zero silent drops).
   - **Important Schema Gap:** `ml-service` only has a 12-feature HTTP payload extractor (`url`, `method`, `body`, `headers`, `ip_request_rate`, `failed_login_count`). Public HTTP datasets (e.g., **CSIC 2010 HTTP**, **ECML/PKDD 2007**, **HTTP SQLi/XSS payload datasets**) match this extractor, whereas standard network-flow IDS benchmarks (**CICIDS2017**, **UNSW-NB15**, **NSL-KDD**) require either a dedicated tabular/flow feature preprocessing path or restricting claims strictly to HTTP/Web-IDS unless flow features are added.
2. **Flower (`flwr`) & Genuine Iterative FedAvg Implementation:**
   - Decide whether experiments use **Flower (`flwr` Simulation Engine)** + **PyTorch (`MLP` / `LogisticRegression` linear head)** or fixed iterative `scikit-learn` (`SGDClassifier` with `partial_fit` / `warm_start`) or both. Standard FedAvg requires iterative local epochs ($E$), mini-batch size ($B$), learning rate ($\eta$), and shared/federated feature normalization statistics (or fit-on-train-client-statistics / federated mean-variance aggregation — never centralized test leakage).
3. **Three-Way Baseline Experimental Harness (in `research/`):**
   - **Centralized Baseline:** Model trained on pooled $D_{\text{train}}$ (upper-bound utility reference).
   - **Local-Only Baselines:** $K$ isolated models trained solely on each client's local $D_{\text{train}, k}$, evaluated both on global $D_{\text{test}}$ and client local test splits (measures data-silo generalization failure).
   - **Federated Learning (FedAvg — IID & Non-IID):** Multi-round ($R$ rounds) global model trained across $K$ clients under IID and Non-IID (e.g., Dirichlet $\alpha \in \{0.1, 0.5, 1.0\}$ and label-skew shard) partitions, evaluated on strictly held-out global $D_{\text{test}}$.
4. **Statistical Rigor & Reproducibility Infrastructure:**
   - Multi-seed execution (e.g., seeds `{42, 123, 456, 789, 1024}`) reporting **mean $\pm$ standard deviation**.
   - Fixed YAML/JSON experiment configs in `research/configs/`, pinned environment manifest, per-round convergence logs (loss, accuracy, macro-F1, AUROC, communication bytes/round, wall-clock training time), confusion matrices, and deterministic plotting scripts outputting into `research/results/` and `research/figures/`.
5. **Measured System Overhead Benchmarks (Optional Secondary Evaluation):**
   - Once backend `services/ml.service.ts` or local ML endpoints are wired, measure end-to-end inference latency/throughput and FedAvg round serialization overhead—clearly separated in the paper from ML classification metrics.

---

## 7. Proposed Experiment Plan (All Under `research/`)

All experimental code, dataset adapters, configs, raw/processed manifests, results, and publication figures will live inside `research/` so that `backend/`, `ml-service/`, and `frontend/` remain completely untouched.

### Phase A — Environment & Dataset Acquisition / Verification
1. Provision an isolated Python environment for `research/` (recording exact `pip freeze` / `uv.lock` versions).
2. Acquire genuine public IDS dataset(s) (see Unresolved Decisions in Section 8 regarding HTTP vs. Flow datasets) into `research/datasets/raw/` with SHA-256 manifests and explicit exploratory audit reports:
   - Exact raw row count, duplicate count, missing-value count, raw class distribution, and lossless/explicit canonical mapping table (no silent dropping).
3. Create deterministic train/validation/test split **once** before any preprocessing or partitioning, preventing any data leakage.

### Phase B — Preprocessing & Partitioning Reproducibility
1. Fit missing-value imputation and feature scaling **exclusively on training data**:
   - Centralized: fitted on global $D_{\text{train}}$.
   - Local-Only: fitted on client $D_{\text{train}, k}$ only.
   - Federated: either federated empirical mean/variance aggregation across clients' training sets (privacy-preserving 1-round stat sync) or per-client local scalers compared explicitly in ablation, **never** using $D_{\text{test}}$.
2. Implement deterministic client partitioners:
   - **IID:** Stratified balanced shards across $K \in \{3, 5, 10\}$ clients.
   - **Non-IID:** Dirichlet label allocation ($\text{Dir}(\alpha)$ with $\alpha \in \{0.1, 0.5\}$) and class-skewed shards, logging exact per-client class histograms.

### Phase C — Experiment Suite
1. **Experiment 1 — Centralized vs. Local-Only vs. Federated (IID) Comparison:**
   - Compare Centralized, mean/distribution of Local-Only clients, and FedAvg across rounds $R=1\dots T$ on held-out $D_{\text{test}}$ using Logistic Regression / Linear (SGD) and MLP models across multiple seeds.
   - Metrics: Accuracy, Macro-Precision, Macro-Recall, Macro-F1, Weighted-F1, Per-Class F1, Confusion Matrix, ROC-AUC (OvR).
2. **Experiment 2 — Impact of Data Heterogeneity (IID vs. Non-IID $\alpha$ Sweep):**
   - Evaluate FedAvg convergence degradation under mild ($\alpha=1.0$), moderate ($\alpha=0.5$), and severe ($\alpha=0.1$) Non-IID skew vs. Local-Only models (testing whether FedAvg recovers rare/unseen classes across isolated nodes).
3. **Experiment 3 — Client Participation & Communication Cost Ablation:**
   - Vary client fraction $C \in \{0.5, 1.0\}$, local epochs $E \in \{1, 5\}$, and client count $K \in \{3, 5, 10\}$; measure accuracy vs. total parameters/bytes communicated and wall-clock time per round.
4. **Experiment 4 — Runtime Micro-Benchmark (Measured System Overhead):**
   - Measure actual feature extraction time, single-event inference latency (p50/p95/p99), and FedAvg round aggregation latency on the machine running the experiment (clearly tagged as local measured benchmark).

### Phase D — Artifact Generation & Verification
- Save structured JSON/CSV experiment outputs per seed & round in `research/results/`.
- Generate publication-grade plots (learning curves, Non-IID heatmaps, confusion matrices, communication-vs-F1 curves) in `research/figures/`.
- Generate summary tables directly from saved JSON artifacts (zero manual transcription).

---

## 8. Summary of What Exists, What to Reuse, What to Build, and Unresolved Decisions

### 8.1 What Already Exists vs. What Is Missing
- **Exists & Working:**
  - `backend/`: Full auth/RBAC, edge node enrollment & Private CA mTLS, heartbeat/watchdog, Socket.IO node commands, attack ingestion, transactional outbox, Redis rate limiting, worker poller.
  - `ml-service/`: 12-feature HTTP extractor, 5-class label normalizer, `sklearn` pipeline (`LogisticRegression`, `RandomForest`, `MLP`), centralized CLI trainer (`train_from_csv`), evaluation metrics calculator, FedAvg weighted array averager, and LLM explanation/summarization module (including Ollama provider).
- **Missing:**
  - Real public cybersecurity datasets.
  - Flower (`flwr`) framework and working iterative multi-round FedAvg client/server implementation (current `SimulatedClient` + `FederatedCoordinator` are buggy).
  - Non-placeholder API model/dataset/experiment persistence in `ml-service/api/adapters.py`.
  - Network-flow feature extractor (if evaluating flow datasets like CICIDS2017/UNSW-NB15).
  - `frontend/`, `ids-client/`, `docker-compose.yml`, and `backend` alert/model/ml-client modules.

### 8.2 What Should Be Reused vs. Developed in `research/`
- **Reuse (Read-Only Import or Exact Replication):**
  - `ml-service/ml/dataset/labels.py` 5-class taxonomy (`CANONICAL_LABELS`) so paper terminology matches backend/ML contracts.
  - `ml-service/ml/features/extractor.py` 12-feature HTTP extractor (for HTTP-based datasets, verifying zero behavior drift).
  - `ml-service/ml/evaluation/metrics.py` metric definitions (`accuracy`, `precision_macro`, `recall_macro`, `f1_macro`, `f1_weighted`, `roc_auc_ovr`, `confusion_matrix`).
- **Develop Inside `research/` (Without Modifying `backend/` or `ml-service/`):**
  - Isolated `research/` virtual environment / dependency lock (including `flwr` and `torch`/`scikit-learn` if approved).
  - Reproducible dataset loaders, SHA-256 manifests, and explicit label-mapping adapters with audit logs.
  - Corrected, leakage-free Centralized, Local-Only, and Federated (Flower `flwr` + FedAvg) experiment runners.
  - Config-driven multi-seed execution, result logging, and figure/table generation scripts.

### 8.3 Unresolved Decisions Requiring Your Approval

1. **Dataset Selection & Domain Scope (HTTP vs. Network Flow vs. Both):**
   - `ml-service` currently targets **HTTP/Web attacks** (`url`, `method`, `body`, `headers`) with 5 classes (`Normal`, `SQL Injection`, `XSS`, `Brute Force`, `Other/Anomaly`).
   - Option A: Evaluate on **HTTP Web Attack datasets** (e.g., **CSIC 2010 HTTP**, **ECML/PKDD 2007**, or **Payload-based SQLi/XSS + HTTP Brute Force**) using the existing 12-feature HTTP extractor + optional TF-IDF/character n-gram ablation.
   - Option B: Evaluate on **Network-Flow IDS datasets** (e.g., **CICIDS2017**, **UNSW-NB15**) with a tabular flow preprocessor in `research/`, mapping flow attack families carefully onto either their native labels or the 5-class taxonomy (noting how `Other/Anomaly` aggregates DDoS/DoS/Scan/Bot).
   - Option C *(Recommended for Paper)*: **Dual-dataset evaluation** — one HTTP/Web dataset matching F-IDS's implemented 12-feature extractor (e.g., CSIC 2010 / Web-attack dataset) AND one standard benchmark IDS dataset (e.g., CICIDS2017 or UNSW-NB15) to prove generalizability of FedAvg across heterogeneous IDS nodes.
   - **Also confirm:** Are we allowed to download public datasets from official mirrors/Kaggle/HuggingFace onto disk inside `research/datasets/raw/`, or do you already have specific dataset files stored locally elsewhere on your machine?

2. **Federated Learning Framework for Experiments (Flower vs. Custom Python):**
   - The prompt lists **Flower federated learning framework** and **FedAvg aggregation**, while `ml-service` has no `flwr` installed and a buggy custom simulator.
   - Should we install **Flower (`flwr[simulation]`)** + **PyTorch** (and/or scikit-learn `SGDClassifier` under Flower `NumPyClient`) in an isolated `research/` environment (`research/.venv` or `research/pyproject.toml`) so experiments genuinely run on **Flower + FedAvg**, while leaving your teammate's `ml-service/` untouched?

3. **Class Mapping & Scope of "Silently Discarding Classes":**
   - In `CICIDS2017` / `UNSW-NB15`, there are >5 original labels (e.g., `PortScan`, `Bot`, `Infiltration`, `Heartbleed`). Under Rule 6 (*do not silently discard classes*), should rare/extra attack classes be explicitly mapped to `Other/Anomaly` (5-class F-IDS taxonomy, documenting every source->target count) AND/OR also evaluated with full native multi-class labels as an ablation?

4. **Modifying `ml-service/` vs. Keeping All Fixes Strictly in `research/`:**
   - Rule 3 states: *"Never modify or break the existing backend, frontend, or another team member's ML implementation."*
   - Confirm that we should **not** fix the `SimulatedClient.fit()` / `FederatedCoordinator` bugs inside `ml-service/federated/` ourselves, and instead document those findings for your teammate while implementing clean, verified, Flower-based FedAvg runners strictly inside `research/src/`.

5. **Ollama / AI Explanation Benchmarking:**
   - The architecture lists *"Ollama for planned attack explanation"*. Is Ollama running locally or via Ollama Cloud in your environment, and should the paper only describe LLM explanation as architectural/system functionality (since no ground-truth dataset exists for explanation accuracy), or should we run latency/sanitization micro-benchmarks if Ollama is accessible?
