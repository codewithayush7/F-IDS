# FL-IDS Dataset Preparation, Feature Paths & Federated Policy

This document defines the data, feature-extraction, splitting, and label-mapping guarantees implemented inside `ml-service`.

---

## 1. Synthetic Dataset Scope (Smoke Test Only)

* `ml/dataset/synthetic.py` (`generate_http_samples`) generates small template-based HTTP request records for **development and pipeline validation only**.
* Because it uses fixed URL templates and disjoint synthetic feature ranges, its `1.0000` accuracy is **not** a research performance result.

---

## 2. Dataset-Specific Input Paths

| Dataset | Input Mode (`input_mode`) | Preparation Adapter | Feature Path |
| :--- | :--- | :--- | :--- |
| **Synthetic** | `"http_raw"` | `generate_http_samples` | `extract_frame()` (12 HTTP features in `FEATURE_COLUMNS`) |
| **CSIC2010** | `"http_raw"` | `ml.dataset.adapters.prepare_csic2010_frame` | `extract_frame()` (maps `URL`, `Method`, `content`/`body`, `User-Agent` into the 12 HTTP features) |
| **CICIDS2017** | `"preextracted"` | `ml.dataset.adapters.prepare_cicids2017_frame` | `ml.features.preextracted.PreextractedFeatureSelector` (bypasses `extract_frame()` completely; passes numeric flow features unchanged to preprocessing/model) |

**Invariant:** CICIDS2017 pre-extracted flow features must never pass through the 12-feature HTTP extractor (`extract_frame()`). CSIC2010 stays on `"http_raw"` provided the dataset fields contain HTTP request attributes (`url`/`URL`, `method`/`Method`, optional `content`/`body` and `User-Agent`).

---

## 3. Training-Only Fitting & Decision Invariant

All data-dependent steps are fitted or decided **strictly on training data** after the train/test split:

1. **Pre-extracted Feature Selection (`PreextractedFeatureSelector.fit`):**
   * Excludes label, group, and non-feature identifier/timestamp columns (`Flow ID`, `Source IP`, `Destination IP`, `Timestamp`, etc.).
   * Drops all-NaN and zero-variance (constant) columns based **only** on `train_data`.
   * Applies the frozen `selected_columns_` list to `test_data` and client partitions via `transform()`.
2. **Preprocessing (`SimpleImputer` + `StandardScaler`):**
   * Centralized training (`ml.training.train.train_from_csv`) fits the pipeline on `X_train` only.
   * Federated simulation (`FederatedCoordinator.fit_global_preprocessor`) aggregates sufficient statistics `(num_examples, counts, sum, sum_sq)` strictly from `train_data` client partitions and shares the frozen preprocessor across clients and test evaluation.
3. **Fixed Splits & Partitions Across FL Rounds:**
   * `FederatedCoordinator.run_simulation(..., num_rounds=N)` performs train/test splitting, feature selection, client partitioning (`iid` or `non_iid`), and federated scaler fitting **once** before Round 1, keeping `test_data` and every client's local partition fixed across all `N` rounds.

---

## 4. Deduplication & Group-Splitting Policy

Before splitting any real public dataset (`ml/dataset/deduplication.py` and `ml/training/splits.py`):

1. **Duplicate Inspection (`inspect_duplicates`):**
   * Inspects exact full-row duplicates, feature-vector duplicates, and conflicting-label feature groups (handling unhashable `dict` columns such as `headers`).
2. **Exact Deduplication (`deduplicate_exact_rows`):**
   * Exact duplicate rows are removed **before** splitting (`deduplicate=True` in `run_simulation`, and automatically inside `validate_dataframe` / `load_csv`) so identical records cannot appear in both train and test.
3. **Near-Duplicate Group Splitting (`compute_feature_group_ids` + `split_dataframe(..., groups=...)`):**
   * When records share near-duplicate signatures (e.g., identical HTTP `(method, url, body)` templates in CSIC2010 or shared flow/session keys in CICIDS2017), assign deterministic `group_id` values via `compute_feature_group_ids()` and pass `group_column="group_id"` to `split_dataframe()` / `run_simulation()`.
   * `split_dataframe()` uses `StratifiedGroupKFold` (or `GroupShuffleSplit` when stratification folds are insufficient) so no group crosses the train/test boundary.

---

## 5. Native Label Mappings to the 5 Canonical Classes

All datasets map into the five canonical `CANONICAL_LABELS` (`ml/dataset/labels.py`):
`Normal`, `SQL Injection`, `XSS`, `Brute Force`, `Other/Anomaly`.

### CICIDS2017 Native Label Mapping (`CICIDS2017_LABEL_MAP`)
*(Whitespace and corrupted/unicode dashes such as `Web Attack \ufffd XSS` or `Web Attack – Sql Injection` are normalized deterministically before lookup.)*

| Native CICIDS2017 Label | Canonical FL-IDS Class |
| :--- | :--- |
| `BENIGN` | `Normal` |
| `FTP-Patator` | `Brute Force` |
| `SSH-Patator` | `Brute Force` |
| `Web Attack - Brute Force` | `Brute Force` |
| `Web Attack - Sql Injection` | `SQL Injection` |
| `Web Attack - XSS` | `XSS` |
| `DoS Hulk` | `Other/Anomaly` |
| `DoS GoldenEye` | `Other/Anomaly` |
| `DoS slowloris` | `Other/Anomaly` |
| `DoS Slowhttptest` | `Other/Anomaly` |
| `DDoS` | `Other/Anomaly` |
| `PortScan` | `Other/Anomaly` |
| `Bot` | `Other/Anomaly` |
| `Infiltration` | `Other/Anomaly` |
| `Heartbleed` | `Other/Anomaly` |

### CSIC2010 Native Label Mapping (`CSIC2010_LABEL_MAP`)

| Native CSIC2010 Label | Canonical FL-IDS Class |
| :--- | :--- |
| `Normal` / `0` | `Normal` |
| `Anomalous` / `1` | `Other/Anomaly` |

*(CSIC2010 natively provides binary `Normal` vs `Anomalous` labels, so only those two canonical classes are populated unless a curated subset supplies finer labels.)*

