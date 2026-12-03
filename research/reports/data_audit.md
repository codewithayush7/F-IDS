# F-IDS Phase 1 Data Audit & Environment Verification Report

**Generated (UTC):** 2026-12-03T11:27:30.371243+00:00
**Scope:** Phase 1 Verification Only — Raw datasets downloaded, checksummed, audited; zero model training executed.

## 1. Research Environment & Hardware Verification

| Property | Verified Value |
| :--- | :--- |
| OS | `Windows-11-10.0.26300-SP0` |
| Python | `3.12.10 (tags/v3.12.10:0cc8128, Apr  8 2025, 12:21:36) [MSC v.1943 64 bit (AMD64)]` (`C:\vscode\projects\F-IDS\research\.venv\Scripts\python.exe`) |
| Logical CPUs | `8` |
| PyTorch Version | `2.14.1+cu126` (CUDA compiled: `12.6`) |
| `torch.cuda.is_available()` | `True` |
| GPU Device | `NVIDIA GeForce RTX 3050 Laptop GPU` (4095.56 MiB VRAM) |
| Flower (`flwr`) Version | `1.45.0` |
| scikit-learn / numpy / pandas | `1.9.1` / `2.2.6` / `3.1.2` |

## 2. Track 1 Audit: CSIC 2010 HTTP Dataset

- **Manifest:** `research/datasets/manifests/csic2010_manifest.json`
- **Official Origin:** Information Security Institute of CSIC (Spanish National Research Council), originally http://www.isi.csic.es/dataset/
- **Total Raw Parsed HTTP Requests:** **97,065**
- **Unique Requests (by normalized `method|url|body|User-Agent` hash):** **34,604**
- **Exact Request Duplicates:** 0
- **Normalized Payload Duplicates:** 62,461
- **Conflicting Labels on Identical Payload Hashes:** 0
- **Overlap (`normalTrafficTraining.txt` vs `normalTrafficTest.txt`):** 626

### 2.1 CSIC 2010 Raw File Provenance & Checksums

| File | Bytes | SHA-256 | Retrieved From | Expected Native Label |
| :--- | ---: | :--- | :--- | :--- |
| `normalTrafficTraining.txt` | 20,148,988 | `d51de812d9201ef2...` | `https://raw.githubusercontent.com/msudol/Web-Application-Attack-Datasets/master/OriginalDataSets/csic_2010/normalTrafficTraining.txt` | `normal` |
| `normalTrafficTest.txt` | 20,151,204 | `f05dfc312d5d14fd...` | `https://raw.githubusercontent.com/msudol/Web-Application-Attack-Datasets/master/OriginalDataSets/csic_2010/normalTrafficTest.txt` | `normal` |
| `anomalousTrafficTest.txt` | 15,734,523 | `12fa4f0d496ceb85...` | `https://raw.githubusercontent.com/msudol/Web-Application-Attack-Datasets/master/OriginalDataSets/csic_2010/anomalousTrafficTest.txt` | `anomalous` |

### 2.2 CSIC 2010 Source-File Breakdown & Label Support

| Source File | Native Label | F-IDS Mapped Class | Raw Count |
| :--- | :--- | :--- | ---: |
| `anomalousTrafficTest.txt` | `anomalous` | `Other/Anomaly` | 25,065 |
| `normalTrafficTest.txt` | `normal` | `Normal` | 36,000 |
| `normalTrafficTraining.txt` | `normal` | `Normal` | 36,000 |

> [!IMPORTANT]
> **CSIC 2010 Label Limitation:** CSIC 2010 provides **binary annotations only** (`normal` vs. `anomalous`). It does **not** label `SQL Injection`, `XSS`, or `Brute Force` per record. Therefore, CSIC 2010 evaluates binary classification (`Normal` vs. `Other/Anomaly`), and cannot support 5-class subtype claims.

### 2.3 Feature Compatibility with `ml-service` 12-Feature Extractor (Decision 5)

| Feature Name (`ml/features/extractor.py`) | Status on CSIC 2010 | Justification |
| :--- | :---: | :--- |
| `url_length` | **Supported** | Directly derivable from HTTP method, URL, headers, and body. |
| `query_parameter_count` | **Supported** | Directly derivable from HTTP method, URL, headers, and body. |
| `special_character_count` | **Supported** | Directly derivable from HTTP method, URL, headers, and body. |
| `sql_keyword_score` | **Supported** | Directly derivable from HTTP method, URL, headers, and body. |
| `payload_entropy` | **Supported** | Directly derivable from HTTP method, URL, headers, and body. |
| `http_method_code` | **Supported** | Directly derivable from HTTP method, URL, headers, and body. |
| `ua_anomaly` | **Supported** | Directly derivable from HTTP method, URL, headers, and body. |
| `body_length` | **Supported** | Directly derivable from HTTP method, URL, headers, and body. |
| `has_script_tag` | **Supported** | Directly derivable from HTTP method, URL, headers, and body. |
| `has_sql_operator_pattern` | **Supported** | Directly derivable from HTTP method, URL, headers, and body. |
| `ip_request_rate` | **UNAVAILABLE (Excluded)** | Not present in standalone CSIC 2010 HTTP packet captures; excluded rather than fabricated as `0.0`. |
| `failed_login_count` | **UNAVAILABLE (Excluded)** | Not present in standalone CSIC 2010 HTTP packet captures; excluded rather than fabricated as `0.0`. |

## 3. Track 2 Audit: CICIDS-2017 (`MachineLearningCSV`)

- **Manifest:** `research/datasets/manifests/cicids2017_manifest.json`
- **Original Authors / Origin:** Canadian Institute for Cybersecurity (CIC), University of New Brunswick (UNB) — https://www.unb.ca/cic/datasets/ids-2017.html
- **Acquisition Source (`unofficial_mirror`):** Unofficial Hugging Face mirror `bencorn/CICIDS2017` (pinned revision `811c007f08d693a8a8b4226c197c138391806ce6`, file `csvs/MachineLearningCSV.zip`)
- **Download URL:** `https://huggingface.co/datasets/bencorn/CICIDS2017/resolve/811c007f08d693a8a8b4226c197c138391806ce6/csvs/MachineLearningCSV.zip`
- **Retrieved (UTC):** `2026-12-03T11:26:34.362062+00:00`
- **Archive SHA-256 Verified:** `True` (Expected: `c3f26274b36c837ccf28ffd2dbf4582941c30b3ee70a635c6e5b2f87c4727928`, Computed: `c3f26274b36c837ccf28ffd2dbf4582941c30b3ee70a635c6e5b2f87c4727928`)
- **Archive Size Verified:** `True` (235,102,953 bytes)
- **CSV Files Extracted:** 8
- **Total Raw Rows:** **2,830,743**
- **Unique `(features, Label)` Rows (hash audit):** **2,499,543**
- **Exact Duplicate Rows:** 331,200
- **Feature Columns:** 78 numeric flow features + 1 `Label` column (`schema_variants_count=1`)
- **Rows with `NaN`:** 1,358 (columns: `{'Flow Bytes/s': 1358}`)
- **Rows with `Infinity`:** 2,867 (columns: `{'Flow Bytes/s': 1509, 'Flow Packets/s': 2867}`)
- **Rows with either `NaN` or `Infinity` (union):** 2,867

### 3.1 CICIDS-2017 Archive & CSV Provenance

| File | Bytes | SHA-256 |
| :--- | ---: | :--- |
| `MachineLearningCSV.zip` | 235,102,953 | `c3f26274b36c837c...` |
| `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` | 77,123,859 | `6ff1580f5f81c0ae...` |
| `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` | 76,906,168 | `ca1824c51bfbb7b3...` |
| `Friday-WorkingHours-Morning.pcap_ISCX.csv` | 58,316,725 | `53a41c24d570ea83...` |
| `Monday-WorkingHours.pcap_ISCX.csv` | 176,927,918 | `852c4beb34eda186...` |
| `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` | 83,102,436 | `6bcda3857c250467...` |
| `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` | 52,023,263 | `d67066211fb1689c...` |
| `Tuesday-WorkingHours.pcap_ISCX.csv` | 135,078,995 | `52b8692ae8c7d2ed...` |
| `Wednesday-workingHours.pcap_ISCX.csv` | 225,166,395 | `893c27dc968bf7a8...` |

### 3.2 CICIDS-2017 Daily CSV Breakdown

| CSV File | Encoding | Rows | NaN Rows | Inf Rows | Dup Cols |
| :--- | :---: | ---: | ---: | ---: | :--- |
| `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` | `utf-8` | 225,745 | 4 | 34 | `[]` |
| `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` | `utf-8` | 286,467 | 15 | 371 | `[]` |
| `Friday-WorkingHours-Morning.pcap_ISCX.csv` | `utf-8` | 191,033 | 28 | 122 | `[]` |
| `Monday-WorkingHours.pcap_ISCX.csv` | `utf-8` | 529,918 | 64 | 437 | `[]` |
| `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` | `utf-8` | 288,602 | 18 | 207 | `[]` |
| `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` | `utf-8` | 170,366 | 20 | 135 | `[]` |
| `Tuesday-WorkingHours.pcap_ISCX.csv` | `utf-8` | 445,909 | 201 | 264 | `[]` |
| `Wednesday-workingHours.pcap_ISCX.csv` | `utf-8` | 692,703 | 1,008 | 1,297 | `[]` |

### 3.3 CICIDS-2017 Native Label Counts & Audited F-IDS Mapping Table

| Native Label (Normalized Whitespace/Encoding) | Raw Count | Share (%) | Mapped F-IDS Class | Included | Justification |
| :--- | ---: | ---: | :--- | :---: | :--- |
| `BENIGN` | 2,273,097 | 80.3004% | `Normal` | Yes | Benign background network flows |
| `DoS Hulk` | 231,073 | 8.1630% | `Other/Anomaly` | Yes | HTTP flood DoS anomaly mapped to Other/Anomaly |
| `PortScan` | 158,930 | 5.6144% | `Other/Anomaly` | Yes | Network reconnaissance/port scan anomaly mapped to Other/Anomaly |
| `DDoS` | 128,027 | 4.5227% | `Other/Anomaly` | Yes | Volumetric distributed denial-of-service anomaly (outside Normal/SQLi/XSS/Brute Force) |
| `DoS GoldenEye` | 10,293 | 0.3636% | `Other/Anomaly` | Yes | HTTP DoS anomaly mapped to Other/Anomaly |
| `FTP-Patator` | 7,938 | 0.2804% | `Brute Force` | Yes | Network credential brute-force attack against FTP (Decision 2; provenance preserved) |
| `SSH-Patator` | 5,897 | 0.2083% | `Brute Force` | Yes | Network credential brute-force attack against SSH (Decision 2; provenance preserved) |
| `DoS slowloris` | 5,796 | 0.2048% | `Other/Anomaly` | Yes | Slow-rate HTTP DoS anomaly mapped to Other/Anomaly |
| `DoS Slowhttptest` | 5,499 | 0.1943% | `Other/Anomaly` | Yes | Slow-rate HTTP DoS anomaly mapped to Other/Anomaly |
| `Bot` | 1,966 | 0.0695% | `Other/Anomaly` | Yes | Botnet C2/infection flow anomaly mapped to Other/Anomaly |
| `Web Attack - Brute Force` | 1,507 | 0.0532% | `Brute Force` | Yes | HTTP/web login brute-force attacks (provenance kept distinct from Patator) |
| `Web Attack - XSS` | 652 | 0.0230% | `XSS` | Yes | Direct semantic match (HTTP cross-site scripting flows) |
| `Infiltration` | 36 | 0.0013% | `Other/Anomaly` | Yes | Network infiltration anomaly mapped to Other/Anomaly |
| `Web Attack - Sql Injection` | 21 | 0.0007% | `SQL Injection` | Yes | Direct semantic match (HTTP SQL injection flows); note extreme scarcity (~21 rows) |
| `Heartbleed` | 11 | 0.0004% | `Other/Anomaly` | Yes | TLS Heartbleed exploit anomaly mapped to Other/Anomaly |

### 3.4 Resulting F-IDS 5-Class Totals on CICIDS-2017 (Raw)

| F-IDS Canonical Class | Raw Count | Share (%) |
| :--- | ---: | ---: |
| `Normal` | 2,273,097 | 80.3004% |
| `Other/Anomaly` | 541,631 | 19.1339% |
| `Brute Force` | 15,342 | 0.5420% |
| `XSS` | 652 | 0.0230% |
| `SQL Injection` | 21 | 0.0007% |

> [!WARNING]
> **Severe Minority-Class & Non-IID Observation:** In CICIDS-2017, `Web Attack - Sql Injection` has very few records (21 raw rows total). Across a 70/10/20 split and 5 Dirichlet Non-IID clients ($\alpha \in \{0.5, 0.1\}$), individual clients may receive 0–3 SQL Injection samples. All records are preserved without silent deletion, and both per-class F1 and Macro-F1 will be reported alongside Native 15-class evaluation.
