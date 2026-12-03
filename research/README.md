# F-IDS Research & Reproducible Experiments

This directory contains an **isolated experimental workspace** for evaluating F-IDS (Privacy-Preserving Federated Learning Intrusion Detection System).
All code, virtual environments, datasets, manifests, logs, models, and reports inside `research/` are completely decoupled from `backend/`, `ml-service/`, `frontend/`, and `ids-client/`.

## Environment Setup

```powershell
# Python 3.12 isolated virtual environment
python -m venv research\.venv
research\.venv\Scripts\python.exe -m pip install --upgrade pip
research\.venv\Scripts\python.exe -m pip install torch --index-url https://download.pytorch.org/whl/cu126
research\.venv\Scripts\python.exe -m pip install -r research\requirements.lock.txt
```

## Phase 1: Dataset Acquisition & Audit

```powershell
# Download & verify raw datasets (CSIC 2010 HTTP + CICIDS-2017)
$env:PYTHONPATH = "c:\vscode\projects\F-IDS\research"
research\.venv\Scripts\python.exe -m src.data.download --dataset all

# Audit schemas, checksums, NaN/Inf, duplicates, feature compatibility, and labels
research\.venv\Scripts\python.exe -m src.data.audit
```

Audit outputs:
- `research/datasets/manifests/*.json`
- `research/reports/data_audit.md`
