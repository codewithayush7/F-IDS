"""Phase 1 Data Audit runner producing research/reports/data_audit.md."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from src.data.cicids2017_loader import audit_cicids2017_csvs
from src.data.csic2010_parser import load_csic2010_raw, summarize_csic2010
from src.utils.logging_utils import collect_runtime_info

RESEARCH_ROOT = Path(__file__).resolve().parents[2]
RAW_DIR = RESEARCH_ROOT / "datasets" / "raw"
MANIFEST_DIR = RESEARCH_ROOT / "datasets" / "manifests"
REPORT_PATH = RESEARCH_ROOT / "reports" / "data_audit.md"


def format_markdown_report(
    runtime: dict[str, Any],
    csic_manifest: dict[str, Any],
    csic_audit: dict[str, Any],
    cicids_manifest: dict[str, Any],
    cicids_audit: dict[str, Any],
) -> str:
    """Render deterministic, fully traceable Markdown data audit report."""
    lines: list[str] = []
    lines.append("# F-IDS Phase 1 Data Audit & Environment Verification Report")
    lines.append("")
    lines.append(f"**Generated (UTC):** {datetime.now(timezone.utc).isoformat()}")
    lines.append("**Scope:** Phase 1 Verification Only — Raw datasets downloaded, checksummed, audited; zero model training executed.")
    lines.append("")

    # 1. Runtime & CUDA Verification
    lines.append("## 1. Research Environment & Hardware Verification")
    lines.append("")
    lines.append("| Property | Verified Value |")
    lines.append("| :--- | :--- |")
    lines.append(f"| OS | `{runtime.get('os')}` |")
    lines.append(f"| Python | `{runtime.get('python_version', '').splitlines()[0]}` (`{runtime.get('python_executable')}`) |")
    lines.append(f"| Logical CPUs | `{runtime.get('cpu_count_logical')}` |")
    lines.append(f"| PyTorch Version | `{runtime.get('torch_version')}` (CUDA compiled: `{runtime.get('cuda_compiled_version')}`) |")
    lines.append(f"| `torch.cuda.is_available()` | `{runtime.get('cuda_available')}` |")
    lines.append(f"| GPU Device | `{runtime.get('gpu_name')}` ({runtime.get('gpu_total_vram_mib')} MiB VRAM) |")
    lines.append(f"| Flower (`flwr`) Version | `{runtime.get('flwr_version')}` |")
    lines.append(f"| scikit-learn / numpy / pandas | `{runtime.get('sklearn_version')}` / `{runtime.get('numpy_version')}` / `{runtime.get('pandas_version')}` |")
    lines.append("")

    # 2. CSIC 2010 Audit
    lines.append("## 2. Track 1 Audit: CSIC 2010 HTTP Dataset")
    lines.append("")
    lines.append(f"- **Manifest:** `research/datasets/manifests/csic2010_manifest.json`")
    lines.append(f"- **Official Origin:** {csic_manifest['official_origin']}")
    lines.append(f"- **Total Raw Parsed HTTP Requests:** **{csic_audit['total_raw_records']:,}**")
    lines.append(f"- **Unique Requests (by normalized `method|url|body|User-Agent` hash):** **{csic_audit['unique_payload_hashes']:,}**")
    lines.append(f"- **Exact Request Duplicates:** {csic_audit['exact_request_duplicates']:,}")
    lines.append(f"- **Normalized Payload Duplicates:** {csic_audit['normalized_payload_duplicates']:,}")
    lines.append(f"- **Conflicting Labels on Identical Payload Hashes:** {csic_audit['conflicting_label_payload_hashes']}")
    lines.append(f"- **Overlap (`normalTrafficTraining.txt` vs `normalTrafficTest.txt`):** {csic_audit['normal_train_vs_normal_test_payload_overlap']:,}")
    lines.append("")

    lines.append("### 2.1 CSIC 2010 Raw File Provenance & Checksums")
    lines.append("")
    lines.append("| File | Bytes | SHA-256 | Retrieved From | Expected Native Label |")
    lines.append("| :--- | ---: | :--- | :--- | :--- |")
    for f in csic_manifest["files"]:
        lines.append(
            f"| `{f['filename']}` | {f['size_bytes']:,} | `{f['sha256'][:16]}...` | `{f['url']}` | `{f['expected_original_label']}` |"
        )
    lines.append("")

    lines.append("### 2.2 CSIC 2010 Source-File Breakdown & Label Support")
    lines.append("")
    lines.append("| Source File | Native Label | F-IDS Mapped Class | Raw Count |")
    lines.append("| :--- | :--- | :--- | ---: |")
    for row in csic_audit["by_source_file"]:
        lines.append(
            f"| `{row['source_file']}` | `{row['native_label']}` | `{row['fids_label']}` | {row['count']:,} |"
        )
    lines.append("")
    lines.append(
        "> [!IMPORTANT]\n"
        "> **CSIC 2010 Label Limitation:** CSIC 2010 provides **binary annotations only** (`normal` vs. `anomalous`). "
        "It does **not** label `SQL Injection`, `XSS`, or `Brute Force` per record. Therefore, CSIC 2010 evaluates "
        "binary classification (`Normal` vs. `Other/Anomaly`), and cannot support 5-class subtype claims."
    )
    lines.append("")

    lines.append("### 2.3 Feature Compatibility with `ml-service` 12-Feature Extractor (Decision 5)")
    lines.append("")
    lines.append("| Feature Name (`ml/features/extractor.py`) | Status on CSIC 2010 | Justification |")
    lines.append("| :--- | :---: | :--- |")
    for feat in csic_audit["supported_features_from_12"]:
        lines.append(f"| `{feat}` | **Supported** | Directly derivable from HTTP method, URL, headers, and body. |")
    for feat in csic_audit["unsupported_features_from_12"]:
        lines.append(
            f"| `{feat}` | **UNAVAILABLE (Excluded)** | Not present in standalone CSIC 2010 HTTP packet captures; excluded rather than fabricated as `0.0`. |"
        )
    lines.append("")

    # 3. CICIDS-2017 Audit
    lines.append("## 3. Track 2 Audit: CICIDS-2017 (`MachineLearningCSV`)")
    lines.append("")
    lines.append(f"- **Manifest:** `research/datasets/manifests/cicids2017_manifest.json`")
    lines.append(f"- **Original Authors / Origin:** {cicids_manifest['official_origin']}")
    lines.append(
        f"- **Acquisition Source (`{cicids_manifest['source_type']}`):** "
        f"Unofficial Hugging Face mirror `{cicids_manifest['mirror_repository']}` "
        f"(pinned revision `{cicids_manifest['mirror_revision']}`, file `{cicids_manifest['mirror_file_path']}`)"
    )
    lines.append(f"- **Download URL:** `{cicids_manifest['download_url']}`")
    lines.append(f"- **Retrieved (UTC):** `{cicids_manifest['retrieved_at_utc']}`")
    lines.append(
        f"- **Archive SHA-256 Verified:** `{cicids_manifest['sha256_verified']}` "
        f"(Expected: `{cicids_manifest['expected_sha256']}`, Computed: `{cicids_manifest['computed_sha256']}`)"
    )
    lines.append(
        f"- **Archive Size Verified:** `{cicids_manifest['size_verified']}` "
        f"({cicids_manifest['computed_size_bytes']:,} bytes)"
    )
    lines.append(f"- **CSV Files Extracted:** {cicids_audit['csv_file_count']}")
    lines.append(f"- **Total Raw Rows:** **{cicids_audit['total_raw_rows']:,}**")
    lines.append(f"- **Unique `(features, Label)` Rows (hash audit):** **{cicids_audit['unique_feature_label_rows_by_hash']:,}**")
    lines.append(f"- **Exact Duplicate Rows:** {cicids_audit['exact_duplicate_rows']:,}")
    lines.append(f"- **Feature Columns:** {cicids_audit['feature_count']} numeric flow features + 1 `Label` column (`schema_variants_count={cicids_audit['schema_variants_count']}`)")
    lines.append(f"- **Rows with `NaN`:** {cicids_audit['total_rows_with_nan']:,} (columns: `{cicids_audit['nan_by_column']}`)")
    lines.append(f"- **Rows with `Infinity`:** {cicids_audit['total_rows_with_inf']:,} (columns: `{cicids_audit['inf_by_column']}`)")
    lines.append(f"- **Rows with either `NaN` or `Infinity` (union):** {cicids_audit.get('total_rows_with_nan_or_inf', 0):,}")
    lines.append("")

    lines.append("### 3.1 CICIDS-2017 Archive & CSV Provenance")
    lines.append("")
    lines.append("| File | Bytes | SHA-256 |")
    lines.append("| :--- | ---: | :--- |")
    for f in cicids_manifest["archive_files"]:
        lines.append(f"| `{f['filename']}` | {f['size_bytes']:,} | `{f['sha256'][:16]}...` |")
    for f in cicids_manifest["extracted_csv_files"]:
        lines.append(f"| `{f['filename']}` | {f['size_bytes']:,} | `{f['sha256'][:16]}...` |")
    lines.append("")

    lines.append("### 3.2 CICIDS-2017 Daily CSV Breakdown")
    lines.append("")
    lines.append("| CSV File | Encoding | Rows | NaN Rows | Inf Rows | Dup Cols |")
    lines.append("| :--- | :---: | ---: | ---: | ---: | :--- |")
    for f in cicids_audit["files"]:
        lines.append(
            f"| `{f['filename']}` | `{f['encoding']}` | {f['rows']:,} | {f['rows_with_nan']:,} | {f['rows_with_inf']:,} | `{f['duplicate_column_names']}` |"
        )
    lines.append("")

    lines.append("### 3.3 CICIDS-2017 Native Label Counts & Audited F-IDS Mapping Table")
    lines.append("")
    lines.append("| Native Label (Normalized Whitespace/Encoding) | Raw Count | Share (%) | Mapped F-IDS Class | Included | Justification |")
    lines.append("| :--- | ---: | ---: | :--- | :---: | :--- |")
    total_cicids = cicids_audit["total_raw_rows"]
    for row in cicids_audit["mapping_table"]:
        pct = (row["raw_count"] / total_cicids) * 100.0 if total_cicids else 0.0
        lines.append(
            f"| `{row['native_label']}` | {row['raw_count']:,} | {pct:.4f}% | `{row['fids_label']}` | {'Yes' if row['included'] else 'No'} | {row['justification']} |"
        )
    lines.append("")

    lines.append("### 3.4 Resulting F-IDS 5-Class Totals on CICIDS-2017 (Raw)")
    lines.append("")
    lines.append("| F-IDS Canonical Class | Raw Count | Share (%) |")
    lines.append("| :--- | ---: | ---: |")
    for lbl, cnt in cicids_audit["fids_class_counts"].items():
        pct = (cnt / total_cicids) * 100.0 if total_cicids else 0.0
        lines.append(f"| `{lbl}` | {cnt:,} | {pct:.4f}% |")
    lines.append("")
    lines.append(
        "> [!WARNING]\n"
        "> **Severe Minority-Class & Non-IID Observation:** In CICIDS-2017, `Web Attack - Sql Injection` has very few records "
        f"({cicids_audit['native_class_counts'].get('Web Attack - Sql Injection', 0)} raw rows total). Across a 70/10/20 split "
        "and 5 Dirichlet Non-IID clients ($\\alpha \\in \\{0.5, 0.1\\}$), individual clients may receive 0–3 SQL Injection samples. "
        "All records are preserved without silent deletion, and both per-class F1 and Macro-F1 will be reported alongside Native 15-class evaluation."
    )
    lines.append("")

    return "\n".join(lines)


def run_audit() -> None:
    runtime = collect_runtime_info()

    csic_manifest_path = MANIFEST_DIR / "csic2010_manifest.json"
    cicids_manifest_path = MANIFEST_DIR / "cicids2017_manifest.json"
    csic_manifest = json.loads(csic_manifest_path.read_text(encoding="utf-8"))
    cicids_manifest = json.loads(cicids_manifest_path.read_text(encoding="utf-8"))

    print("[Audit] Parsing CSIC 2010 HTTP raw files...")
    csic_df = load_csic2010_raw(RAW_DIR / "csic2010")
    csic_audit = summarize_csic2010(csic_df)

    print("[Audit] Auditing CICIDS-2017 CSV files (this may take ~20-40s across 2.8M rows)...")
    cicids_audit, _ = audit_cicids2017_csvs(RAW_DIR / "cicids2017" / "csv")

    # Persist machine-readable schema/audit details beside manifests
    (MANIFEST_DIR / "csic2010_audit.json").write_text(
        json.dumps(csic_audit, indent=2), encoding="utf-8"
    )
    (MANIFEST_DIR / "cicids2017_audit.json").write_text(
        json.dumps(cicids_audit, indent=2), encoding="utf-8"
    )
    (MANIFEST_DIR / "runtime_environment.json").write_text(
        json.dumps(runtime, indent=2), encoding="utf-8"
    )

    report_md = format_markdown_report(
        runtime=runtime,
        csic_manifest=csic_manifest,
        csic_audit=csic_audit,
        cicids_manifest=cicids_manifest,
        cicids_audit=cicids_audit,
    )
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(report_md, encoding="utf-8")
    print(f"[OK] Audit report written to {REPORT_PATH}")


if __name__ == "__main__":
    run_audit()
