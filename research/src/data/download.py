"""Download and verify raw CSIC 2010 HTTP and CICIDS-2017 datasets.

Raw archives/files are stored unaltered under research/datasets/raw/ and
documented with cryptographic checksums and provenance metadata under
research/datasets/manifests/.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any
import zipfile

import httpx

from src.utils.hashing import md5_file, sha256_file

RESEARCH_ROOT = Path(__file__).resolve().parents[2]
RAW_DIR = RESEARCH_ROOT / "datasets" / "raw"
MANIFEST_DIR = RESEARCH_ROOT / "datasets" / "manifests"

CSIC_FILES = {
    "normalTrafficTraining.txt": {
        "urls": [
            "https://raw.githubusercontent.com/msudol/Web-Application-Attack-Datasets/master/OriginalDataSets/csic_2010/normalTrafficTraining.txt",
            "https://raw.githubusercontent.com/Kiinitix/HTTP-CSIC-2010/master/normalTrafficTraining.txt",
        ],
        "expected_original_label": "normal",
    },
    "normalTrafficTest.txt": {
        "urls": [
            "https://raw.githubusercontent.com/msudol/Web-Application-Attack-Datasets/master/OriginalDataSets/csic_2010/normalTrafficTest.txt",
            "https://raw.githubusercontent.com/Kiinitix/HTTP-CSIC-2010/master/normalTrafficTest.txt",
        ],
        "expected_original_label": "normal",
    },
    "anomalousTrafficTest.txt": {
        "urls": [
            "https://raw.githubusercontent.com/msudol/Web-Application-Attack-Datasets/master/OriginalDataSets/csic_2010/anomalousTrafficTest.txt",
            "https://raw.githubusercontent.com/Kiinitix/HTTP-CSIC-2010/master/anomalousTrafficTest.txt",
        ],
        "expected_original_label": "anomalous",
    },
}

CICIDS_MIRROR_REPO = "bencorn/CICIDS2017"
CICIDS_MIRROR_REVISION = "811c007f08d693a8a8b4226c197c138391806ce6"
CICIDS_MIRROR_FILEPATH = "csvs/MachineLearningCSV.zip"
CICIDS_EXPECTED_SHA256 = "c3f26274b36c837ccf28ffd2dbf4582941c30b3ee70a635c6e5b2f87c4727928"
CICIDS_EXPECTED_SIZE_BYTES = 235102953
CICIDS_PINNED_URL = (
    f"https://huggingface.co/datasets/{CICIDS_MIRROR_REPO}"
    f"/resolve/{CICIDS_MIRROR_REVISION}/{CICIDS_MIRROR_FILEPATH}"
)


def download_file(urls: list[str], destination: Path, timeout_s: float = 120.0) -> dict[str, Any]:
    """Download a file from the first reachable candidate URL, streaming to disk."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    errors: list[str] = []

    for url in urls:
        tmp_path = destination.with_suffix(destination.suffix + ".part")
        try:
            with httpx.Client(follow_redirects=True, timeout=timeout_s) as client:
                with client.stream("GET", url) as resp:
                    resp.raise_for_status()
                    with tmp_path.open("wb") as out:
                        for chunk in resp.iter_bytes(chunk_size=1024 * 1024):
                            out.write(chunk)
            tmp_path.replace(destination)
            return {
                "url": str(resp.url),
                "requested_url": url,
                "retrieved_at_utc": datetime.now(timezone.utc).isoformat(),
                "filename": destination.name,
                "size_bytes": destination.stat().st_size,
                "sha256": sha256_file(destination),
                "md5": md5_file(destination),
            }
        except Exception as exc:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            errors.append(f"{url} -> {exc}")

    raise RuntimeError(
        f"Failed to download {destination.name} from all candidate URLs:\n"
        + "\n".join(f"  - {e}" for e in errors)
    )


def acquire_csic2010(force: bool = False) -> dict[str, Any]:
    """Acquire CSIC 2010 HTTP raw files and save manifest."""
    target_dir = RAW_DIR / "csic2010"
    target_dir.mkdir(parents=True, exist_ok=True)
    MANIFEST_DIR.mkdir(parents=True, exist_ok=True)

    file_records: list[dict[str, Any]] = []
    for fname, spec in CSIC_FILES.items():
        dest = target_dir / fname
        if dest.is_file() and not force:
            record = {
                "url": "already_present_locally",
                "requested_url": spec["urls"][0],
                "retrieved_at_utc": datetime.now(timezone.utc).isoformat(),
                "filename": dest.name,
                "size_bytes": dest.stat().st_size,
                "sha256": sha256_file(dest),
                "md5": md5_file(dest),
                "expected_original_label": spec["expected_original_label"],
            }
        else:
            print(f"[CSIC2010] Downloading {fname}...")
            record = download_file(spec["urls"], dest, timeout_s=120.0)
            record["expected_original_label"] = spec["expected_original_label"]
        file_records.append(record)

    manifest = {
        "dataset_id": "csic_2010_http",
        "title": "HTTP Dataset CSIC 2010",
        "official_origin": "Information Security Institute of CSIC (Spanish National Research Council), originally http://www.isi.csic.es/dataset/",
        "source_licence": "Public academic research dataset (CSIC; redistribute/cite original CSIC 2010 authors)",
        "native_labels": ["normal", "anomalous"],
        "label_granularity": "Binary only (normal vs anomalous); subtype labels are not annotated per request in raw files",
        "files": file_records,
        "manifest_generated_at_utc": datetime.now(timezone.utc).isoformat(),
    }

    manifest_path = MANIFEST_DIR / "csic2010_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def parse_md5_file(md5_path: Path) -> str:
    """Extract expected hex MD5 digest from an official .md5 checksum file."""
    content = md5_path.read_text(encoding="utf-8", errors="replace").strip()
    if not content:
        raise ValueError(f"Empty MD5 file: {md5_path}")
    token = content.split()[0].strip().lower()
    if len(token) != 32:
        raise ValueError(f"Unexpected MD5 digest format in {md5_path}: {content!r}")
    return token


def acquire_cicids2017(force: bool = False) -> dict[str, Any]:
    """Acquire CICIDS-2017 MachineLearningCSV.zip from pinned HF mirror, verify SHA-256, and extract CSVs."""
    target_dir = RAW_DIR / "cicids2017"
    csv_dir = target_dir / "csv"
    target_dir.mkdir(parents=True, exist_ok=True)
    MANIFEST_DIR.mkdir(parents=True, exist_ok=True)

    zip_path = target_dir / "MachineLearningCSV.zip"

    if zip_path.is_file() and not force:
        zip_record = {
            "url": CICIDS_PINNED_URL,
            "requested_url": CICIDS_PINNED_URL,
            "retrieved_at_utc": datetime.fromtimestamp(
                zip_path.stat().st_mtime, tz=timezone.utc
            ).isoformat(),
            "filename": zip_path.name,
            "size_bytes": zip_path.stat().st_size,
            "sha256": sha256_file(zip_path),
            "md5": md5_file(zip_path),
            "note": "Archive already present locally; checksums recomputed.",
        }
    else:
        print(
            f"[CICIDS2017] Downloading {CICIDS_MIRROR_FILEPATH} "
            f"(235 MB) from unofficial HF mirror {CICIDS_MIRROR_REPO}@{CICIDS_MIRROR_REVISION[:12]}..."
        )
        zip_record = download_file([CICIDS_PINNED_URL], zip_path, timeout_s=600.0)

    actual_sha256 = zip_record["sha256"].lower()
    actual_size = int(zip_record["size_bytes"])
    sha256_ok = actual_sha256 == CICIDS_EXPECTED_SHA256
    size_ok = actual_size == CICIDS_EXPECTED_SIZE_BYTES

    if not sha256_ok or not size_ok:
        raise ValueError(
            "CICIDS-2017 verification failed — stopping before extraction! "
            f"Expected SHA-256={CICIDS_EXPECTED_SHA256} (got {actual_sha256}), "
            f"Expected size={CICIDS_EXPECTED_SIZE_BYTES} bytes (got {actual_size} bytes)."
        )

    # Extract CSVs into a separate directory while preserving the original archive unchanged
    if not csv_dir.exists() or not any(csv_dir.rglob("*.csv")) or force:
        csv_dir.mkdir(parents=True, exist_ok=True)
        print(f"[CICIDS2017] Extracting {zip_path.name} into {csv_dir}...")
        with zipfile.ZipFile(zip_path, "r") as zf:
            zf.extractall(csv_dir)

    extracted_csvs = sorted(csv_dir.rglob("*.csv"))
    csv_records = [
        {
            "relative_path": str(p.relative_to(target_dir)).replace("\\", "/"),
            "filename": p.name,
            "size_bytes": p.stat().st_size,
            "sha256": sha256_file(p),
        }
        for p in extracted_csvs
    ]

    manifest = {
        "dataset_id": "cicids_2017",
        "title": "CICIDS2017 Intrusion Detection Evaluation Dataset (MachineLearningCSV)",
        "official_origin": "Canadian Institute for Cybersecurity (CIC), University of New Brunswick (UNB) — https://www.unb.ca/cic/datasets/ids-2017.html",
        "source_type": "unofficial_mirror",
        "source_mirror_description": (
            "Unofficial Hugging Face mirror of the original CICIDS2017 MachineLearningCSV.zip archive "
            "(used because legacy direct UNB link redirects to datasets index and cicresearch.ca gates downloads behind a registration form)."
        ),
        "mirror_repository": CICIDS_MIRROR_REPO,
        "mirror_revision": CICIDS_MIRROR_REVISION,
        "mirror_file_path": CICIDS_MIRROR_FILEPATH,
        "download_url": CICIDS_PINNED_URL,
        "retrieved_at_utc": zip_record["retrieved_at_utc"],
        "source_licence": "UNB CIC public research dataset license (free for academic/research use with citation)",
        "expected_sha256": CICIDS_EXPECTED_SHA256,
        "computed_sha256": actual_sha256,
        "sha256_verified": sha256_ok,
        "expected_size_bytes": CICIDS_EXPECTED_SIZE_BYTES,
        "computed_size_bytes": actual_size,
        "size_verified": size_ok,
        "archive_files": [zip_record],
        "extracted_directory": str(csv_dir.relative_to(RESEARCH_ROOT)).replace("\\", "/"),
        "extracted_csv_files": csv_records,
        "manifest_generated_at_utc": datetime.now(timezone.utc).isoformat(),
    }

    manifest_path = MANIFEST_DIR / "cicids2017_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description="Acquire and verify F-IDS research datasets")
    parser.add_argument(
        "--dataset",
        choices=["all", "csic2010", "cicids2017"],
        default="all",
        help="Which dataset track to acquire",
    )
    parser.add_argument("--force", action="store_true", help="Re-download existing files")
    args = parser.parse_args()

    if args.dataset in ("all", "csic2010"):
        m1 = acquire_csic2010(force=args.force)
        print(f"[OK] CSIC 2010 manifest generated ({len(m1['files'])} raw files).")

    if args.dataset in ("all", "cicids2017"):
        m2 = acquire_cicids2017(force=args.force)
        print(
            f"[OK] CICIDS-2017 manifest generated "
            f"(SHA-256 verified={m2['sha256_verified']}, size verified={m2['size_verified']}, "
            f"{len(m2['extracted_csv_files'])} CSV files)."
        )


if __name__ == "__main__":
    main()
