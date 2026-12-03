"""Cryptographic hashing utilities for immutable dataset manifests."""

from __future__ import annotations

import hashlib
from pathlib import Path


def compute_digest(path: str | Path, algorithm: str = "sha256", chunk_size: int = 1024 * 1024) -> str:
    """Compute a hex cryptographic digest for a file without loading it all into RAM."""
    hasher = hashlib.new(algorithm)
    file_path = Path(path)
    with file_path.open("rb") as handle:
        while chunk := handle.read(chunk_size):
            hasher.update(chunk)
    return hasher.hexdigest()


def sha256_file(path: str | Path) -> str:
    """Return SHA-256 hex digest of a file."""
    return compute_digest(path, algorithm="sha256")


def md5_file(path: str | Path) -> str:
    """Return MD5 hex digest of a file (for verifying upstream .md5 manifests)."""
    return compute_digest(path, algorithm="md5")
