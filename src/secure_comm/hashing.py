"""Cryptographic hashing, HMAC authentication, and file manifest verification."""

from __future__ import annotations

import hashlib
import hmac
import warnings
from pathlib import Path
from typing import Iterable

from .exceptions import LegacyAlgorithmWarning

SHA_256 = "SHA-256"
SHA_512 = "SHA-512"
MD5 = "MD5"

LEGACY_HASH_ALGORITHMS = frozenset({MD5})
SUPPORTED_HASH_ALGORITHMS = frozenset({SHA_256, SHA_512, MD5})

_HASHLIB_NAMES = {
    "SHA-256": "sha256",
    "SHA256": "sha256",
    "SHA-512": "sha512",
    "SHA512": "sha512",
    "MD5": "md5",
}


def _resolve_hashlib_name(algorithm: str) -> str:
    key = algorithm.strip().upper()
    if key not in _HASHLIB_NAMES:
        supported = ", ".join(sorted(SUPPORTED_HASH_ALGORITHMS))
        raise ValueError(f"Unsupported hash algorithm '{algorithm}'. Expected one of: {supported}")
    if key == MD5:
        warnings.warn(
            "MD5 is collision-broken (Wang & Yu, 2005) and must not be used for security; "
            "it is provided only for legacy checksums and comparison. Use SHA-256.",
            LegacyAlgorithmWarning,
            stacklevel=3,
        )
    return _HASHLIB_NAMES[key]


def hash_bytes(data: bytes, algorithm: str = SHA_256) -> bytes:
    """Compute raw digest bytes using the selected hash algorithm."""
    name = _resolve_hashlib_name(algorithm)
    return hashlib.new(name, data).digest()


def hash_hex(data: bytes, algorithm: str = SHA_256) -> str:
    """Compute lowercase hexadecimal digest string."""
    name = _resolve_hashlib_name(algorithm)
    return hashlib.new(name, data).hexdigest()


def hash_file(path: str | Path, algorithm: str = SHA_256, chunk_size: int = 65536) -> str:
    """Stream-hash a file without loading it completely into memory."""
    name = _resolve_hashlib_name(algorithm)
    digest = hashlib.new(name)
    with Path(path).open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def verify_hash(data: bytes, expected_hex: str, algorithm: str = SHA_256) -> bool:
    """Verify data against an expected hex digest in constant time."""
    actual = hash_hex(data, algorithm=algorithm)
    return hmac.compare_digest(actual, expected_hex.strip().lower())


def verify_file(path: str | Path, expected_hex: str, algorithm: str = SHA_256) -> bool:
    """Verify a file's digest against an expected hex digest in constant time."""
    actual = hash_file(path, algorithm=algorithm)
    return hmac.compare_digest(actual, expected_hex.strip().lower())


def compute_hmac(key: bytes, data: bytes, algorithm: str = SHA_256) -> bytes:
    """Compute an HMAC tag over data with the supplied secret key."""
    if not key:
        raise ValueError("HMAC key must be non-empty")
    name = _resolve_hashlib_name(algorithm)
    return hmac.new(key, data, name).digest()


def compute_hmac_hex(key: bytes, data: bytes, algorithm: str = SHA_256) -> str:
    """Compute lowercase hex HMAC tag."""
    return compute_hmac(key, data, algorithm=algorithm).hex()


def verify_hmac(
    key: bytes,
    data: bytes,
    expected_mac: bytes | str,
    algorithm: str = SHA_256,
) -> bool:
    """Verify an HMAC tag (bytes or hex string) in constant time."""
    if not key:
        raise ValueError("HMAC key must be non-empty")
    if isinstance(expected_mac, str):
        try:
            expected_bytes = bytes.fromhex(expected_mac.strip())
        except ValueError:
            return False
    else:
        expected_bytes = bytes(expected_mac)
    actual = compute_hmac(key, data, algorithm=algorithm)
    return hmac.compare_digest(actual, expected_bytes)


def build_file_manifest(
    paths: Iterable[str | Path],
    base_dir: str | Path | None = None,
    algorithm: str = SHA_256,
) -> dict[str, str]:
    """Generate a relative-path -> hex-digest manifest for a set of files."""
    manifest: dict[str, str] = {}
    root = Path(base_dir).resolve() if base_dir is not None else None
    for item in paths:
        p = Path(item).resolve()
        rel = p.relative_to(root).as_posix() if root is not None else p.name
        manifest[rel] = hash_file(p, algorithm=algorithm)
    return manifest


def verify_file_manifest(
    manifest: dict[str, str],
    base_dir: str | Path,
    algorithm: str = SHA_256,
) -> dict[str, bool]:
    """Verify every file listed in a digest manifest; missing files evaluate to False."""
    root = Path(base_dir)
    results: dict[str, bool] = {}
    for rel_path, expected_hex in manifest.items():
        target = root / rel_path
        if not target.is_file():
            results[rel_path] = False
        else:
            results[rel_path] = verify_file(target, expected_hex, algorithm=algorithm)
    return results
