"""Tests for SHA-256, SHA-512, MD5, HMAC-SHA256, and file manifest verification."""

from __future__ import annotations

from pathlib import Path

from secure_comm import hashing


def test_known_hash_vectors() -> None:
    # NIST FIPS 180-4 / RFC 1321 test vectors
    assert (
        hashing.hash_hex(b"", hashing.SHA_256)
        == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    assert (
        hashing.hash_hex(b"abc", hashing.SHA_256)
        == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )
    assert (
        hashing.hash_hex(b"abc", hashing.SHA_512)
        == "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    )
    assert hashing.hash_hex(b"abc", hashing.MD5) == "900150983cd24fb0d6963f7d28e17f72"


def test_rfc4231_hmac_sha256_vector() -> None:
    # RFC 4231 Test Case 2
    key = b"Jefe"
    data = b"what do ya want for nothing?"
    expected = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    mac_hex = hashing.compute_hmac_hex(key, data, hashing.SHA_256)
    assert mac_hex == expected
    assert hashing.verify_hmac(key, data, expected, hashing.SHA_256) is True
    assert hashing.verify_hmac(key, b"what do ya want for something?", expected, hashing.SHA_256) is False
    assert hashing.verify_hmac(key, data, "not-hex", hashing.SHA_256) is False


def test_file_manifest_and_tamper_detection(tmp_path: Path) -> None:
    f1 = tmp_path / "alpha.txt"
    f2 = tmp_path / "sub" / "beta.bin"
    f2.parent.mkdir(parents=True)
    f1.write_bytes(b"first file contents")
    f2.write_bytes(b"second binary file contents" * 1000)

    manifest = hashing.build_file_manifest([f1, f2], base_dir=tmp_path)
    results = hashing.verify_file_manifest(manifest, base_dir=tmp_path)
    assert results == {"alpha.txt": True, "sub/beta.bin": True}

    f2.write_bytes(b"tampered contents")
    f1.unlink()
    results_after = hashing.verify_file_manifest(manifest, base_dir=tmp_path)
    assert results_after == {"alpha.txt": False, "sub/beta.bin": False}
