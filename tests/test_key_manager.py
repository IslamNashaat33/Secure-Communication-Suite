"""Tests for KeyVault encryption, integrity MAC, lifecycle rotation/revocation, and envelopes."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from secure_comm import block_cipher, public_key
from secure_comm.exceptions import IntegrityError, KeyManagementError
from secure_comm.key_manager import KeyVault


def test_vault_create_reopen_wrong_passphrase_and_tamper(tmp_path: Path) -> None:
    vpath = tmp_path / "vault.json"
    vault = KeyVault.create(vpath, "correct-horse-battery", scrypt_n=1024)
    meta = vault.generate_symmetric_key("db-key", block_cipher.AES_256_GCM)
    raw_key = vault.get_symmetric_key(meta.key_id)
    vault.lock()

    with pytest.raises(KeyManagementError):
        vault.get_symmetric_key(meta.key_id)

    with pytest.raises(KeyManagementError):
        KeyVault.open(vpath, "wrong-passphrase")

    reopened = KeyVault.open(vpath, "correct-horse-battery")
    assert reopened.get_symmetric_key(meta.key_id) == raw_key
    reopened.lock()

    # Offline tampering with metadata (e.g. extending expiry or altering status) must fail MAC check.
    data = json.loads(vpath.read_text(encoding="utf-8"))
    data["entries"][meta.key_id]["metadata"]["status"] = "revoked"
    vpath.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(KeyManagementError):
        KeyVault.open(vpath, "correct-horse-battery")


def test_key_rotation_revocation_and_peer_import(tmp_path: Path) -> None:
    vault = KeyVault.create(tmp_path / "vault.json", "vault-pass", scrypt_n=1024)
    v1 = vault.generate_symmetric_key("transport", block_cipher.AES_256_GCM)
    k1 = vault.get_symmetric_key(v1.key_id)

    v2 = vault.rotate_key(v1.key_id)
    assert v2.version == 2
    assert v2.predecessor_id == v1.key_id
    assert vault.get_metadata(v1.key_id).status == "rotated"

    with pytest.raises(KeyManagementError):
        vault.get_symmetric_key(v1.key_id)
    assert vault.get_symmetric_key(v1.key_id, allow_rotated=True) == k1
    assert vault.get_symmetric_key(v2.key_id) != k1

    vault.revoke_key(v2.key_id, reason="scheduled retirement")
    with pytest.raises(KeyManagementError):
        vault.get_symmetric_key(v2.key_id, allow_rotated=True)

    ecc_v1 = vault.generate_asymmetric_keypair("signing-id", "ECC-P256")
    ecc_v2 = vault.rotate_key(ecc_v1.key_id)
    assert ecc_v2.version == 2
    assert vault.get_metadata(ecc_v1.key_id).status == "rotated"
    assert vault.get_keypair(ecc_v2.key_id).fingerprint != vault.get_metadata(ecc_v1.key_id).fingerprint

    alice = public_key.generate_ecc_keypair("P-256")
    with pytest.raises(KeyManagementError):
        vault.import_peer_public_key("alice", alice.public_pem, expected_fingerprint="00" * 32)
    peer_meta = vault.import_peer_public_key("alice", alice.public_pem, expected_fingerprint=alice.fingerprint)
    assert vault.get_peer_public_key(peer_meta.key_id) == alice.public_pem
    vault.lock()


def test_signed_key_distribution_envelope(tmp_path: Path) -> None:
    alice_vault = KeyVault.create(tmp_path / "alice.json", "alice-pw", scrypt_n=1024)
    bob_vault = KeyVault.create(tmp_path / "bob.json", "bob-pw", scrypt_n=1024)

    alice_id = alice_vault.generate_asymmetric_keypair("alice-id", "ECC-P256")
    bob_id = bob_vault.generate_asymmetric_keypair("bob-id", "RSA-2048")
    alice_pub = alice_vault.export_public_bundle(alice_id.key_id)["public_pem"].encode("utf-8")
    bob_pub = bob_vault.export_public_bundle(bob_id.key_id)["public_pem"].encode("utf-8")

    session_key = block_cipher.generate_key(block_cipher.AES_256_GCM)
    envelope = alice_vault.create_key_distribution_envelope(
        session_key=session_key,
        sender_signing_key_id=alice_id.key_id,
        recipient_public_pem=bob_pub,
        purpose="file-transfer",
        ttl_seconds=120,
    )

    unwrapped, meta = bob_vault.open_key_distribution_envelope(
        envelope,
        recipient_key_id=bob_id.key_id,
        sender_public_pem=alice_pub,
    )
    assert unwrapped == session_key
    assert meta["purpose"] == "file-transfer"

    # Opening the same envelope a second time is a replay and must be refused,
    # also after the vault is closed and reopened (the replay cache is MAC-protected).
    with pytest.raises(KeyManagementError, match="already been used"):
        bob_vault.open_key_distribution_envelope(
            envelope,
            recipient_key_id=bob_id.key_id,
            sender_public_pem=alice_pub,
        )
    bob_vault.lock()
    bob_vault = KeyVault.open(tmp_path / "bob.json", "bob-pw")
    with pytest.raises(KeyManagementError, match="already been used"):
        bob_vault.open_key_distribution_envelope(
            envelope,
            recipient_key_id=bob_id.key_id,
            sender_public_pem=alice_pub,
        )

    # Expired envelope must be rejected.
    with pytest.raises(KeyManagementError):
        bob_vault.open_key_distribution_envelope(
            envelope,
            recipient_key_id=bob_id.key_id,
            sender_public_pem=alice_pub,
            now=time.time() + 600,
        )

    # Forged purpose without re-signing must fail signature check.
    tampered = json.loads(json.dumps(envelope))
    tampered["metadata"]["purpose"] = "admin-root"
    with pytest.raises(IntegrityError):
        bob_vault.open_key_distribution_envelope(
            tampered,
            recipient_key_id=bob_id.key_id,
            sender_public_pem=alice_pub,
        )

    alice_vault.lock()
    bob_vault.lock()
