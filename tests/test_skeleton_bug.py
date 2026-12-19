"""Regression test proving the Page 2 skeleton bug and verifying the fixed EncryptionWorker."""

from __future__ import annotations

import queue

import pytest
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

from secure_comm import block_cipher


def test_naive_skeleton_cipher_reuse_fails_on_second_message() -> None:
    """Reproduces the specification Page 2 EncryptionWorker bug directly."""
    key = get_random_bytes(16)
    cipher = AES.new(key, AES.MODE_EAX)

    ct1, tag1 = cipher.encrypt_and_digest(b"first message")
    assert len(ct1) == len(b"first message")
    assert len(tag1) == 16

    # Calling encrypt_and_digest again after finalizing the digest fails in PyCryptodome.
    with pytest.raises(TypeError):
        cipher.encrypt_and_digest(b"second message")


def test_fixed_encryption_worker_handles_many_messages_with_unique_nonces() -> None:
    pt_q: queue.Queue = queue.Queue()
    ct_q: queue.Queue = queue.Queue()
    dec_q: queue.Queue = queue.Queue()

    worker = block_cipher.EncryptionWorker(pt_q, ct_q, algorithm=block_cipher.AES_128_EAX)
    dec_worker = block_cipher.DecryptionWorker(ct_q, dec_q, key=worker.key)
    worker.start()

    count = 100
    expected = [f"queued-payload-{i:04d}".encode("utf-8") for i in range(count)]
    for msg in expected:
        pt_q.put(msg)
    pt_q.put(None)
    worker.join(timeout=5.0)
    assert not worker.errors
    assert worker.processed_count == count

    packets = [ct_q.get_nowait() for _ in range(count)]
    assert len({p.nonce for p in packets}) == count

    for pkt in packets:
        ct_q.put(pkt)
    ct_q.put(None)
    dec_worker.start()
    dec_worker.join(timeout=5.0)
    assert not dec_worker.errors

    decrypted = [dec_q.get_nowait() for _ in range(count)]
    assert decrypted == expected
