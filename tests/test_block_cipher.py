"""Tests for symmetric block ciphers, chunked file encryption, and threaded workers."""

from __future__ import annotations

import queue
import struct
from pathlib import Path

import pytest
from Crypto.Cipher import AES

from secure_comm import block_cipher
from secure_comm.exceptions import IntegrityError, LegacyAlgorithmWarning


@pytest.mark.parametrize(
    "algorithm",
    [
        block_cipher.AES_128_EAX,
        block_cipher.AES_256_EAX,
        block_cipher.AES_256_GCM,
        block_cipher.DES3_CBC,
        block_cipher.DES_CBC,
    ],
)
@pytest.mark.parametrize(
    "plaintext",
    [
        b"",
        b"A",
        b"Exact-16-byteblk",
        b"CSE461 cryptography suite test payload across multiple blocks 0123456789.",
    ],
)
def test_cipher_roundtrip(algorithm: str, plaintext: bytes) -> None:
    key = block_cipher.generate_key(algorithm)
    packet = block_cipher.encrypt(key, plaintext, algorithm=algorithm)
    assert block_cipher.decrypt(key, packet) == plaintext


@pytest.mark.parametrize(
    "algorithm",
    [block_cipher.AES_128_EAX, block_cipher.AES_256_EAX, block_cipher.AES_256_GCM],
)
def test_aead_nonce_uniqueness_and_tampering(algorithm: str) -> None:
    key = block_cipher.generate_key(algorithm)
    nonces = {
        block_cipher.encrypt(key, b"repeated message", algorithm=algorithm, aad=b"hdr").nonce
        for _ in range(50)
    }
    assert len(nonces) == 50

    packet = block_cipher.encrypt(key, b"authenticated payload", algorithm=algorithm, aad=b"ctx-1")
    assert block_cipher.decrypt(key, packet, aad=b"ctx-1") == b"authenticated payload"

    with pytest.raises(IntegrityError):
        block_cipher.decrypt(key, packet, aad=b"ctx-2")

    flipped_ct = bytearray(packet.ciphertext)
    flipped_ct[0] ^= 0x01
    tampered_ct = block_cipher.CiphertextPacket(
        algorithm=packet.algorithm,
        nonce=packet.nonce,
        ciphertext=bytes(flipped_ct),
        tag=packet.tag,
    )
    with pytest.raises(IntegrityError):
        block_cipher.decrypt(key, tampered_ct, aad=b"ctx-1")

    flipped_tag = bytearray(packet.tag)
    flipped_tag[-1] ^= 0x80
    tampered_tag = block_cipher.CiphertextPacket(
        algorithm=packet.algorithm,
        nonce=packet.nonce,
        ciphertext=packet.ciphertext,
        tag=bytes(flipped_tag),
    )
    with pytest.raises(IntegrityError):
        block_cipher.decrypt(key, tampered_tag, aad=b"ctx-1")


def test_legacy_cbc_rejects_aad() -> None:
    key = block_cipher.generate_key(block_cipher.DES_CBC)
    with pytest.raises(ValueError):
        block_cipher.encrypt(key, b"test", algorithm=block_cipher.DES_CBC, aad=b"aad")


def test_chunked_file_encryption_and_tamper_detection(tmp_path: Path) -> None:
    src = tmp_path / "source.bin"
    enc = tmp_path / "source.enc"
    out = tmp_path / "restored.bin"
    payload = (b"ASU-CSE461-FILE-STREAM-" * 8000) + b"END"
    src.write_bytes(payload)

    key = block_cipher.generate_key(block_cipher.AES_256_GCM)
    written = block_cipher.encrypt_file(src, enc, key, chunk_size=16384)
    assert written == len(payload)

    restored = block_cipher.decrypt_file(enc, out, key)
    assert restored == len(payload)
    assert out.read_bytes() == payload

    # Truncating the last bytes removes EOF chunk authentication and must fail.
    truncated = tmp_path / "truncated.enc"
    truncated.write_bytes(enc.read_bytes()[:-32])
    with pytest.raises(IntegrityError):
        block_cipher.decrypt_file(truncated, tmp_path / "bad.bin", key)
    # No unverified plaintext may be left behind after a failed decryption.
    assert not (tmp_path / "bad.bin").exists()
    assert not list(tmp_path.glob(".bad.bin.*.partial"))


def test_worker_pipeline_with_aad_and_errors() -> None:
    key = block_cipher.generate_key(block_cipher.AES_256_GCM)
    pt_q: queue.Queue = queue.Queue()
    ct_q: queue.Queue = queue.Queue()
    dec_in_q: queue.Queue = queue.Queue()
    dec_out_q: queue.Queue = queue.Queue()
    err_q: queue.Queue = queue.Queue()

    enc_w = block_cipher.EncryptionWorker(pt_q, ct_q, key=key, algorithm=block_cipher.AES_256_GCM)
    dec_w = block_cipher.DecryptionWorker(dec_in_q, dec_out_q, key=key, error_queue=err_q)
    enc_w.start()
    dec_w.start()

    messages = [(f"msg-{i}".encode("utf-8"), f"aad-{i}".encode("utf-8")) for i in range(10)]
    for item in messages:
        pt_q.put(item)
    pt_q.put(None)
    enc_w.join(timeout=3.0)

    for i in range(10):
        pkt = ct_q.get_nowait()
        dec_in_q.put((pkt, f"aad-{i}".encode("utf-8")))

    # Inject one tampered packet with wrong AAD to confirm error queue reporting.
    bad_pkt = block_cipher.encrypt(key, b"forged", algorithm=block_cipher.AES_256_GCM, aad=b"real")
    dec_in_q.put((bad_pkt, b"wrong"))
    dec_in_q.put(None)
    dec_w.join(timeout=3.0)

    recovered = [dec_out_q.get_nowait() for _ in range(10)]
    assert recovered == [m[0] for m in messages]
    assert err_q.qsize() == 1


def test_aes_gcm_and_eax_known_answer_vectors() -> None:
    """Published test vectors: GCM spec (McGrew & Viega) Test Case 14 and EAX paper vectors 1-2."""
    # AES-256-GCM, Test Case 14: zero key, zero 96-bit IV, one zero block.
    pkt = block_cipher.CiphertextPacket(
        algorithm=block_cipher.AES_256_GCM,
        nonce=bytes(12),
        ciphertext=bytes.fromhex("cea7403d4d606b6e074ec5d3baf39d18"),
        tag=bytes.fromhex("d0d1c8a799996bf0265b98b5d48ab919"),
    )
    assert block_cipher.decrypt(bytes(32), pkt) == bytes(16)
    enc = AES.new(bytes(32), AES.MODE_GCM, nonce=bytes(12))
    ct, tag = enc.encrypt_and_digest(bytes(16))
    assert (ct + tag).hex() == "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"

    # AES-128-EAX vectors from Bellare, Rogaway & Wagner (2004).
    vectors = [
        ("233952DEE4D5ED5F9B9C6D6FF80FF478", "62EC67F9C3A4A407FCB2A8C49031A8B3", "6BFB914FD07EAE6B", "",
         "E037830E8389F27B025A2D6527E79D01"),
        ("91945D3F4DCBEE0BF45EF52255F095A4", "BECAF043B0A23D843194BA972C66DEBD", "FA3BFD4806EB53FA", "F7FB",
         "19DD5C4C9331049D0BDAB0277408F67967E5"),
    ]
    for key_hex, nonce_hex, header_hex, msg_hex, cipher_hex in vectors:
        expected = bytes.fromhex(cipher_hex)
        msg = bytes.fromhex(msg_hex)
        pkt = block_cipher.CiphertextPacket(
            algorithm=block_cipher.AES_128_EAX,
            nonce=bytes.fromhex(nonce_hex),
            ciphertext=expected[: len(msg)],
            tag=expected[len(msg) :],
        )
        assert block_cipher.decrypt(bytes.fromhex(key_hex), pkt, aad=bytes.fromhex(header_hex)) == msg


def _split_chunk_frames(blob: bytes, header_len: int) -> tuple[bytes, list[bytes]]:
    frames, pos = [], header_len
    while pos < len(blob):
        (n,) = struct.unpack(">I", blob[pos : pos + 4])
        frames.append(blob[pos : pos + 4 + n])
        pos += 4 + n
    return blob[:header_len], frames


def test_file_chunks_cannot_be_spliced_between_files(tmp_path: Path) -> None:
    """Two files under the same key: grafting a chunk of one onto the other must fail."""
    key = block_cipher.generate_key(block_cipher.AES_256_GCM)
    (tmp_path / "a.txt").write_bytes(b"A" * 16 + b"A-SECRET-TAIL")
    (tmp_path / "b.txt").write_bytes(b"B" * 16 + b"B-PUBLIC-TAIL")
    block_cipher.encrypt_file(tmp_path / "a.txt", tmp_path / "a.enc", key, chunk_size=16)
    block_cipher.encrypt_file(tmp_path / "b.txt", tmp_path / "b.enc", key, chunk_size=16)

    header_len = len(b"SCSF2") + 6 + len(block_cipher.AES_256_GCM) + 16
    _ha, frames_a = _split_chunk_frames((tmp_path / "a.enc").read_bytes(), header_len)
    hb, frames_b = _split_chunk_frames((tmp_path / "b.enc").read_bytes(), header_len)
    (tmp_path / "spliced.enc").write_bytes(hb + frames_b[0] + frames_a[1])
    with pytest.raises(IntegrityError):
        block_cipher.decrypt_file(tmp_path / "spliced.enc", tmp_path / "spliced.out", key)
    assert not (tmp_path / "spliced.out").exists()


def test_legacy_algorithms_emit_warnings() -> None:
    from secure_comm import hashing

    with pytest.warns(LegacyAlgorithmWarning, match="3DES-CBC"):
        block_cipher.encrypt(block_cipher.generate_key(block_cipher.DES3_CBC), b"x", block_cipher.DES3_CBC)
    with pytest.warns(LegacyAlgorithmWarning, match="MD5"):
        hashing.hash_hex(b"abc", hashing.MD5)
