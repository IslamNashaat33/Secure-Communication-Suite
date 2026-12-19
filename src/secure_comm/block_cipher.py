"""Symmetric block cipher operations and thread-safe queue encryption workers."""

from __future__ import annotations

import base64
import os
import queue
import struct
import threading
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from Crypto.Cipher import AES, DES, DES3
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

from .exceptions import IntegrityError, LegacyAlgorithmWarning

AES_128_EAX = "AES-128-EAX"
AES_256_EAX = "AES-256-EAX"
AES_256_GCM = "AES-256-GCM"
DES3_CBC = "3DES-CBC"
DES_CBC = "DES-CBC"

AEAD_ALGORITHMS = frozenset({AES_128_EAX, AES_256_EAX, AES_256_GCM})
LEGACY_ALGORITHMS = frozenset({DES3_CBC, DES_CBC})
SUPPORTED_ALGORITHMS = AEAD_ALGORITHMS | LEGACY_ALGORITHMS

_KEY_SIZES = {
    AES_128_EAX: 16,
    AES_256_EAX: 32,
    AES_256_GCM: 32,
    DES3_CBC: 24,
    DES_CBC: 8,
}

_FILE_MAGIC = b"SCSF2"
_FILE_ID_LEN = 16


@dataclass(frozen=True)
class CiphertextPacket:
    """Serialized output of a symmetric encryption operation."""

    algorithm: str
    nonce: bytes
    ciphertext: bytes
    tag: bytes = b""

    def to_dict(self) -> dict[str, str]:
        return {
            "algorithm": self.algorithm,
            "nonce": base64.b64encode(self.nonce).decode("ascii"),
            "ciphertext": base64.b64encode(self.ciphertext).decode("ascii"),
            "tag": base64.b64encode(self.tag).decode("ascii"),
        }

    @classmethod
    def from_dict(cls, data: dict[str, str]) -> CiphertextPacket:
        try:
            return cls(
                algorithm=str(data["algorithm"]),
                nonce=base64.b64decode(data["nonce"], validate=True),
                ciphertext=base64.b64decode(data["ciphertext"], validate=True),
                tag=base64.b64decode(data.get("tag", ""), validate=True),
            )
        except (KeyError, ValueError, TypeError) as exc:
            raise IntegrityError(f"Malformed ciphertext packet: {exc}") from exc


def _validate_algorithm(algorithm: str) -> str:
    if algorithm not in SUPPORTED_ALGORITHMS:
        supported = ", ".join(sorted(SUPPORTED_ALGORITHMS))
        raise ValueError(f"Unsupported cipher '{algorithm}'. Expected one of: {supported}")
    return algorithm


def _validate_key(key: bytes, algorithm: str) -> None:
    expected = _KEY_SIZES[algorithm]
    if not isinstance(key, (bytes, bytearray)) or len(key) != expected:
        raise ValueError(f"{algorithm} requires a {expected}-byte key")


def key_size(algorithm: str) -> int:
    """Return the required key length in bytes for a supported cipher."""
    return _KEY_SIZES[_validate_algorithm(algorithm)]


def generate_key(algorithm: str = AES_256_GCM) -> bytes:
    """Generate a cryptographically random key for the selected block cipher."""
    _validate_algorithm(algorithm)
    size = _KEY_SIZES[algorithm]
    if algorithm == DES3_CBC:
        # Repeat until parity adjustment produces a non-degenerate three-key 3DES key.
        while True:
            try:
                return DES3.adjust_key_parity(get_random_bytes(size))
            except ValueError:
                continue
    return get_random_bytes(size)


def encrypt(
    key: bytes,
    plaintext: bytes,
    algorithm: str = AES_256_GCM,
    aad: bytes = b"",
) -> CiphertextPacket:
    """Encrypt plaintext with a fresh CSPRNG nonce/IV per invocation."""
    _validate_algorithm(algorithm)
    _validate_key(key, algorithm)

    if algorithm in (AES_128_EAX, AES_256_EAX):
        cipher = AES.new(key, AES.MODE_EAX)
        if aad:
            cipher.update(aad)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext)
        return CiphertextPacket(algorithm=algorithm, nonce=cipher.nonce, ciphertext=ciphertext, tag=tag)

    if algorithm == AES_256_GCM:
        # Use a 96-bit nonce per NIST SP 800-38D recommendations.
        nonce = get_random_bytes(12)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        if aad:
            cipher.update(aad)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext)
        return CiphertextPacket(algorithm=algorithm, nonce=nonce, ciphertext=ciphertext, tag=tag)

    if aad:
        raise ValueError(f"{algorithm} is an unauthenticated CBC mode and cannot authenticate AAD")

    warnings.warn(
        f"{algorithm} is a legacy, unauthenticated cipher (64-bit block, Sweet32); "
        "it is provided only as a comparison baseline. Use AES-256-GCM.",
        LegacyAlgorithmWarning,
        stacklevel=2,
    )
    iv = get_random_bytes(8)
    if algorithm == DES3_CBC:
        cipher = DES3.new(key, DES3.MODE_CBC, iv=iv)
        ciphertext = cipher.encrypt(pad(plaintext, DES3.block_size))
        return CiphertextPacket(algorithm=algorithm, nonce=iv, ciphertext=ciphertext, tag=b"")

    cipher = DES.new(key, DES.MODE_CBC, iv=iv)
    ciphertext = cipher.encrypt(pad(plaintext, DES.block_size))
    return CiphertextPacket(algorithm=algorithm, nonce=iv, ciphertext=ciphertext, tag=b"")


def decrypt(
    key: bytes,
    packet: CiphertextPacket,
    aad: bytes = b"",
) -> bytes:
    """Decrypt a CiphertextPacket and verify integrity when using an AEAD mode."""
    algorithm = _validate_algorithm(packet.algorithm)
    _validate_key(key, algorithm)

    try:
        if algorithm in (AES_128_EAX, AES_256_EAX):
            cipher = AES.new(key, AES.MODE_EAX, nonce=packet.nonce)
            if aad:
                cipher.update(aad)
            return cipher.decrypt_and_verify(packet.ciphertext, packet.tag)

        if algorithm == AES_256_GCM:
            cipher = AES.new(key, AES.MODE_GCM, nonce=packet.nonce)
            if aad:
                cipher.update(aad)
            return cipher.decrypt_and_verify(packet.ciphertext, packet.tag)

        if aad:
            raise ValueError(f"{algorithm} cannot authenticate AAD")

        if algorithm == DES3_CBC:
            cipher = DES3.new(key, DES3.MODE_CBC, iv=packet.nonce)
            return unpad(cipher.decrypt(packet.ciphertext), DES3.block_size)

        cipher = DES.new(key, DES.MODE_CBC, iv=packet.nonce)
        return unpad(cipher.decrypt(packet.ciphertext), DES.block_size)
    except (ValueError, KeyError, TypeError) as exc:
        raise IntegrityError(f"Decryption or authentication failed for {algorithm}: {exc}") from exc


def _write_chunk_frame(handle: BinaryIO, packet: CiphertextPacket) -> None:
    payload = (
        struct.pack(">HII", len(packet.nonce), len(packet.tag), len(packet.ciphertext))
        + packet.nonce
        + packet.tag
        + packet.ciphertext
    )
    handle.write(struct.pack(">I", len(payload)) + payload)


def _read_chunk_frame(handle: BinaryIO, algorithm: str) -> CiphertextPacket | None:
    raw_len = handle.read(4)
    if not raw_len:
        return None
    if len(raw_len) != 4:
        raise IntegrityError("Truncated encrypted chunk header")
    (frame_len,) = struct.unpack(">I", raw_len)
    payload = handle.read(frame_len)
    if len(payload) != frame_len or len(payload) < 10:
        raise IntegrityError("Truncated encrypted chunk payload")
    nonce_len, tag_len, ct_len = struct.unpack(">HII", payload[:10])
    if 10 + nonce_len + tag_len + ct_len != frame_len:
        raise IntegrityError("Corrupted encrypted chunk framing")
    pos = 10
    nonce = payload[pos : pos + nonce_len]
    pos += nonce_len
    tag = payload[pos : pos + tag_len]
    pos += tag_len
    ciphertext = payload[pos : pos + ct_len]
    return CiphertextPacket(algorithm=algorithm, nonce=nonce, ciphertext=ciphertext, tag=tag)


def encrypt_file(
    src_path: str | Path,
    dst_path: str | Path,
    key: bytes,
    algorithm: str = AES_256_GCM,
    chunk_size: int = 65536,
) -> int:
    """Encrypt a file in authenticated chunks bound to chunk index and EOF flag."""
    if algorithm not in AEAD_ALGORITHMS:
        raise ValueError("File encryption requires an AEAD cipher mode")
    _validate_key(key, algorithm)

    src = Path(src_path)
    dst = Path(dst_path)
    alg_bytes = algorithm.encode("ascii")
    total_bytes = 0
    # A random per-file ID is written into the header. The whole header (magic, algorithm,
    # chunk size, file ID) is bound into every chunk's AAD, so chunks cannot be spliced
    # between two files encrypted under the same key, and the header cannot be altered.
    file_id = get_random_bytes(_FILE_ID_LEN)
    header = _FILE_MAGIC + struct.pack(">HI", len(alg_bytes), chunk_size) + alg_bytes + file_id

    with src.open("rb") as fin, dst.open("wb") as fout:
        fout.write(header)
        idx = 0
        current = fin.read(chunk_size)
        while True:
            nxt = fin.read(chunk_size)
            is_final = 1 if not nxt else 0
            # Binding (header, chunk_index, is_final) in AAD prevents cross-file splicing,
            # chunk reordering, and truncation.
            aad = header + struct.pack(">QB", idx, is_final)
            packet = encrypt(key, current, algorithm=algorithm, aad=aad)
            _write_chunk_frame(fout, packet)
            total_bytes += len(current)
            if is_final:
                break
            current = nxt
            idx += 1

    return total_bytes


def decrypt_file(
    src_path: str | Path,
    dst_path: str | Path,
    key: bytes,
) -> int:
    """Decrypt and verify a chunked AEAD-encrypted file.

    Plaintext is written to a temporary file beside ``dst_path`` and only moved into
    place once every chunk (including the EOF-authenticated final chunk) verifies, so a
    tampered or truncated input never leaves unverified plaintext at the destination.
    """
    src = Path(src_path)
    dst = Path(dst_path)
    tmp_dst = dst.with_name(f".{dst.name}.{os.getpid()}.{threading.get_ident()}.partial")
    try:
        total_bytes = _decrypt_file_to(src, tmp_dst, key)
        os.replace(tmp_dst, dst)
    except BaseException:
        tmp_dst.unlink(missing_ok=True)
        raise
    return total_bytes


def _decrypt_file_to(src: Path, dst: Path, key: bytes) -> int:
    total_bytes = 0

    with src.open("rb") as fin, dst.open("wb") as fout:
        header = fin.read(len(_FILE_MAGIC) + 6)
        if len(header) != len(_FILE_MAGIC) + 6 or not header.startswith(_FILE_MAGIC):
            raise IntegrityError("Invalid encrypted file header")
        alg_len, _chunk_size = struct.unpack(">HI", header[len(_FILE_MAGIC) :])
        alg_raw = fin.read(alg_len)
        if len(alg_raw) != alg_len:
            raise IntegrityError("Truncated algorithm identifier in file header")
        try:
            algorithm = alg_raw.decode("ascii")
        except UnicodeDecodeError as exc:
            raise IntegrityError("Corrupted algorithm identifier in file header") from exc
        if algorithm not in AEAD_ALGORITHMS:
            raise IntegrityError(f"Unsupported file cipher algorithm: {algorithm}")
        _validate_key(key, algorithm)
        file_id = fin.read(_FILE_ID_LEN)
        if len(file_id) != _FILE_ID_LEN:
            raise IntegrityError("Truncated file ID in file header")
        full_header = header + alg_raw + file_id

        idx = 0
        saw_final = False
        while True:
            packet = _read_chunk_frame(fin, algorithm)
            if packet is None:
                break
            if saw_final:
                raise IntegrityError("Unexpected trailing data after final encrypted chunk")

            # Verify as non-final first; if tag fails, verify as final chunk.
            try:
                plaintext = decrypt(key, packet, aad=full_header + struct.pack(">QB", idx, 0))
            except IntegrityError:
                plaintext = decrypt(key, packet, aad=full_header + struct.pack(">QB", idx, 1))
                saw_final = True

            fout.write(plaintext)
            total_bytes += len(plaintext)
            idx += 1

        if not saw_final:
            raise IntegrityError("Encrypted file is missing final EOF-authenticated chunk")

    return total_bytes


class EncryptionWorker(threading.Thread):
    """Thread worker that encrypts queued plaintext messages with unique nonces per message.

    Fixes the specification skeleton bug where a single EAX cipher object was reused
    across loop iterations (which triggers PyCryptodome errors and violates nonce uniqueness).
    """

    def __init__(
        self,
        plaintext_queue: queue.Queue,
        ciphertext_queue: queue.Queue,
        key: bytes | None = None,
        algorithm: str = AES_128_EAX,
        aad: bytes = b"",
        error_queue: queue.Queue | None = None,
    ) -> None:
        super().__init__(daemon=True)
        _validate_algorithm(algorithm)
        self.algorithm = algorithm
        self.key = generate_key(algorithm) if key is None else bytes(key)
        _validate_key(self.key, self.algorithm)
        self.plaintext_queue = plaintext_queue
        self.ciphertext_queue = ciphertext_queue
        self.default_aad = aad
        self.error_queue = error_queue
        self.processed_count = 0
        self.errors: list[Exception] = []

    def run(self) -> None:
        while True:
            item = self.plaintext_queue.get()
            try:
                if item is None:
                    break
                if isinstance(item, tuple) and len(item) == 2:
                    plaintext, msg_aad = item
                else:
                    plaintext, msg_aad = item, self.default_aad

                packet = encrypt(
                    self.key,
                    plaintext,
                    algorithm=self.algorithm,
                    aad=msg_aad,
                )
                self.ciphertext_queue.put(packet)
                self.processed_count += 1
            except Exception as exc:
                self.errors.append(exc)
                # Report the failure so a caller blocked on the output queue is woken up.
                if self.error_queue is not None:
                    self.error_queue.put((item, exc))
            finally:
                self.plaintext_queue.task_done()


class DecryptionWorker(threading.Thread):
    """Thread worker that verifies and decrypts queued CiphertextPackets."""

    def __init__(
        self,
        ciphertext_queue: queue.Queue,
        plaintext_queue: queue.Queue,
        key: bytes,
        aad: bytes = b"",
        error_queue: queue.Queue | None = None,
    ) -> None:
        super().__init__(daemon=True)
        self.key = bytes(key)
        self.ciphertext_queue = ciphertext_queue
        self.plaintext_queue = plaintext_queue
        self.default_aad = aad
        self.error_queue = error_queue
        self.processed_count = 0
        self.errors: list[Exception] = []

    def run(self) -> None:
        while True:
            item = self.ciphertext_queue.get()
            try:
                if item is None:
                    break
                if isinstance(item, tuple) and len(item) == 2:
                    packet, msg_aad = item
                else:
                    packet, msg_aad = item, self.default_aad

                plaintext = decrypt(self.key, packet, aad=msg_aad)
                self.plaintext_queue.put(plaintext)
                self.processed_count += 1
            except Exception as exc:
                self.errors.append(exc)
                if self.error_queue is not None:
                    self.error_queue.put((item, exc))
            finally:
                self.ciphertext_queue.task_done()
