"""Framed wire protocol, HKDF session key derivation, and threaded AEAD SecureChannel."""

from __future__ import annotations

import json
import queue
import socket
import struct
import threading
from typing import Any

from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF

from .. import block_cipher
from ..exceptions import ProtocolError

PROTOCOL_VERSION = "SCS/1.0"
MAX_FRAME_BYTES = 16 * 1024 * 1024

SUITE_ECDHE_GCM = "ECDHE-P256-AES256-GCM"
SUITE_RSA_EAX = "RSA-OAEP-AES128-EAX"

SUITE_CIPHERS: dict[str, tuple[str, int]] = {
    SUITE_ECDHE_GCM: (block_cipher.AES_256_GCM, 32),
    SUITE_RSA_EAX: (block_cipher.AES_128_EAX, 16),
}


def _recv_exact(sock: socket.socket, num_bytes: int) -> bytes:
    chunks: list[bytes] = []
    remaining = num_bytes
    while remaining > 0:
        try:
            chunk = sock.recv(remaining)
        except OSError as exc:
            raise ProtocolError(f"Socket read error: {exc}") from exc
        if not chunk:
            raise ProtocolError("Connection closed unexpectedly while reading frame")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def send_frame(sock: socket.socket, payload: dict[str, Any]) -> None:
    """Send a length-prefixed UTF-8 JSON protocol frame."""
    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_FRAME_BYTES:
        raise ProtocolError(f"Frame exceeds maximum size ({len(encoded)} > {MAX_FRAME_BYTES})")
    frame = struct.pack(">I", len(encoded)) + encoded
    try:
        sock.sendall(frame)
    except OSError as exc:
        raise ProtocolError(f"Socket write error: {exc}") from exc


def recv_frame(sock: socket.socket) -> dict[str, Any]:
    """Receive and decode a length-prefixed UTF-8 JSON protocol frame."""
    header = _recv_exact(sock, 4)
    (frame_len,) = struct.unpack(">I", header)
    if frame_len == 0 or frame_len > MAX_FRAME_BYTES:
        raise ProtocolError(f"Invalid incoming frame length: {frame_len}")
    raw = _recv_exact(sock, frame_len)
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError(f"Malformed JSON protocol frame: {exc}") from exc
    if not isinstance(obj, dict):
        raise ProtocolError("Protocol frame root must be a JSON object")
    return obj


def derive_session_keys(
    shared_secret: bytes,
    transcript_hash: bytes,
    key_len: int,
) -> tuple[bytes, bytes]:
    """Derive distinct directional keys (client-to-server, server-to-client) via HKDF-SHA256."""
    c2s_key = HKDF(
        master=shared_secret,
        key_len=key_len,
        salt=transcript_hash,
        hashmod=SHA256,
        context=b"scs-c2s-key",
    )
    s2c_key = HKDF(
        master=shared_secret,
        key_len=key_len,
        salt=transcript_hash,
        hashmod=SHA256,
        context=b"scs-s2c-key",
    )
    return c2s_key, s2c_key


class SecureChannel:
    """Authenticated, replay-protected record channel backed by EncryptionWorker and DecryptionWorker."""

    def __init__(
        self,
        sock: socket.socket,
        send_key: bytes,
        recv_key: bytes,
        cipher_algorithm: str,
        send_dir: str,
        recv_dir: str,
    ) -> None:
        self.sock = sock
        self.cipher_algorithm = cipher_algorithm
        self.send_dir = send_dir
        self.recv_dir = recv_dir
        self._send_seq = 0
        self._expected_recv_seq = 0
        self._send_lock = threading.Lock()
        self._recv_lock = threading.Lock()
        self._closed = False

        self._enc_in_q: queue.Queue = queue.Queue()
        self._enc_out_q: queue.Queue = queue.Queue()
        self._dec_in_q: queue.Queue = queue.Queue()
        self._dec_res_q: queue.Queue = queue.Queue()

        self._enc_worker = block_cipher.EncryptionWorker(
            self._enc_in_q,
            self._enc_out_q,
            key=send_key,
            algorithm=cipher_algorithm,
            error_queue=self._enc_out_q,
        )
        # Sharing _dec_res_q lets recv_record wait for either plaintext bytes or (item, exc) without polling.
        self._dec_worker = block_cipher.DecryptionWorker(
            self._dec_in_q,
            self._dec_res_q,
            key=recv_key,
            error_queue=self._dec_res_q,
        )
        self._enc_worker.start()
        self._dec_worker.start()

    @staticmethod
    def _record_aad(direction: str, seq: int) -> bytes:
        return f"SCS-REC|{direction}|{seq}".encode("ascii")

    def send_record(self, payload: dict[str, Any]) -> int:
        """Encrypt and transmit a JSON record bound to its monotonic sequence number."""
        with self._send_lock:
            if self._closed:
                raise ProtocolError("SecureChannel is closed")
            seq = self._send_seq
            aad = self._record_aad(self.send_dir, seq)
            plaintext = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self._enc_in_q.put((plaintext, aad))
            packet = self._enc_out_q.get()
            if isinstance(packet, tuple) and len(packet) == 2 and isinstance(packet[1], Exception):
                raise ProtocolError(f"Record encryption failed: {packet[1]}") from packet[1]
            wire_frame = {
                "seq": seq,
                "dir": self.send_dir,
                "packet": packet.to_dict(),
            }
            send_frame(self.sock, wire_frame)
            self._send_seq += 1
            return seq

    def recv_record(self) -> dict[str, Any]:
        """Receive, verify sequence ordering and AEAD tag, and decode a JSON record."""
        with self._recv_lock:
            if self._closed:
                raise ProtocolError("SecureChannel is closed")
            frame = recv_frame(self.sock)
            try:
                seq = int(frame["seq"])
                direction = str(frame["dir"])
                packet = block_cipher.CiphertextPacket.from_dict(frame["packet"])
            except (KeyError, ValueError, TypeError) as exc:
                raise ProtocolError(f"Malformed encrypted record envelope: {exc}") from exc

            if direction != self.recv_dir:
                raise ProtocolError(f"Unexpected record direction '{direction}', expected '{self.recv_dir}'")
            if seq != self._expected_recv_seq:
                raise ProtocolError(
                    f"Record sequence mismatch (got {seq}, expected {self._expected_recv_seq})"
                )

            aad = self._record_aad(self.recv_dir, seq)
            self._dec_in_q.put((packet, aad))
            result = self._dec_res_q.get()
            if isinstance(result, tuple) and len(result) == 2 and isinstance(result[1], Exception):
                raise result[1]

            self._expected_recv_seq += 1
            try:
                decoded = json.loads(result.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ProtocolError(f"Decrypted record is not valid JSON: {exc}") from exc
            if not isinstance(decoded, dict):
                raise ProtocolError("Decrypted record must be a JSON object")
            return decoded

    def close(self) -> None:
        """Stop worker threads and close the underlying socket."""
        if self._closed:
            return
        self._closed = True
        self._enc_in_q.put(None)
        self._dec_in_q.put(None)
        self._enc_worker.join(timeout=2.0)
        self._dec_worker.join(timeout=2.0)
        try:
            self.sock.close()
        except OSError:
            pass
