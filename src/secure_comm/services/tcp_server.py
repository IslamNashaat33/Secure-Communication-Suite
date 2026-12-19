"""Multi-threaded Secure TCP Server supporting mutual X.509/password auth, messaging, and at-rest encrypted file storage."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import socket
import threading
import time
import uuid
from collections import defaultdict
from pathlib import Path
from typing import Any

from .. import block_cipher, hashing, public_key
from ..auth import CertificateAuthenticator, LocalCA, PasswordAuthManager
from ..exceptions import AuthenticationError, IntegrityError, KeyManagementError, ProtocolError
from ..key_manager import DEFAULT_SCRYPT_N, KeyVault
from .protocol import (
    PROTOCOL_VERSION,
    SUITE_CIPHERS,
    SUITE_ECDHE_GCM,
    SecureChannel,
    derive_session_keys,
    recv_frame,
    send_frame,
)

# Each upload travels as base64 inside a JSON record that is itself base64-encoded inside the
# encrypted frame (about 78% expansion), so 8 MiB keeps every upload under MAX_FRAME_BYTES.
MAX_UPLOAD_BYTES = 8 * 1024 * 1024
FILE_KEK_LABEL = "file-kek"
_INDEX_AAD = b"SCS-FILE-INDEX-v2"


def _handshake_transcript_digest(
    version: str,
    suite: str,
    auth_mode: str,
    client_nonce: str,
    client_ephem_pub: str | None,
    server_nonce: str,
    server_kex_pub: str,
    auth_challenge: dict[str, Any] | None,
    server_cert_pem: str | None = None,
) -> bytes:
    payload = {
        "version": version,
        "suite": suite,
        "auth_mode": auth_mode,
        "client_nonce": client_nonce,
        "client_ephem_pub": client_ephem_pub,
        "server_nonce": server_nonce,
        "server_kex_pub": server_kex_pub,
        "auth_challenge": auth_challenge,
        # Binding the server certificate stops an attacker from presenting a different
        # (also CA-valid) certificate while reusing the rest of the transcript.
        "server_cert_sha256": (
            hashlib.sha256(server_cert_pem.encode("utf-8")).hexdigest() if server_cert_pem else None
        ),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).digest()


class SecureTCPServer:
    """TCP service securing transit (ECDHE/RSA + AEAD SecureChannel) and rest (KEK/DEK file vault)."""

    def __init__(
        self,
        ca: LocalCA,
        server_cert_pem: bytes,
        server_key_pem: bytes,
        storage_dir: str | Path,
        vault_passphrase: str,
        host: str = "127.0.0.1",
        port: int = 0,
        password_auth: PasswordAuthManager | None = None,
        server_rsa_keypair: public_key.AsymmetricKeyPair | None = None,
        vault_scrypt_n: int = DEFAULT_SCRYPT_N,
        handshake_timeout: float = 10.0,
        idle_timeout: float | None = 600.0,
    ) -> None:
        self.ca = ca
        # Short timeout bounds slow/stalled handshakes; the longer idle timeout keeps
        # authenticated interactive sessions (CLI/GUI) alive between user actions.
        self.handshake_timeout = handshake_timeout
        self.idle_timeout = idle_timeout
        self.server_cert_pem = server_cert_pem
        self.server_key_pem = server_key_pem
        self.storage_dir = Path(storage_dir)
        self.host = host
        self.port = port
        self.password_auth = password_auth
        self.server_rsa_keypair = server_rsa_keypair or public_key.generate_rsa_keypair(2048)

        self._cert_auth = CertificateAuthenticator(ca)
        self._files_dir = self.storage_dir / "files"
        self._files_dir.mkdir(parents=True, exist_ok=True)
        self._storage_lock = threading.Lock()
        self._mailbox_lock = threading.Lock()
        self._mailboxes: dict[str, list[dict[str, Any]]] = defaultdict(list)

        vault_path = self.storage_dir / "server_kek_vault.json"
        if vault_path.is_file():
            self._vault = KeyVault.open(vault_path, vault_passphrase)
        else:
            self._vault = KeyVault.create(vault_path, vault_passphrase, scrypt_n=vault_scrypt_n)

        self._kek_id = self._current_kek_id()

        # The file index (names, owners, plaintext digests, wrapped DEKs) is itself encrypted
        # and authenticated under the KEK, so it neither leaks which files are stored nor
        # lets someone with disk access edit the owner field.
        self._index_path = self.storage_dir / "index.enc.json"
        if not self._index_path.is_file():
            self._save_index({})

        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.listen(32)
        self._sock.settimeout(0.5)

        self._running = False
        self._accept_thread: threading.Thread | None = None
        self._client_threads: list[threading.Thread] = []
        self._threads_lock = threading.Lock()

    @property
    def server_address(self) -> tuple[str, int]:
        addr, actual_port = self._sock.getsockname()
        return str(addr), int(actual_port)

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()

    def stop(self) -> None:
        self._running = False
        try:
            self._sock.close()
        except OSError:
            pass
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2.0)
        with self._threads_lock:
            threads = list(self._client_threads)
        for t in threads:
            t.join(timeout=2.0)
        self._vault.lock()

    def _accept_loop(self) -> None:
        while self._running:
            try:
                conn, _addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_client, args=(conn,), daemon=True)
            with self._threads_lock:
                self._client_threads.append(t)
            t.start()

    def _perform_handshake(self, conn: socket.socket) -> tuple[SecureChannel, str, str]:
        hello = recv_frame(conn)
        if hello.get("type") != "CLIENT_HELLO":
            raise ProtocolError("Expected CLIENT_HELLO")
        if hello.get("version") != PROTOCOL_VERSION:
            raise ProtocolError(f"Unsupported protocol version: {hello.get('version')}")

        suite = str(hello.get("suite", ""))
        if suite not in SUITE_CIPHERS:
            raise ProtocolError(f"Unsupported cipher suite: {suite}")
        cipher_alg, key_len = SUITE_CIPHERS[suite]

        auth_mode = str(hello.get("auth_mode", ""))
        if auth_mode not in {"cert", "password"}:
            raise ProtocolError(f"Unsupported auth mode: {auth_mode}")
        if auth_mode == "password" and self.password_auth is None:
            raise AuthenticationError("Password authentication is not configured on this server")

        client_nonce = str(hello.get("client_nonce", ""))
        try:
            nonce_ok = len(bytes.fromhex(client_nonce)) >= 16
        except ValueError:
            nonce_ok = False
        if not nonce_ok:
            raise ProtocolError("Invalid client nonce (expected >= 16 random bytes, hex-encoded)")
        client_ephem_pub = hello.get("client_ephem_pub")

        server_nonce = secrets.token_hex(16)
        server_ephem: public_key.AsymmetricKeyPair | None = None
        if suite == SUITE_ECDHE_GCM:
            if not isinstance(client_ephem_pub, str) or not client_ephem_pub:
                raise ProtocolError("Missing client ephemeral ECC public key for ECDHE suite")
            server_ephem = public_key.generate_ecc_keypair("P-256")
            server_kex_pub = server_ephem.public_pem.decode("utf-8")
        else:
            server_kex_pub = self.server_rsa_keypair.public_pem.decode("utf-8")

        auth_challenge = self._cert_auth.create_challenge() if auth_mode == "cert" else None
        transcript_digest = _handshake_transcript_digest(
            version=PROTOCOL_VERSION,
            suite=suite,
            auth_mode=auth_mode,
            client_nonce=client_nonce,
            client_ephem_pub=client_ephem_pub if isinstance(client_ephem_pub, str) else None,
            server_nonce=server_nonce,
            server_kex_pub=server_kex_pub,
            auth_challenge=auth_challenge,
            server_cert_pem=self.server_cert_pem.decode("utf-8"),
        )
        transcript_sig = public_key.sign_data(
            self.server_key_pem,
            b"SCS-HANDSHAKE|" + transcript_digest,
        )

        send_frame(
            conn,
            {
                "type": "SERVER_HELLO",
                "version": PROTOCOL_VERSION,
                "suite": suite,
                "server_nonce": server_nonce,
                "server_cert_pem": self.server_cert_pem.decode("utf-8"),
                "server_kex_pub": server_kex_pub,
                "auth_challenge": auth_challenge,
                "transcript_sig": base64.b64encode(transcript_sig).decode("ascii"),
            },
        )

        finish = recv_frame(conn)
        if finish.get("type") != "CLIENT_FINISH":
            raise ProtocolError("Expected CLIENT_FINISH")

        wrapped_premaster = finish.get("wrapped_premaster")
        if suite == SUITE_ECDHE_GCM:
            assert server_ephem is not None and isinstance(client_ephem_pub, str)
            salt = bytes.fromhex(client_nonce) + bytes.fromhex(server_nonce)
            shared_secret = public_key.ecdh_derive_shared_key(
                server_ephem.private_pem,
                client_ephem_pub.encode("utf-8"),
                salt=salt,
                info=b"scs-handshake-kex",
                key_len=32,
            )
            full_hash = hashlib.sha256(transcript_digest).digest()
        else:
            if not isinstance(wrapped_premaster, str):
                raise ProtocolError("Missing wrapped premaster secret for RSA-OAEP suite")
            wrapped_bytes = base64.b64decode(wrapped_premaster, validate=True)
            shared_secret = public_key.rsa_decrypt(self.server_rsa_keypair.private_pem, wrapped_bytes)
            full_hash = hashlib.sha256(transcript_digest + wrapped_premaster.encode("ascii")).digest()

        c2s_key, s2c_key = derive_session_keys(shared_secret, full_hash, key_len)
        channel = SecureChannel(
            sock=conn,
            send_key=s2c_key,
            recv_key=c2s_key,
            cipher_algorithm=cipher_alg,
            send_dir="S2C",
            recv_dir="C2S",
        )

        try:
            try:
                if auth_mode == "cert":
                    auth_resp = finish.get("auth_response")
                    if not isinstance(auth_resp, dict):
                        raise AuthenticationError("Missing client certificate challenge response")
                    # The client's signature must cover THIS session's transcript hash; a response
                    # relayed from a session with another server carries a different hash.
                    cert_info = self._cert_auth.verify_challenge_response(
                        auth_resp, channel_binding=full_hash
                    )
                    identity = str(cert_info["common_name"])
                else:
                    assert self.password_auth is not None
                    auth_rec = channel.recv_record()
                    if auth_rec.get("type") != "AUTH_PASSWORD":
                        raise AuthenticationError("Expected AUTH_PASSWORD over encrypted channel")
                    username = str(auth_rec.get("username", ""))
                    password = str(auth_rec.get("password", ""))
                    self.password_auth.authenticate(username, password)
                    identity = username
            except AuthenticationError as exc:
                # Tell the client why over the already-encrypted channel, then disconnect.
                try:
                    channel.send_record({"type": "AUTH_FAILED", "error": str(exc)})
                except Exception:
                    pass
                raise
            channel.send_record(
                {
                    "type": "AUTH_OK",
                    "identity": identity,
                    "auth_mode": auth_mode,
                    "suite": suite,
                }
            )
        except Exception:
            channel.close()
            raise

        return channel, identity, suite

    def _current_kek_id(self) -> str:
        """Return a usable file KEK, rotating it once it has expired.

        Files stay readable after rotation because each index entry records the KEK that
        wrapped its DEK, and rotated KEKs remain available for unwrapping.
        """
        active = [m for m in self._vault.list_keys("active") if m.label == FILE_KEK_LABEL]
        for meta in reversed(active):
            try:
                self._vault.get_symmetric_key(meta.key_id)
                return meta.key_id
            except KeyManagementError:
                continue  # expired
        if active:
            return self._vault.rotate_key(active[-1].key_id).key_id
        return self._vault.generate_symmetric_key(
            FILE_KEK_LABEL, block_cipher.AES_256_GCM, ttl_days=365
        ).key_id

    def _kek_for(self, kek_id: str) -> bytes:
        return self._vault.get_symmetric_key(kek_id, allow_rotated=True)

    def _load_index(self) -> dict[str, dict[str, Any]]:
        try:
            stored = json.loads(self._index_path.read_text(encoding="utf-8"))
            packet = block_cipher.CiphertextPacket.from_dict(stored["packet"])
            plain = block_cipher.decrypt(self._kek_for(str(stored["kek_id"])), packet, aad=_INDEX_AAD)
        except (KeyError, ValueError, TypeError, IntegrityError) as exc:
            raise IntegrityError(f"Encrypted file index failed verification: {exc}") from exc
        return json.loads(plain.decode("utf-8"))

    def _save_index(self, index: dict[str, dict[str, Any]]) -> None:
        kek_id = self._current_kek_id()
        packet = block_cipher.encrypt(
            self._kek_for(kek_id),
            json.dumps(index, sort_keys=True).encode("utf-8"),
            algorithm=block_cipher.AES_256_GCM,
            aad=_INDEX_AAD,
        )
        tmp = self._index_path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"kek_id": kek_id, "packet": packet.to_dict()}), encoding="utf-8")
        os.replace(tmp, self._index_path)

    def _store_encrypted_file(self, owner: str, filename: str, content: bytes, expected_sha256: str) -> dict[str, Any]:
        safe_name = Path(filename).name
        if not safe_name or safe_name != filename or safe_name in {".", ".."}:
            raise ProtocolError("Invalid filename")
        if len(content) > MAX_UPLOAD_BYTES:
            raise ProtocolError(f"File exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MiB upload limit")
        if not hashing.verify_hash(content, expected_sha256, hashing.SHA_256):
            raise IntegrityError("Uploaded file SHA-256 digest mismatch")
        with self._storage_lock:
            existing = self._load_index().get(safe_name)
        if existing is not None and existing["owner"] != owner:
            # Shared vault: everyone may read, but only the owner may replace a stored file.
            raise AuthenticationError(f"File '{safe_name}' belongs to another user and cannot be overwritten")

        file_id = uuid.uuid4().hex
        dek = block_cipher.generate_key(block_cipher.AES_256_GCM)
        data_pkt = block_cipher.encrypt(
            dek,
            content,
            algorithm=block_cipher.AES_256_GCM,
            aad=f"FILE-DATA|{file_id}|{safe_name}|{owner}".encode("utf-8"),
        )
        self._kek_id = self._current_kek_id()
        wrapped_dek = block_cipher.encrypt(
            self._kek_for(self._kek_id),
            dek,
            algorithm=block_cipher.AES_256_GCM,
            aad=f"FILE-DEK|{file_id}|{safe_name}|{owner}".encode("utf-8"),
        )

        enc_path = self._files_dir / f"{file_id}.enc"
        enc_path.write_text(json.dumps(data_pkt.to_dict()), encoding="utf-8")

        with self._storage_lock:
            index = self._load_index()
            previous = index.get(safe_name)
            if previous is not None and previous["owner"] != owner:
                enc_path.unlink(missing_ok=True)
                raise AuthenticationError(f"File '{safe_name}' belongs to another user and cannot be overwritten")
            index[safe_name] = {
                "file_id": file_id,
                "filename": safe_name,
                "owner": owner,
                "size": len(content),
                "sha256": expected_sha256.lower(),
                "kek_id": self._kek_id,
                "wrapped_dek": wrapped_dek.to_dict(),
                "uploaded_at": time.time(),
            }
            self._save_index(index)
            if previous is not None:
                # Remove the superseded ciphertext so no orphaned blobs accumulate on disk.
                (self._files_dir / f"{previous['file_id']}.enc").unlink(missing_ok=True)
        return {"filename": safe_name, "size": len(content), "sha256": expected_sha256.lower()}

    def _load_decrypted_file(self, filename: str) -> tuple[bytes, str]:
        safe_name = Path(filename).name
        with self._storage_lock:
            index = self._load_index()
            entry = index.get(safe_name)
        if entry is None:
            raise FileNotFoundError(f"File '{safe_name}' not found")

        file_id = entry["file_id"]
        owner = entry["owner"]
        wrapped_pkt = block_cipher.CiphertextPacket.from_dict(entry["wrapped_dek"])
        dek = block_cipher.decrypt(
            self._kek_for(str(entry["kek_id"])),
            wrapped_pkt,
            aad=f"FILE-DEK|{file_id}|{safe_name}|{owner}".encode("utf-8"),
        )

        enc_path = self._files_dir / f"{file_id}.enc"
        data_pkt = block_cipher.CiphertextPacket.from_dict(json.loads(enc_path.read_text(encoding="utf-8")))
        content = block_cipher.decrypt(
            dek,
            data_pkt,
            aad=f"FILE-DATA|{file_id}|{safe_name}|{owner}".encode("utf-8"),
        )
        if not hashing.verify_hash(content, entry["sha256"], hashing.SHA_256):
            raise IntegrityError("Stored file failed plaintext SHA-256 verification")
        return content, entry["sha256"]

    def _handle_client(self, conn: socket.socket) -> None:
        conn.settimeout(self.handshake_timeout)
        channel: SecureChannel | None = None
        try:
            channel, identity, suite = self._perform_handshake(conn)
            conn.settimeout(self.idle_timeout)
            while self._running:
                try:
                    req = channel.recv_record()
                except ProtocolError:
                    break
                msg_type = req.get("type")

                if msg_type == "PING":
                    channel.send_record({"type": "PONG", "timestamp": time.time()})
                elif msg_type == "WHOAMI":
                    channel.send_record({"type": "WHOAMI_OK", "identity": identity, "suite": suite})
                elif msg_type == "MSG":
                    recipient = str(req.get("to", "")).strip()
                    text = str(req.get("text", ""))
                    if not recipient:
                        channel.send_record({"type": "ERROR", "error": "Recipient cannot be empty"})
                        continue
                    msg_obj = {
                        "from": identity,
                        "to": recipient,
                        "text": text,
                        "timestamp": time.time(),
                    }
                    with self._mailbox_lock:
                        self._mailboxes[recipient].append(msg_obj)
                    channel.send_record({"type": "MSG_ACK", "to": recipient})
                elif msg_type == "POLL_MESSAGES":
                    with self._mailbox_lock:
                        pending = list(self._mailboxes.pop(identity, []))
                    channel.send_record({"type": "MESSAGES", "messages": pending})
                elif msg_type == "UPLOAD_FILE":
                    try:
                        content = base64.b64decode(req["content_b64"], validate=True)
                        meta = self._store_encrypted_file(
                            owner=identity,
                            filename=str(req["filename"]),
                            content=content,
                            expected_sha256=str(req["sha256"]),
                        )
                        channel.send_record({"type": "UPLOAD_OK", **meta})
                    except Exception as exc:
                        channel.send_record({"type": "ERROR", "error": str(exc)})
                elif msg_type == "DOWNLOAD_FILE":
                    try:
                        content, digest = self._load_decrypted_file(str(req["filename"]))
                        channel.send_record(
                            {
                                "type": "FILE_DATA",
                                "filename": str(req["filename"]),
                                "content_b64": base64.b64encode(content).decode("ascii"),
                                "sha256": digest,
                            }
                        )
                    except Exception as exc:
                        channel.send_record({"type": "ERROR", "error": str(exc)})
                elif msg_type == "LIST_FILES":
                    with self._storage_lock:
                        index = self._load_index()
                        files = [
                            {"filename": k, "owner": v["owner"], "size": v["size"], "sha256": v["sha256"]}
                            for k, v in sorted(index.items())
                        ]
                    channel.send_record({"type": "FILE_LIST", "files": files})
                elif msg_type == "QUIT":
                    channel.send_record({"type": "BYE"})
                    break
                else:
                    channel.send_record({"type": "ERROR", "error": f"Unknown command: {msg_type}"})
        except Exception:
            # Any handshake/protocol failure (including malformed client fields) ends the
            # connection cleanly instead of crashing the worker thread.
            if channel is None:
                try:
                    send_frame(conn, {"type": "HANDSHAKE_ERROR"})
                except Exception:
                    pass
        finally:
            if channel is not None:
                channel.close()
            else:
                try:
                    conn.close()
                except OSError:
                    pass
