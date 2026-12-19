"""Secure TCP client performing server certificate validation, key exchange, and encrypted session commands."""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import socket
from typing import Any

from .. import hashing, public_key
from ..auth import CertificateAuthenticator, LocalCA
from ..exceptions import AuthenticationError, IntegrityError, ProtocolError
from .protocol import (
    PROTOCOL_VERSION,
    SUITE_CIPHERS,
    SUITE_ECDHE_GCM,
    SecureChannel,
    derive_session_keys,
    recv_frame,
    send_frame,
)
from .tcp_server import MAX_UPLOAD_BYTES, _handshake_transcript_digest


class SecureTCPClient:
    """Client for SecureTCPServer supporting ECDHE/RSA handshakes and cert/password auth."""

    def __init__(self) -> None:
        self.channel: SecureChannel | None = None
        self.identity: str | None = None
        self.suite: str | None = None

    def connect(
        self,
        host: str,
        port: int,
        ca_cert_pem: bytes,
        crl_pem: bytes | None = None,
        suite: str = SUITE_ECDHE_GCM,
        auth_mode: str = "cert",
        client_cert_pem: bytes | None = None,
        client_key_pem: bytes | None = None,
        username: str | None = None,
        password: str | None = None,
        timeout: float = 10.0,
        server_name: str | None = None,
    ) -> dict[str, Any]:
        """Connect, validate the server certificate chain and name, negotiate keys, and authenticate.

        ``server_name`` is the name the server certificate must carry; it defaults to ``host``
        (the DNS name or IP address that was dialled).
        """
        if suite not in SUITE_CIPHERS:
            raise ValueError(f"Unsupported suite: {suite}")
        cipher_alg, key_len = SUITE_CIPHERS[suite]

        sock = socket.create_connection((host, port), timeout=timeout)
        try:
            client_nonce = secrets.token_hex(16)
            client_ephem: public_key.AsymmetricKeyPair | None = None
            hello: dict[str, Any] = {
                "type": "CLIENT_HELLO",
                "version": PROTOCOL_VERSION,
                "suite": suite,
                "auth_mode": auth_mode,
                "client_nonce": client_nonce,
            }
            if suite == SUITE_ECDHE_GCM:
                client_ephem = public_key.generate_ecc_keypair("P-256")
                hello["client_ephem_pub"] = client_ephem.public_pem.decode("utf-8")

            send_frame(sock, hello)

            srv_hello = recv_frame(sock)
            if srv_hello.get("type") != "SERVER_HELLO":
                raise ProtocolError(f"Expected SERVER_HELLO, got {srv_hello.get('type')}")

            srv_cert_pem = str(srv_hello["server_cert_pem"]).encode("utf-8")
            srv_cert_info = LocalCA.verify_certificate_against_ca(
                cert_pem=srv_cert_pem,
                ca_cert_pem=ca_cert_pem,
                crl_pem=crl_pem,
                require_server=True,
                expected_hostname=server_name if server_name is not None else host,
            )

            server_nonce = str(srv_hello["server_nonce"])
            server_kex_pub = str(srv_hello["server_kex_pub"])
            auth_challenge = srv_hello.get("auth_challenge")
            transcript_sig = base64.b64decode(srv_hello["transcript_sig"], validate=True)

            transcript_digest = _handshake_transcript_digest(
                version=PROTOCOL_VERSION,
                suite=suite,
                auth_mode=auth_mode,
                client_nonce=client_nonce,
                client_ephem_pub=hello.get("client_ephem_pub"),
                server_nonce=server_nonce,
                server_kex_pub=server_kex_pub,
                auth_challenge=auth_challenge,
                server_cert_pem=srv_cert_pem.decode("utf-8"),
            )
            if not public_key.verify_signature(
                srv_cert_info["public_pem"],
                b"SCS-HANDSHAKE|" + transcript_digest,
                transcript_sig,
            ):
                raise AuthenticationError("Server handshake transcript signature failed verification")

            wrapped_premaster: str | None = None
            if suite == SUITE_ECDHE_GCM:
                assert client_ephem is not None
                salt = bytes.fromhex(client_nonce) + bytes.fromhex(server_nonce)
                shared_secret = public_key.ecdh_derive_shared_key(
                    client_ephem.private_pem,
                    server_kex_pub.encode("utf-8"),
                    salt=salt,
                    info=b"scs-handshake-kex",
                    key_len=32,
                )
                full_hash = hashlib.sha256(transcript_digest).digest()
            else:
                premaster = os.urandom(32)
                wrapped = public_key.rsa_encrypt(server_kex_pub.encode("utf-8"), premaster)
                wrapped_premaster = base64.b64encode(wrapped).decode("ascii")
                shared_secret = premaster
                full_hash = hashlib.sha256(transcript_digest + wrapped_premaster.encode("ascii")).digest()

            finish: dict[str, Any] = {
                "type": "CLIENT_FINISH",
                "wrapped_premaster": wrapped_premaster,
            }
            if auth_mode == "cert":
                if not client_cert_pem or not client_key_pem or not isinstance(auth_challenge, dict):
                    raise AuthenticationError("Client certificate and private key are required for cert auth")
                # Sign the challenge together with this session's transcript hash (both
                # ephemeral keys / wrapped premaster, both nonces, the server certificate and
                # the challenge) so the response cannot be relayed into another session.
                finish["auth_response"] = CertificateAuthenticator.sign_challenge(
                    auth_challenge,
                    client_key_pem,
                    client_cert_pem,
                    channel_binding=full_hash,
                )

            send_frame(sock, finish)

            c2s_key, s2c_key = derive_session_keys(shared_secret, full_hash, key_len)
            channel = SecureChannel(
                sock=sock,
                send_key=c2s_key,
                recv_key=s2c_key,
                cipher_algorithm=cipher_alg,
                send_dir="C2S",
                recv_dir="S2C",
            )
            self.channel = channel

            if auth_mode == "password":
                if not username or not password:
                    raise AuthenticationError("Username and password are required for password auth")
                channel.send_record(
                    {
                        "type": "AUTH_PASSWORD",
                        "username": username,
                        "password": password,
                    }
                )

            auth_ok = channel.recv_record()
            if auth_ok.get("type") != "AUTH_OK":
                raise AuthenticationError(auth_ok.get("error", "Authentication rejected by server"))
            self.identity = str(auth_ok["identity"])
            self.suite = str(auth_ok["suite"])
            return auth_ok
        except Exception:
            if self.channel is not None:
                self.channel.close()
                self.channel = None
            else:
                try:
                    sock.close()
                except OSError:
                    pass
            raise

    def _request(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self.channel is None:
            raise ProtocolError("Client is not connected")
        self.channel.send_record(payload)
        resp = self.channel.recv_record()
        if resp.get("type") == "ERROR":
            raise ProtocolError(str(resp.get("error", "Server returned error")))
        return resp

    def ping(self) -> float:
        resp = self._request({"type": "PING"})
        return float(resp["timestamp"])

    def whoami(self) -> dict[str, Any]:
        return self._request({"type": "WHOAMI"})

    def send_message(self, recipient: str, text: str) -> dict[str, Any]:
        return self._request({"type": "MSG", "to": recipient, "text": text})

    def poll_messages(self) -> list[dict[str, Any]]:
        resp = self._request({"type": "POLL_MESSAGES"})
        return list(resp["messages"])

    def upload_file(self, filename: str, data: bytes) -> dict[str, Any]:
        if len(data) > MAX_UPLOAD_BYTES:
            raise ValueError(f"File exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MiB upload limit")
        digest = hashing.hash_hex(data, hashing.SHA_256)
        return self._request(
            {
                "type": "UPLOAD_FILE",
                "filename": filename,
                "content_b64": base64.b64encode(data).decode("ascii"),
                "sha256": digest,
            }
        )

    def download_file(self, filename: str) -> bytes:
        resp = self._request({"type": "DOWNLOAD_FILE", "filename": filename})
        data = base64.b64decode(resp["content_b64"], validate=True)
        expected = str(resp["sha256"])
        if not hashing.verify_hash(data, expected, hashing.SHA_256):
            raise IntegrityError("Downloaded file failed SHA-256 verification")
        return data

    def list_files(self) -> list[dict[str, Any]]:
        resp = self._request({"type": "LIST_FILES"})
        return list(resp["files"])

    def close(self) -> None:
        if self.channel is not None:
            try:
                self.channel.send_record({"type": "QUIT"})
                self.channel.recv_record()
            except Exception:
                pass
            self.channel.close()
            self.channel = None
