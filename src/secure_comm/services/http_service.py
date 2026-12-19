"""Secured HTTP/REST service with hybrid-encrypted payloads, HMAC request signing, and replay protection."""

from __future__ import annotations

import base64
import hmac
import json
import os
import secrets
import threading
import time
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF

from .. import block_cipher, hashing, public_key
from ..auth import PasswordAuthManager
from ..exceptions import AuthenticationError, CryptoSuiteError, IntegrityError

MAX_BODY_BYTES = 16 * 1024 * 1024


def _derive_http_resp_key(hmac_key: bytes, nonce: str) -> bytes:
    return HKDF(
        master=hmac_key,
        key_len=32,
        salt=nonce.encode("utf-8"),
        hashmod=SHA256,
        context=b"scs-http-resp",
    )


def _canonical_signature_input(
    method: str,
    path: str,
    timestamp: str,
    nonce: str,
    raw_body: bytes,
) -> bytes:
    body_hash = hashing.hash_hex(raw_body, hashing.SHA_256)
    return f"{method.upper()}\n{path}\n{timestamp}\n{nonce}\n{body_hash}".encode("utf-8")


class SecureHTTPService:
    """Multi-threaded HTTP API enforcing bearer tokens, HMAC signatures, and anti-replay nonces."""

    def __init__(
        self,
        password_auth: PasswordAuthManager,
        host: str = "127.0.0.1",
        port: int = 0,
        server_keypair: public_key.AsymmetricKeyPair | None = None,
        clock_skew_seconds: int = 60,
    ) -> None:
        self.host = host
        self.password_auth = password_auth
        self.server_keypair = server_keypair or public_key.generate_ecc_keypair("P-256")
        self.clock_skew_seconds = clock_skew_seconds
        self._storage_key = block_cipher.generate_key(block_cipher.AES_256_GCM)

        self._state_lock = threading.Lock()
        self._sessions: dict[str, bytes] = {}
        # (jti, nonce) -> request timestamp; entries older than the skew window are pruned,
        # since such requests are already rejected by the timestamp check.
        self._seen_nonces: dict[tuple[str, str], float] = {}
        self._records: dict[str, tuple[str, block_cipher.CiphertextPacket]] = {}

        service = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def _send_json(self, status: int, body: dict[str, Any]) -> None:
                raw = json.dumps(body, separators=(",", ":")).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _read_body(self) -> bytes | None:
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    length = -1
                if length < 0 or length > MAX_BODY_BYTES:
                    self._send_json(413, {"error": "Request body missing or too large"})
                    return None
                return self.rfile.read(length) if length > 0 else b""

            def _authenticate_signed_request(self, raw_body: bytes) -> tuple[str, str, bytes, str] | None:
                auth_hdr = self.headers.get("Authorization", "")
                if not auth_hdr.startswith("Bearer "):
                    self._send_json(401, {"error": "Missing Bearer token"})
                    return None
                token = auth_hdr[7:].strip()
                try:
                    claims = service.password_auth.verify_token(token)
                except AuthenticationError as exc:
                    self._send_json(401, {"error": str(exc)})
                    return None

                jti = str(claims["jti"])
                sub = str(claims["sub"])
                with service._state_lock:
                    hmac_key = service._sessions.get(jti)
                if hmac_key is None:
                    self._send_json(401, {"error": "Unknown or expired HTTP session"})
                    return None

                ts_hdr = self.headers.get("X-Timestamp", "")
                nonce = self.headers.get("X-Nonce", "").strip()
                sig_hdr = self.headers.get("X-Signature", "").strip()
                if not ts_hdr or not nonce or not sig_hdr:
                    self._send_json(401, {"error": "Missing X-Timestamp, X-Nonce, or X-Signature"})
                    return None
                try:
                    ts_val = float(ts_hdr)
                except ValueError:
                    self._send_json(401, {"error": "Invalid X-Timestamp header"})
                    return None

                if abs(time.time() - ts_val) > service.clock_skew_seconds:
                    self._send_json(401, {"error": "Request timestamp outside allowed window"})
                    return None

                sig_input = _canonical_signature_input(
                    self.command,
                    self.path,
                    ts_hdr,
                    nonce,
                    raw_body,
                )
                if not hashing.verify_hmac(hmac_key, sig_input, sig_hdr, hashing.SHA_256):
                    self._send_json(403, {"error": "HMAC request signature mismatch"})
                    return None

                with service._state_lock:
                    nonce_key = (jti, nonce)
                    if nonce_key in service._seen_nonces:
                        self._send_json(409, {"error": "Replayed request nonce detected"})
                        return None
                    cutoff = time.time() - 2 * service.clock_skew_seconds
                    if len(service._seen_nonces) > 4096:
                        for key in [k for k, t in service._seen_nonces.items() if t < cutoff]:
                            del service._seen_nonces[key]
                    service._seen_nonces[nonce_key] = ts_val

                return sub, jti, hmac_key, nonce

            def do_GET(self) -> None:
                if self.path == "/api/health":
                    self._send_json(
                        200,
                        {
                            "status": "ok",
                            "protocol": "SCS-HTTP/1.0",
                            "server_public_pem": service.server_keypair.public_pem.decode("utf-8"),
                            "server_fingerprint": service.server_keypair.fingerprint,
                        },
                    )
                    return

                auth = self._authenticate_signed_request(b"")
                if auth is None:
                    return
                sub, _jti, hmac_key, nonce = auth
                resp_key = _derive_http_resp_key(hmac_key, nonce)
                aad = f"GET|{self.path}|{nonce}".encode("utf-8")

                if self.path == "/api/records":
                    with service._state_lock:
                        owned = [
                            rid
                            for rid, (owner, _pkt) in service._records.items()
                            if owner == sub
                        ]
                    pkt = block_cipher.encrypt(
                        resp_key,
                        json.dumps({"record_ids": owned}).encode("utf-8"),
                        algorithm=block_cipher.AES_256_GCM,
                        aad=aad,
                    )
                    self._send_json(200, {"packet": pkt.to_dict()})
                    return

                if self.path.startswith("/api/records/"):
                    record_id = self.path.split("/api/records/", 1)[1]
                    with service._state_lock:
                        stored = service._records.get(record_id)
                    if stored is None:
                        self._send_json(404, {"error": "Record not found"})
                        return
                    owner, enc_pkt = stored
                    if owner != sub:
                        self._send_json(403, {"error": "Access denied"})
                        return
                    plain = block_cipher.decrypt(
                        service._storage_key,
                        enc_pkt,
                        aad=f"{record_id}|{owner}".encode("utf-8"),
                    )
                    pkt = block_cipher.encrypt(
                        resp_key,
                        plain,
                        algorithm=block_cipher.AES_256_GCM,
                        aad=aad,
                    )
                    self._send_json(200, {"packet": pkt.to_dict()})
                    return

                self._send_json(404, {"error": "Endpoint not found"})

            def do_POST(self) -> None:
                raw_body = self._read_body()
                if raw_body is None:
                    return
                if self.path == "/api/login":
                    try:
                        req = json.loads(raw_body.decode("utf-8"))
                        creds_bytes = public_key.hybrid_decrypt(
                            service.server_keypair.private_pem,
                            req["envelope"],
                            aad=b"SCS-HTTP-LOGIN",
                        )
                        creds = json.loads(creds_bytes.decode("utf-8"))
                        reply_key = base64.b64decode(creds["reply_key"], validate=True)
                        token = service.password_auth.authenticate(
                            str(creds["username"]),
                            str(creds["password"]),
                        )
                        claims = service.password_auth.verify_token(token)
                    except (KeyError, ValueError, json.JSONDecodeError, IntegrityError) as exc:
                        self._send_json(400, {"error": f"Invalid encrypted login payload: {exc}"})
                        return
                    except AuthenticationError as exc:
                        self._send_json(401, {"error": str(exc)})
                        return

                    hmac_key = os.urandom(32)
                    with service._state_lock:
                        service._sessions[str(claims["jti"])] = hmac_key

                    resp_payload = json.dumps(
                        {
                            "token": token,
                            "hmac_key": base64.b64encode(hmac_key).decode("ascii"),
                            "expires_in": service.password_auth.token_ttl_seconds,
                        }
                    ).encode("utf-8")
                    pkt = block_cipher.encrypt(
                        reply_key,
                        resp_payload,
                        algorithm=block_cipher.AES_256_GCM,
                        aad=b"SCS-HTTP-LOGIN-RESP",
                    )
                    self._send_json(200, {"packet": pkt.to_dict()})
                    return

                if self.path == "/api/records":
                    auth = self._authenticate_signed_request(raw_body)
                    if auth is None:
                        return
                    sub, _jti, hmac_key, nonce = auth
                    try:
                        req = json.loads(raw_body.decode("utf-8"))
                        plain = public_key.hybrid_decrypt(
                            service.server_keypair.private_pem,
                            req["envelope"],
                            aad=f"SCS-HTTP-POST|{nonce}".encode("utf-8"),
                        )
                        record_obj = json.loads(plain.decode("utf-8"))
                    except (KeyError, ValueError, json.JSONDecodeError, IntegrityError) as exc:
                        self._send_json(400, {"error": f"Invalid encrypted record payload: {exc}"})
                        return

                    record_id = uuid.uuid4().hex[:12]
                    stored_payload = json.dumps(
                        {
                            "record_id": record_id,
                            "owner": sub,
                            "title": str(record_obj.get("title", "")),
                            "data": record_obj.get("data"),
                        }
                    ).encode("utf-8")
                    enc_pkt = block_cipher.encrypt(
                        service._storage_key,
                        stored_payload,
                        algorithm=block_cipher.AES_256_GCM,
                        aad=f"{record_id}|{sub}".encode("utf-8"),
                    )
                    with service._state_lock:
                        service._records[record_id] = (sub, enc_pkt)

                    resp_key = _derive_http_resp_key(hmac_key, nonce)
                    resp_pkt = block_cipher.encrypt(
                        resp_key,
                        json.dumps({"record_id": record_id}).encode("utf-8"),
                        algorithm=block_cipher.AES_256_GCM,
                        aad=f"POST|{self.path}|{nonce}".encode("utf-8"),
                    )
                    self._send_json(201, {"packet": resp_pkt.to_dict()})
                    return

                self._send_json(404, {"error": "Endpoint not found"})

        self._httpd = ThreadingHTTPServer((host, port), _Handler)
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        addr, actual_port = self._httpd.server_address
        return f"http://{addr}:{actual_port}"

    def start(self) -> None:
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)


class SecureHTTPClient:
    """HTTP client performing hybrid encryption, HMAC request signing, and AES-GCM response decryption."""

    def __init__(self, base_url: str, expected_server_fingerprint: str | None = None) -> None:
        """Create a client.

        ``expected_server_fingerprint`` pins the server's ECC public key (SHA-256 over its
        DER encoding, obtained out-of-band). When set, a key served by an active MITM on
        ``/api/health`` is rejected before any credentials are encrypted to it.
        """
        self.base_url = base_url.rstrip("/")
        self.expected_server_fingerprint = (
            expected_server_fingerprint.strip().lower() if expected_server_fingerprint else None
        )
        self.server_public_pem: bytes | None = None
        self.server_fingerprint: str | None = None
        self.token: str | None = None
        self.hmac_key: bytes | None = None

    def _raw_request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        req = urllib.request.Request(
            url=f"{self.base_url}{path}",
            data=body,
            method=method,
            headers=headers or {},
        )
        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            err_raw = exc.read().decode("utf-8", errors="replace")
            try:
                err_obj = json.loads(err_raw)
            except json.JSONDecodeError:
                err_obj = {"error": err_raw}
            return exc.code, err_obj

    def fetch_health(self) -> dict[str, Any]:
        status, data = self._raw_request("GET", "/api/health")
        if status != 200:
            raise CryptoSuiteError(f"Health check failed ({status}): {data}")
        served_pem = data["server_public_pem"].encode("utf-8")
        # Recompute the fingerprint locally instead of trusting the server-reported value.
        actual_fp = public_key.public_key_fingerprint(served_pem)
        if self.expected_server_fingerprint is not None and not hmac.compare_digest(
            actual_fp, self.expected_server_fingerprint
        ):
            raise IntegrityError("Server public key does not match the pinned fingerprint (possible MITM)")
        self.server_public_pem = served_pem
        self.server_fingerprint = actual_fp
        return data

    def login(self, username: str, password: str) -> None:
        if self.server_public_pem is None:
            self.fetch_health()
        assert self.server_public_pem is not None
        reply_key = block_cipher.generate_key(block_cipher.AES_256_GCM)
        creds = json.dumps(
            {
                "username": username,
                "password": password,
                "reply_key": base64.b64encode(reply_key).decode("ascii"),
            }
        ).encode("utf-8")
        envelope = public_key.hybrid_encrypt(
            self.server_public_pem,
            creds,
            aad=b"SCS-HTTP-LOGIN",
        )
        body = json.dumps({"envelope": envelope}).encode("utf-8")
        status, data = self._raw_request(
            "POST",
            "/api/login",
            body=body,
            headers={"Content-Type": "application/json"},
        )
        if status != 200:
            raise AuthenticationError(data.get("error", f"Login failed with status {status}"))
        pkt = block_cipher.CiphertextPacket.from_dict(data["packet"])
        plain = block_cipher.decrypt(reply_key, pkt, aad=b"SCS-HTTP-LOGIN-RESP")
        session = json.loads(plain.decode("utf-8"))
        self.token = session["token"]
        self.hmac_key = base64.b64decode(session["hmac_key"], validate=True)

    def signed_headers(
        self,
        method: str,
        path: str,
        raw_body: bytes,
        timestamp: str | None = None,
        nonce: str | None = None,
    ) -> tuple[dict[str, str], str]:
        if not self.token or not self.hmac_key:
            raise AuthenticationError("Client must log in before issuing signed requests")
        ts = timestamp if timestamp is not None else f"{time.time():.3f}"
        req_nonce = nonce if nonce is not None else secrets.token_hex(16)
        sig_input = _canonical_signature_input(method, path, ts, req_nonce, raw_body)
        sig = hashing.compute_hmac_hex(self.hmac_key, sig_input, hashing.SHA_256)
        headers = {
            "Authorization": f"Bearer {self.token}",
            "X-Timestamp": ts,
            "X-Nonce": req_nonce,
            "X-Signature": sig,
            "Content-Type": "application/json",
        }
        return headers, req_nonce

    def create_record(self, title: str, data: Any) -> str:
        if self.server_public_pem is None:
            self.fetch_health()
        assert self.server_public_pem is not None and self.hmac_key is not None
        nonce = secrets.token_hex(16)
        payload = json.dumps({"title": title, "data": data}).encode("utf-8")
        envelope = public_key.hybrid_encrypt(
            self.server_public_pem,
            payload,
            aad=f"SCS-HTTP-POST|{nonce}".encode("utf-8"),
        )
        raw_body = json.dumps({"envelope": envelope}).encode("utf-8")
        headers, _ = self.signed_headers("POST", "/api/records", raw_body, nonce=nonce)
        status, resp = self._raw_request("POST", "/api/records", body=raw_body, headers=headers)
        if status != 201:
            raise CryptoSuiteError(f"POST /api/records failed ({status}): {resp}")
        resp_key = _derive_http_resp_key(self.hmac_key, nonce)
        pkt = block_cipher.CiphertextPacket.from_dict(resp["packet"])
        plain = block_cipher.decrypt(resp_key, pkt, aad=f"POST|/api/records|{nonce}".encode("utf-8"))
        return str(json.loads(plain.decode("utf-8"))["record_id"])

    def get_record(self, record_id: str) -> dict[str, Any]:
        assert self.hmac_key is not None
        path = f"/api/records/{record_id}"
        headers, nonce = self.signed_headers("GET", path, b"")
        status, resp = self._raw_request("GET", path, headers=headers)
        if status != 200:
            raise CryptoSuiteError(f"GET {path} failed ({status}): {resp}")
        resp_key = _derive_http_resp_key(self.hmac_key, nonce)
        pkt = block_cipher.CiphertextPacket.from_dict(resp["packet"])
        plain = block_cipher.decrypt(resp_key, pkt, aad=f"GET|{path}|{nonce}".encode("utf-8"))
        return json.loads(plain.decode("utf-8"))

    def list_records(self) -> list[str]:
        assert self.hmac_key is not None
        path = "/api/records"
        headers, nonce = self.signed_headers("GET", path, b"")
        status, resp = self._raw_request("GET", path, headers=headers)
        if status != 200:
            raise CryptoSuiteError(f"GET {path} failed ({status}): {resp}")
        resp_key = _derive_http_resp_key(self.hmac_key, nonce)
        pkt = block_cipher.CiphertextPacket.from_dict(resp["packet"])
        plain = block_cipher.decrypt(resp_key, pkt, aad=f"GET|{path}|{nonce}".encode("utf-8"))
        return list(json.loads(plain.decode("utf-8"))["record_ids"])
