"""Password-based authentication (SQLite + scrypt + HMAC tokens) and X.509 certificate PKI."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .exceptions import AuthenticationError


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    padding = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + padding)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class PasswordAuthManager:
    """Thread-safe password authentication backed by SQLite, scrypt, and HMAC-SHA256 tokens."""

    def __init__(
        self,
        db_path: str | Path,
        token_secret: bytes | None = None,
        scrypt_n: int = 32768,
        max_attempts: int = 5,
        lockout_seconds: int = 60,
        token_ttl_seconds: int = 3600,
        max_lockout_seconds: int = 3600,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.scrypt_n = scrypt_n
        self.max_attempts = max_attempts
        self.lockout_seconds = lockout_seconds
        self.max_lockout_seconds = max(max_lockout_seconds, lockout_seconds)
        self.token_ttl_seconds = token_ttl_seconds
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self._token_secret = self._load_or_create_secret(token_secret)

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    password_hash BLOB NOT NULL,
                    salt BLOB NOT NULL,
                    scrypt_n INTEGER NOT NULL,
                    role TEXT NOT NULL,
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until REAL NOT NULL DEFAULT 0,
                    lockout_count INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL
                )
                """
            )
            # Upgrade databases created before progressive lockout was introduced.
            columns = {row[1] for row in self._conn.execute("PRAGMA table_info(users)")}
            if "lockout_count" not in columns:
                self._conn.execute(
                    "ALTER TABLE users ADD COLUMN lockout_count INTEGER NOT NULL DEFAULT 0"
                )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS revoked_tokens (
                    jti TEXT PRIMARY KEY,
                    expires_at REAL NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS service_config (
                    key TEXT PRIMARY KEY,
                    value BLOB NOT NULL
                )
                """
            )

    def _load_or_create_secret(self, provided: bytes | None) -> bytes:
        if provided is not None:
            if len(provided) < 16:
                raise ValueError("Token signing secret must be at least 16 bytes")
            return bytes(provided)
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT value FROM service_config WHERE key = 'token_secret'"
            ).fetchone()
            if row is not None:
                return bytes(row["value"])
            secret = os.urandom(32)
            self._conn.execute(
                "INSERT INTO service_config (key, value) VALUES ('token_secret', ?)",
                (secret,),
            )
            return secret

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> PasswordAuthManager:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    @staticmethod
    def _hash_password(password: str, salt: bytes, scrypt_n: int) -> bytes:
        return hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=scrypt_n,
            r=8,
            p=1,
            maxmem=128 * 1024 * 1024,
            dklen=32,
        )

    def register_user(self, username: str, password: str, role: str = "user") -> None:
        """Register a new user after enforcing username and minimum password requirements."""
        clean_user = username.strip()
        if not clean_user or len(clean_user) < 2:
            raise AuthenticationError("Username must be at least 2 characters")
        if len(password) < 8:
            raise AuthenticationError("Password must be at least 8 characters")

        salt = os.urandom(16)
        pw_hash = self._hash_password(password, salt, self.scrypt_n)
        now = _utcnow().timestamp()
        with self._lock:
            try:
                with self._conn:
                    self._conn.execute(
                        """
                        INSERT INTO users (username, password_hash, salt, scrypt_n, role, created_at)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (clean_user, pw_hash, salt, self.scrypt_n, role, now),
                    )
            except sqlite3.IntegrityError as exc:
                raise AuthenticationError(f"User '{clean_user}' already exists") from exc

    def authenticate(
        self,
        username: str,
        password: str,
        now: float | None = None,
    ) -> str:
        """Verify credentials with lockout enforcement and return a signed bearer token."""
        current = _utcnow().timestamp() if now is None else float(now)
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE username = ?",
                (username,),
            ).fetchone()
            if row is None:
                # Perform dummy scrypt work to reduce username-enumeration timing differences.
                self._hash_password(password, b"dummy-salt-00000", self.scrypt_n)
                raise AuthenticationError("Invalid username or password")

            locked_until = float(row["locked_until"])
            if locked_until > current:
                raise AuthenticationError("Account temporarily locked due to failed attempts")

            attempts = int(row["failed_attempts"])
            if locked_until > 0.0:
                # A lock has just expired: grant a fresh window of attempts, but remember how
                # many lockouts occurred so the next lock lasts longer (progressive lockout).
                attempts = 0

            candidate = self._hash_password(password, bytes(row["salt"]), int(row["scrypt_n"]))
            if not hmac.compare_digest(candidate, bytes(row["password_hash"])):
                attempts += 1
                lockouts = int(row["lockout_count"])
                new_locked_until = 0.0
                if attempts >= self.max_attempts:
                    lockouts += 1
                    duration = min(self.lockout_seconds * (2 ** (lockouts - 1)), self.max_lockout_seconds)
                    new_locked_until = current + duration
                with self._conn:
                    self._conn.execute(
                        "UPDATE users SET failed_attempts = ?, locked_until = ?, lockout_count = ? "
                        "WHERE username = ?",
                        (attempts, new_locked_until, lockouts, username),
                    )
                raise AuthenticationError("Invalid username or password")

            with self._conn:
                self._conn.execute(
                    "UPDATE users SET failed_attempts = 0, locked_until = 0, lockout_count = 0 "
                    "WHERE username = ?",
                    (username,),
                )
            return self._issue_token(username, row["role"], current)

    def _issue_token(self, username: str, role: str, issued_at: float) -> str:
        header = {"alg": "HS256", "typ": "SCS-TOKEN"}
        payload = {
            "sub": username,
            "role": role,
            "jti": uuid.uuid4().hex,
            "iat": int(issued_at),
            "exp": int(issued_at) + self.token_ttl_seconds,
        }
        header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        sig = hmac.new(self._token_secret, signing_input, "sha256").digest()
        return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"

    def verify_token(self, token: str, now: float | None = None) -> dict[str, Any]:
        """Verify HMAC signature, expiration, and revocation state of a bearer token."""
        parts = token.split(".")
        if len(parts) != 3:
            raise AuthenticationError("Malformed authentication token")
        header_b64, payload_b64, sig_b64 = parts
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = hmac.new(self._token_secret, signing_input, "sha256").digest()
        try:
            provided_sig = _b64url_decode(sig_b64)
            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except (ValueError, json.JSONDecodeError) as exc:
            raise AuthenticationError("Corrupted token encoding") from exc

        if not hmac.compare_digest(expected_sig, provided_sig):
            raise AuthenticationError("Invalid token signature")

        current = _utcnow().timestamp() if now is None else float(now)
        if float(payload.get("exp", 0)) <= current:
            raise AuthenticationError("Authentication token has expired")

        jti = str(payload.get("jti", ""))
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM revoked_tokens WHERE jti = ?",
                (jti,),
            ).fetchone()
        if row is not None:
            raise AuthenticationError("Authentication token has been revoked")
        return payload

    def revoke_token(self, token: str) -> None:
        """Add a valid token's JTI to the revocation table."""
        payload = self.verify_token(token)
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO revoked_tokens (jti, expires_at) VALUES (?, ?)",
                (payload["jti"], float(payload["exp"])),
            )

    def unlock_user(self, username: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = 0, lockout_count = 0 "
                "WHERE username = ?",
                (username,),
            )

    def list_users(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT username, role, failed_attempts, locked_until, created_at FROM users ORDER BY username"
            ).fetchall()
        return [dict(r) for r in rows]


class LocalCA:
    """Self-contained ECDSA P-256 X.509 Certificate Authority with CRL revocation support."""

    def __init__(
        self,
        ca_dir: Path,
        ca_cert: x509.Certificate,
        ca_key: ec.EllipticCurvePrivateKey | None,
        revoked: dict[str, str],
    ) -> None:
        self.ca_dir = ca_dir
        self.ca_cert = ca_cert
        self._ca_key = ca_key
        self._revoked = revoked

    @property
    def ca_cert_pem(self) -> bytes:
        return self.ca_cert.public_bytes(serialization.Encoding.PEM)

    @property
    def can_sign(self) -> bool:
        """True when the CA private key is loaded (issuing/revoking); False in verify-only mode."""
        return self._ca_key is not None

    def _require_signing_key(self) -> ec.EllipticCurvePrivateKey:
        if self._ca_key is None:
            raise AuthenticationError(
                "This LocalCA was loaded in verify-only mode (no ca_key.pem); "
                "issuing and revoking certificates require the CA private key"
            )
        return self._ca_key

    @property
    def crl_pem(self) -> bytes:
        crl_path = self.ca_dir / "crl.pem"
        if crl_path.is_file():
            return crl_path.read_bytes()
        if self._ca_key is None:
            raise AuthenticationError(f"CRL file not found: {crl_path}")
        return self._rebuild_crl()

    @classmethod
    def create(
        cls,
        ca_dir: str | Path,
        common_name: str = "SCS Local Root CA",
        validity_days: int = 3650,
    ) -> LocalCA:
        """Create a new Root CA keypair, self-signed certificate, and empty CRL."""
        root = Path(ca_dir)
        root.mkdir(parents=True, exist_ok=True)
        ca_key = ec.generate_private_key(ec.SECP256R1())
        now = _utcnow()
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ASU CSE461 Secure Comm Suite"),
                x509.NameAttribute(NameOID.COMMON_NAME, common_name),
            ]
        )
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=validity_days))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )
        (root / "ca_cert.pem").write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
        (root / "ca_key.pem").write_bytes(
            ca_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        (root / "revoked.json").write_text("{}", encoding="utf-8")
        ca = cls(ca_dir=root, ca_cert=ca_cert, ca_key=ca_key, revoked={})
        ca._rebuild_crl()
        return ca

    @classmethod
    def load(cls, ca_dir: str | Path) -> LocalCA:
        """Load the CA for administration (issuing/revoking): requires ca_key.pem."""
        root = Path(ca_dir)
        ca_cert = x509.load_pem_x509_certificate((root / "ca_cert.pem").read_bytes())
        ca_key = serialization.load_pem_private_key(
            (root / "ca_key.pem").read_bytes(),
            password=None,
        )
        if not isinstance(ca_key, ec.EllipticCurvePrivateKey):
            raise AuthenticationError("CA private key must be an EC key")
        revoked_path = root / "revoked.json"
        revoked = json.loads(revoked_path.read_text(encoding="utf-8")) if revoked_path.is_file() else {}
        return cls(ca_dir=root, ca_cert=ca_cert, ca_key=ca_key, revoked=revoked)

    @classmethod
    def load_trust(cls, ca_dir: str | Path) -> LocalCA:
        """Load only the public trust anchor (ca_cert.pem) and the signed CRL (crl.pem).

        Clients, servers and verifiers never need the CA private key: they only check
        signatures made by it. Distribute ca_cert.pem and crl.pem; keep ca_key.pem offline.
        """
        root = Path(ca_dir)
        ca_cert = x509.load_pem_x509_certificate((root / "ca_cert.pem").read_bytes())
        if not (root / "crl.pem").is_file():
            raise AuthenticationError(f"CRL file not found: {root / 'crl.pem'}")
        return cls(ca_dir=root, ca_cert=ca_cert, ca_key=None, revoked={})

    def _rebuild_crl(self) -> bytes:
        ca_key = self._require_signing_key()
        now = _utcnow()
        builder = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(self.ca_cert.subject)
            .last_update(now)
            .next_update(now + timedelta(days=30))
        )
        for serial_str, revoked_iso in self._revoked.items():
            rev_entry = (
                x509.RevokedCertificateBuilder()
                .serial_number(int(serial_str))
                .revocation_date(datetime.fromisoformat(revoked_iso))
                .build()
            )
            builder = builder.add_revoked_certificate(rev_entry)
        crl = builder.sign(ca_key, hashes.SHA256())
        crl_bytes = crl.public_bytes(serialization.Encoding.PEM)
        (self.ca_dir / "crl.pem").write_bytes(crl_bytes)
        return crl_bytes

    def issue_certificate(
        self,
        common_name: str,
        is_server: bool = False,
        validity_days: int = 365,
        san_dns: list[str] | None = None,
        not_before: datetime | None = None,
        not_after: datetime | None = None,
    ) -> tuple[bytes, bytes, int]:
        """Issue a signed end-entity X.509 certificate and EC P-256 private key.

        Server certificates carry a subjectAltName with ``san_dns`` (default: the common
        name). DNS names and IP addresses are both accepted; a certificate that names
        ``localhost`` also covers the loopback addresses 127.0.0.1 and ::1.
        """
        ca_key = self._require_signing_key()
        priv_key = ec.generate_private_key(ec.SECP256R1())
        now = _utcnow()
        start = not_before if not_before is not None else now - timedelta(minutes=1)
        end = not_after if not_after is not None else now + timedelta(days=validity_days)
        serial = x509.random_serial_number()

        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ASU CSE461 Secure Comm Suite"),
                x509.NameAttribute(NameOID.COMMON_NAME, common_name),
            ]
        )
        eku_oids = [ExtendedKeyUsageOID.SERVER_AUTH] if is_server else [ExtendedKeyUsageOID.CLIENT_AUTH]
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self.ca_cert.subject)
            .public_key(priv_key.public_key())
            .serial_number(serial)
            .not_valid_before(start)
            .not_valid_after(end)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=True,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage(eku_oids), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                critical=False,
            )
        )
        if is_server:
            # A server certificate names only the host(s) it was issued for. "localhost" is
            # never added implicitly; otherwise every server certificate from this CA would
            # pass a client's hostname check for localhost. Pass san_dns for extra names.
            dns_names = san_dns or [common_name]
            san_entries: list[x509.GeneralName] = []
            for name in dict.fromkeys(dns_names):
                try:
                    san_entries.append(x509.IPAddress(ipaddress.ip_address(name)))
                except ValueError:
                    san_entries.append(x509.DNSName(name))
            if "localhost" in dns_names:
                # A "localhost" server is also reachable on the loopback addresses.
                for loopback in ("127.0.0.1", "::1"):
                    entry = x509.IPAddress(ipaddress.ip_address(loopback))
                    if entry not in san_entries:
                        san_entries.append(entry)
            builder = builder.add_extension(
                x509.SubjectAlternativeName(san_entries),
                critical=False,
            )

        cert = builder.sign(ca_key, hashes.SHA256())
        cert_pem = cert.public_bytes(serialization.Encoding.PEM)
        key_pem = priv_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        return cert_pem, key_pem, serial

    def revoke_certificate(self, serial_number: int) -> None:
        """Revoke a certificate by serial number and regenerate the signed CRL."""
        self._require_signing_key()
        self._revoked[str(serial_number)] = _utcnow().isoformat()
        (self.ca_dir / "revoked.json").write_text(
            json.dumps(self._revoked, indent=2),
            encoding="utf-8",
        )
        self._rebuild_crl()

    @staticmethod
    def _verify_signature_by_ca(obj: x509.Certificate | x509.CertificateRevocationList, ca_cert: x509.Certificate) -> None:
        ca_pub = ca_cert.public_key()
        try:
            if isinstance(ca_pub, ec.EllipticCurvePublicKey):
                ca_pub.verify(obj.signature, obj.tbs_certificate_bytes if isinstance(obj, x509.Certificate) else obj.tbs_certlist_bytes, ec.ECDSA(obj.signature_hash_algorithm))
            elif isinstance(ca_pub, rsa.RSAPublicKey):
                ca_pub.verify(obj.signature, obj.tbs_certificate_bytes if isinstance(obj, x509.Certificate) else obj.tbs_certlist_bytes, PKCS1v15(), obj.signature_hash_algorithm)
            else:
                raise AuthenticationError("Unsupported CA public key type")
        except InvalidSignature as exc:
            raise AuthenticationError("Certificate or CRL signature failed CA verification") from exc

    @staticmethod
    def _check_hostname(cert: x509.Certificate, hostname: str) -> None:
        """Match the dialled host against the certificate's subjectAltName (no wildcards)."""
        target = hostname.strip().rstrip(".").lower()
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        except x509.ExtensionNotFound as exc:
            raise AuthenticationError("Server certificate has no subjectAltName to match the hostname") from exc
        try:
            target_ip = ipaddress.ip_address(target.strip("[]"))
        except ValueError:
            target_ip = None
        if target_ip is not None:
            matched = target_ip in san.get_values_for_type(x509.IPAddress)
        else:
            matched = target in [n.lower().rstrip(".") for n in san.get_values_for_type(x509.DNSName)]
        if not matched:
            raise AuthenticationError(
                f"Server certificate is not valid for host '{hostname}' (hostname mismatch)"
            )

    @classmethod
    def verify_certificate_against_ca(
        cls,
        cert_pem: bytes,
        ca_cert_pem: bytes,
        crl_pem: bytes | None = None,
        now: datetime | None = None,
        require_server: bool = False,
        require_client: bool = False,
        expected_hostname: str | None = None,
    ) -> dict[str, Any]:
        """Verify an end-entity certificate against a trusted CA certificate and optional CRL.

        ``require_server`` / ``require_client`` enforce the SERVER_AUTH / CLIENT_AUTH
        ExtendedKeyUsage so a certificate issued for one role cannot be used for the other.
        ``expected_hostname`` checks that the certificate was issued for the host the client
        dialled (subjectAltName DNS/IP entries, RFC 9525), so a valid certificate for a
        different server is rejected.
        """
        try:
            cert = x509.load_pem_x509_certificate(cert_pem)
            ca_cert = x509.load_pem_x509_certificate(ca_cert_pem)
        except ValueError as exc:
            raise AuthenticationError(f"Malformed X.509 PEM certificate: {exc}") from exc

        if cert.issuer != ca_cert.subject:
            raise AuthenticationError("Certificate issuer does not match trusted Root CA")

        cls._verify_signature_by_ca(cert, ca_cert)

        current = _utcnow() if now is None else now
        if current < cert.not_valid_before_utc or current > cert.not_valid_after_utc:
            raise AuthenticationError("Certificate is expired or not yet valid")

        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
            if bc.ca:
                raise AuthenticationError("End-entity certificate cannot assert CA=True")
        except x509.ExtensionNotFound as exc:
            raise AuthenticationError("Certificate missing BasicConstraints extension") from exc

        if require_server:
            try:
                eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
                if ExtendedKeyUsageOID.SERVER_AUTH not in eku:
                    raise AuthenticationError("Server certificate missing SERVER_AUTH EKU")
            except x509.ExtensionNotFound as exc:
                raise AuthenticationError("Server certificate missing ExtendedKeyUsage") from exc

        if require_client:
            try:
                eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
                if ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
                    raise AuthenticationError("Client certificate missing CLIENT_AUTH EKU")
            except x509.ExtensionNotFound as exc:
                raise AuthenticationError("Client certificate missing ExtendedKeyUsage") from exc

        if expected_hostname is not None:
            cls._check_hostname(cert, expected_hostname)

        if crl_pem is not None:
            crl = x509.load_pem_x509_crl(crl_pem)
            cls._verify_signature_by_ca(crl, ca_cert)
            if crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None:
                raise AuthenticationError("Certificate has been revoked (present in CRL)")

        cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        common_name = cn_attrs[0].value if cn_attrs else ""
        pub_pem = cert.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return {
            "common_name": common_name,
            "serial_number": cert.serial_number,
            "fingerprint": hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest(),
            "not_before": cert.not_valid_before_utc.isoformat(),
            "not_after": cert.not_valid_after_utc.isoformat(),
            "public_pem": pub_pem,
        }

    def verify_certificate(
        self,
        cert_pem: bytes,
        now: datetime | None = None,
        require_server: bool = False,
        require_client: bool = False,
    ) -> dict[str, Any]:
        """Verify a certificate against this CA and its current CRL."""
        return self.verify_certificate_against_ca(
            cert_pem=cert_pem,
            ca_cert_pem=self.ca_cert_pem,
            crl_pem=self.crl_pem,
            now=now,
            require_server=require_server,
            require_client=require_client,
        )


class CertificateAuthenticator:
    """Challenge-response X.509 client authentication with single-use anti-replay nonces."""

    def __init__(self, ca: LocalCA, challenge_ttl: int = 60) -> None:
        self.ca = ca
        self.challenge_ttl = challenge_ttl
        self._lock = threading.Lock()
        self._pending: dict[str, tuple[int, float]] = {}

    @staticmethod
    def _challenge_transcript(nonce: str, issued_at: int, channel_binding: bytes = b"") -> bytes:
        # The channel binding (the session's handshake transcript hash) ties the signature to
        # this exact key exchange, so a response captured or relayed by a man-in-the-middle
        # cannot be replayed in a different session (identity misbinding / relay attack).
        return f"SCS-CERT-AUTH|{nonce}|{issued_at}|{channel_binding.hex()}".encode("utf-8")

    def create_challenge(self, now: float | None = None) -> dict[str, Any]:
        issued_at = int(_utcnow().timestamp() if now is None else now)
        expires_at = issued_at + self.challenge_ttl
        nonce = secrets.token_hex(32)
        with self._lock:
            # Drop expired, never-answered challenges so the pending table stays bounded.
            stale = [n for n, (_iat, exp) in self._pending.items() if exp < issued_at]
            for n in stale:
                del self._pending[n]
            self._pending[nonce] = (issued_at, float(expires_at))
        return {"nonce": nonce, "issued_at": issued_at, "expires_at": expires_at}

    @classmethod
    def sign_challenge(
        cls,
        challenge: dict[str, Any],
        private_key_pem: bytes,
        cert_pem: bytes,
        channel_binding: bytes = b"",
    ) -> dict[str, Any]:
        """Sign a server challenge (bound to the session transcript) with the client's ECDSA key."""
        priv = serialization.load_pem_private_key(private_key_pem, password=None)
        if not isinstance(priv, ec.EllipticCurvePrivateKey):
            raise AuthenticationError("Expected EC private key for certificate challenge")
        transcript = cls._challenge_transcript(
            str(challenge["nonce"]), int(challenge["issued_at"]), channel_binding
        )
        sig = priv.sign(transcript, ec.ECDSA(hashes.SHA256()))
        return {
            "nonce": challenge["nonce"],
            "issued_at": challenge["issued_at"],
            "cert_pem": cert_pem.decode("utf-8") if isinstance(cert_pem, bytes) else cert_pem,
            "signature": base64.b64encode(sig).decode("ascii"),
        }

    def verify_challenge_response(
        self,
        response: dict[str, Any],
        now: datetime | None = None,
        channel_binding: bytes = b"",
    ) -> dict[str, Any]:
        """Verify certificate chain, revocation, single-use nonce, and ECDSA proof-of-possession.

        ``channel_binding`` must be the verifier's own view of the session transcript hash;
        a signature made over a different session's transcript is rejected.
        """
        try:
            nonce = str(response["nonce"])
            issued_at = int(response["issued_at"])
            cert_pem = response["cert_pem"].encode("utf-8")
            sig = base64.b64decode(response["signature"], validate=True)
        except (KeyError, AttributeError, ValueError, TypeError) as exc:
            raise AuthenticationError(f"Malformed challenge response: {exc}") from exc

        current_dt = _utcnow() if now is None else now
        current_ts = current_dt.timestamp()

        with self._lock:
            pending = self._pending.pop(nonce, None)
        if pending is None:
            raise AuthenticationError("Unknown or replayed authentication challenge nonce")
        expected_issued_at, expires_at = pending
        if issued_at != expected_issued_at:
            raise AuthenticationError("Challenge response does not match the issued challenge")
        if current_ts > expires_at:
            raise AuthenticationError("Authentication challenge expired")

        cert_info = self.ca.verify_certificate(cert_pem, now=current_dt, require_client=True)
        cert = x509.load_pem_x509_certificate(cert_pem)
        pub = cert.public_key()
        transcript = self._challenge_transcript(nonce, issued_at, channel_binding)
        try:
            if not isinstance(pub, ec.EllipticCurvePublicKey):
                raise AuthenticationError("Unsupported client certificate public key type")
            pub.verify(sig, transcript, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature as exc:
            raise AuthenticationError("Challenge signature verification failed") from exc

        return cert_info
