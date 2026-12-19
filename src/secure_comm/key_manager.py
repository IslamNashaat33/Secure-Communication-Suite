"""Encrypted key vault, key lifecycle management, and signed key distribution envelopes."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF

from . import block_cipher, public_key
from .exceptions import IntegrityError, KeyManagementError

_VAULT_FORMAT = "SCS-VAULT-1"
# MAC scope 2 also authenticates the replay cache of consumed key-distribution envelopes.
_MAC_SCOPE = 2
_CANARY_PLAINTEXT = b"SCS-VAULT-VERIFIED-V1"
_CANARY_AAD = b"vault-canary"
DEFAULT_SCRYPT_N = 32768


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _zero_bytearray(buf: bytearray | None) -> None:
    if buf is not None:
        for idx in range(len(buf)):
            buf[idx] = 0


@dataclass
class KeyMetadata:
    """Lifecycle metadata stored for each key inside a KeyVault."""

    key_id: str
    label: str
    key_type: str  # "symmetric" | "asymmetric" | "peer_public"
    algorithm: str
    created_at: str
    expires_at: str | None
    status: str  # "active" | "rotated" | "revoked"
    version: int
    fingerprint: str
    predecessor_id: str | None = None
    revocation_reason: str | None = None


class KeyVault:
    """Passphrase-protected encrypted storage for symmetric, asymmetric, and peer keys."""

    def __init__(
        self,
        path: Path,
        kdf_salt: bytes,
        scrypt_n: int,
        enc_key: bytearray,
        mac_key: bytearray,
        canary: dict[str, str],
        entries: dict[str, dict[str, Any]],
        consumed_envelopes: dict[str, float] | None = None,
    ) -> None:
        self.path = path
        self._kdf_salt = kdf_salt
        self._scrypt_n = scrypt_n
        self._enc_key: bytearray | None = enc_key
        self._mac_key: bytearray | None = mac_key
        self._canary = canary
        self._entries = entries
        # envelope_id -> expiry timestamp of key-distribution envelopes already opened.
        self._consumed_envelopes: dict[str, float] = dict(consumed_envelopes or {})

    @staticmethod
    def _mac_input(entries: dict[str, Any], consumed: dict[str, float], scope: int) -> bytes:
        if scope >= 2:
            return _canonical_json({"entries": entries, "consumed_envelopes": consumed})
        return _canonical_json(entries)  # vaults written before the replay cache existed

    @staticmethod
    def _derive_vault_keys(passphrase: str, salt: bytes, scrypt_n: int) -> tuple[bytearray, bytearray]:
        if not passphrase:
            raise KeyManagementError("Vault passphrase must not be empty")
        master = hashlib.scrypt(
            passphrase.encode("utf-8"),
            salt=salt,
            n=scrypt_n,
            r=8,
            p=1,
            maxmem=128 * 1024 * 1024,
            dklen=32,
        )
        enc_key = HKDF(master, 32, salt=salt, hashmod=SHA256, context=b"scs-vault-enc")
        mac_key = HKDF(master, 32, salt=salt, hashmod=SHA256, context=b"scs-vault-mac")
        return bytearray(enc_key), bytearray(mac_key)

    @classmethod
    def create(
        cls,
        path: str | Path,
        passphrase: str,
        scrypt_n: int = DEFAULT_SCRYPT_N,
        overwrite: bool = False,
    ) -> KeyVault:
        """Initialize and persist a new encrypted KeyVault."""
        vault_path = Path(path)
        if vault_path.exists() and not overwrite:
            raise KeyManagementError(f"Vault already exists at {vault_path}")
        vault_path.parent.mkdir(parents=True, exist_ok=True)

        salt = os.urandom(16)
        enc_key, mac_key = cls._derive_vault_keys(passphrase, salt, scrypt_n)
        canary_pkt = block_cipher.encrypt(
            bytes(enc_key),
            _CANARY_PLAINTEXT,
            algorithm=block_cipher.AES_256_GCM,
            aad=_CANARY_AAD,
        )
        vault = cls(
            path=vault_path,
            kdf_salt=salt,
            scrypt_n=scrypt_n,
            enc_key=enc_key,
            mac_key=mac_key,
            canary=canary_pkt.to_dict(),
            entries={},
        )
        vault._save()
        return vault

    @classmethod
    def open(cls, path: str | Path, passphrase: str) -> KeyVault:
        """Open an existing KeyVault, verifying passphrase and vault MAC integrity."""
        vault_path = Path(path)
        if not vault_path.is_file():
            raise KeyManagementError(f"Vault file not found: {vault_path}")

        try:
            raw = json.loads(vault_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise KeyManagementError(f"Failed to read vault file: {exc}") from exc

        if raw.get("format") != _VAULT_FORMAT:
            raise KeyManagementError("Unsupported vault format")

        try:
            kdf = raw["kdf"]
            salt = base64.b64decode(kdf["salt"], validate=True)
            scrypt_n = int(kdf["n"])
            canary_dict = raw["canary"]
            entries = raw["entries"]
            stored_mac = raw["vault_mac"]
            mac_scope = int(raw.get("mac_scope", 1))
            consumed = {str(k): float(v) for k, v in raw.get("consumed_envelopes", {}).items()}
        except (KeyError, ValueError, TypeError) as exc:
            raise KeyManagementError(f"Corrupted vault structure: {exc}") from exc

        enc_key, mac_key = cls._derive_vault_keys(passphrase, salt, scrypt_n)

        try:
            canary_pkt = block_cipher.CiphertextPacket.from_dict(canary_dict)
            verified = block_cipher.decrypt(bytes(enc_key), canary_pkt, aad=_CANARY_AAD)
        except IntegrityError as exc:
            _zero_bytearray(enc_key)
            _zero_bytearray(mac_key)
            raise KeyManagementError("Invalid vault passphrase or corrupted canary") from exc

        if not hmac.compare_digest(verified, _CANARY_PLAINTEXT):
            _zero_bytearray(enc_key)
            _zero_bytearray(mac_key)
            raise KeyManagementError("Vault canary mismatch")

        expected_mac = hmac.new(
            bytes(mac_key), cls._mac_input(entries, consumed, mac_scope), "sha256"
        ).hexdigest()
        if not hmac.compare_digest(expected_mac, str(stored_mac)):
            _zero_bytearray(enc_key)
            _zero_bytearray(mac_key)
            raise KeyManagementError("Vault integrity MAC check failed (metadata or entries modified)")

        return cls(
            path=vault_path,
            kdf_salt=salt,
            scrypt_n=scrypt_n,
            enc_key=enc_key,
            mac_key=mac_key,
            canary=canary_dict,
            entries=entries,
            consumed_envelopes=consumed,
        )

    def _ensure_unlocked(self) -> tuple[bytes, bytes]:
        if self._enc_key is None or self._mac_key is None:
            raise KeyManagementError("Vault is locked")
        return bytes(self._enc_key), bytes(self._mac_key)

    def lock(self) -> None:
        """Zero derived vault encryption and MAC keys in memory."""
        _zero_bytearray(self._enc_key)
        _zero_bytearray(self._mac_key)
        self._enc_key = None
        self._mac_key = None

    def _save(self) -> None:
        _, mac_key = self._ensure_unlocked()
        now_ts = time.time()
        self._consumed_envelopes = {
            env_id: exp for env_id, exp in self._consumed_envelopes.items() if exp >= now_ts
        }
        vault_mac = hmac.new(
            mac_key, self._mac_input(self._entries, self._consumed_envelopes, _MAC_SCOPE), "sha256"
        ).hexdigest()
        payload = {
            "format": _VAULT_FORMAT,
            "kdf": {
                "name": "scrypt",
                "salt": base64.b64encode(self._kdf_salt).decode("ascii"),
                "n": self._scrypt_n,
                "r": 8,
                "p": 1,
            },
            "canary": self._canary,
            "entries": self._entries,
            "consumed_envelopes": self._consumed_envelopes,
            "mac_scope": _MAC_SCOPE,
            "vault_mac": vault_mac,
        }
        tmp_path = self.path.with_name(f".{self.path.name}.{uuid.uuid4().hex}.tmp")
        tmp_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(tmp_path, self.path)

    @staticmethod
    def _entry_aad(meta: KeyMetadata) -> bytes:
        return f"{meta.key_id}|{meta.key_type}|{meta.algorithm}|{meta.version}".encode("utf-8")

    def _next_version_for_label(self, label: str) -> int:
        versions = [
            entry["metadata"]["version"]
            for entry in self._entries.values()
            if entry["metadata"]["label"] == label
        ]
        return (max(versions) + 1) if versions else 1

    def generate_symmetric_key(
        self,
        label: str,
        algorithm: str = block_cipher.AES_256_GCM,
        ttl_days: int | None = 90,
        predecessor_id: str | None = None,
    ) -> KeyMetadata:
        """Generate, encrypt, and store a new symmetric key in the vault."""
        enc_key, _ = self._ensure_unlocked()
        raw_key = block_cipher.generate_key(algorithm)
        key_id = uuid.uuid4().hex[:16]
        now = _utcnow()
        expires = (now + timedelta(days=ttl_days)).isoformat() if ttl_days is not None else None
        meta = KeyMetadata(
            key_id=key_id,
            label=label,
            key_type="symmetric",
            algorithm=algorithm,
            created_at=now.isoformat(),
            expires_at=expires,
            status="active",
            version=self._next_version_for_label(label),
            fingerprint=hashlib.sha256(raw_key).hexdigest(),
            predecessor_id=predecessor_id,
        )
        secret_pkt = block_cipher.encrypt(
            enc_key,
            raw_key,
            algorithm=block_cipher.AES_256_GCM,
            aad=self._entry_aad(meta),
        )
        self._entries[key_id] = {
            "metadata": asdict(meta),
            "secret": secret_pkt.to_dict(),
            "public_pem": None,
        }
        self._save()
        return meta

    def generate_asymmetric_keypair(
        self,
        label: str,
        algorithm: str = "RSA-2048",
        ttl_days: int | None = 365,
        predecessor_id: str | None = None,
    ) -> KeyMetadata:
        """Generate, encrypt, and store an RSA or ECC keypair in the vault."""
        enc_key, _ = self._ensure_unlocked()
        norm = algorithm.upper()
        if norm in ("ECC-P256", "ECC-P-256", "P-256", "ECC"):
            pair = public_key.generate_ecc_keypair("P-256")
        elif norm in ("ECC-P384", "ECC-P-384", "P-384"):
            pair = public_key.generate_ecc_keypair("P-384")
        elif norm in ("RSA-2048", "RSA"):
            pair = public_key.generate_rsa_keypair(2048)
        elif norm == "RSA-3072":
            pair = public_key.generate_rsa_keypair(3072)
        else:
            raise ValueError(f"Unsupported asymmetric key algorithm '{algorithm}'")

        key_id = uuid.uuid4().hex[:16]
        now = _utcnow()
        expires = (now + timedelta(days=ttl_days)).isoformat() if ttl_days is not None else None
        meta = KeyMetadata(
            key_id=key_id,
            label=label,
            key_type="asymmetric",
            algorithm=pair.algorithm,
            created_at=now.isoformat(),
            expires_at=expires,
            status="active",
            version=self._next_version_for_label(label),
            fingerprint=pair.fingerprint,
            predecessor_id=predecessor_id,
        )
        secret_pkt = block_cipher.encrypt(
            enc_key,
            pair.private_pem,
            algorithm=block_cipher.AES_256_GCM,
            aad=self._entry_aad(meta),
        )
        self._entries[key_id] = {
            "metadata": asdict(meta),
            "secret": secret_pkt.to_dict(),
            "public_pem": pair.public_pem.decode("utf-8"),
        }
        self._save()
        return meta

    def _get_entry(self, key_id: str) -> tuple[dict[str, Any], KeyMetadata]:
        self._ensure_unlocked()
        entry = self._entries.get(key_id)
        if entry is None:
            raise KeyManagementError(f"Key '{key_id}' not found")
        return entry, KeyMetadata(**entry["metadata"])

    @staticmethod
    def _check_usable(meta: KeyMetadata, allow_rotated: bool = False) -> None:
        if meta.status == "revoked":
            raise KeyManagementError(f"Key '{meta.key_id}' is revoked")
        if meta.status == "rotated" and not allow_rotated:
            raise KeyManagementError(f"Key '{meta.key_id}' has been rotated")
        if meta.expires_at is not None and not allow_rotated:
            exp = datetime.fromisoformat(meta.expires_at)
            if _utcnow() > exp:
                raise KeyManagementError(f"Key '{meta.key_id}' is expired")

    def get_metadata(self, key_id: str) -> KeyMetadata:
        _, meta = self._get_entry(key_id)
        return meta

    def list_keys(self, status: str | None = None) -> list[KeyMetadata]:
        self._ensure_unlocked()
        items = [KeyMetadata(**e["metadata"]) for e in self._entries.values()]
        if status is not None:
            items = [m for m in items if m.status == status]
        return sorted(items, key=lambda m: (m.created_at, m.key_id))

    def get_symmetric_key(self, key_id: str, allow_rotated: bool = False) -> bytes:
        """Decrypt and return raw symmetric key bytes."""
        enc_key, _ = self._ensure_unlocked()
        entry, meta = self._get_entry(key_id)
        if meta.key_type != "symmetric":
            raise KeyManagementError(f"Key '{key_id}' is not a symmetric key")
        self._check_usable(meta, allow_rotated=allow_rotated)
        pkt = block_cipher.CiphertextPacket.from_dict(entry["secret"])
        return block_cipher.decrypt(enc_key, pkt, aad=self._entry_aad(meta))

    def get_keypair(
        self,
        key_id: str,
        allow_rotated: bool = False,
    ) -> public_key.AsymmetricKeyPair:
        """Decrypt and return an AsymmetricKeyPair."""
        enc_key, _ = self._ensure_unlocked()
        entry, meta = self._get_entry(key_id)
        if meta.key_type != "asymmetric":
            raise KeyManagementError(f"Key '{key_id}' is not an asymmetric keypair")
        self._check_usable(meta, allow_rotated=allow_rotated)
        pkt = block_cipher.CiphertextPacket.from_dict(entry["secret"])
        private_pem = block_cipher.decrypt(enc_key, pkt, aad=self._entry_aad(meta))
        public_pem = entry["public_pem"].encode("utf-8")
        return public_key.AsymmetricKeyPair(
            algorithm=meta.algorithm,
            private_pem=private_pem,
            public_pem=public_pem,
            fingerprint=meta.fingerprint,
        )

    def rotate_key(self, key_id: str) -> KeyMetadata:
        """Create a successor key with incremented version and mark the predecessor rotated."""
        entry, old_meta = self._get_entry(key_id)
        if old_meta.status == "revoked":
            raise KeyManagementError(f"Cannot rotate revoked key '{key_id}'")
        if old_meta.key_type == "peer_public":
            raise KeyManagementError("Peer public keys cannot be locally rotated")

        if old_meta.key_type == "symmetric":
            new_meta = self.generate_symmetric_key(
                label=old_meta.label,
                algorithm=old_meta.algorithm,
                predecessor_id=old_meta.key_id,
            )
        else:
            new_meta = self.generate_asymmetric_keypair(
                label=old_meta.label,
                algorithm=old_meta.algorithm,
                predecessor_id=old_meta.key_id,
            )

        entry["metadata"]["status"] = "rotated"
        self._save()
        return new_meta

    def revoke_key(self, key_id: str, reason: str = "compromised or retired") -> KeyMetadata:
        """Mark a key permanently revoked and persist immediately."""
        entry, meta = self._get_entry(key_id)
        entry["metadata"]["status"] = "revoked"
        entry["metadata"]["revocation_reason"] = reason
        self._save()
        return KeyMetadata(**entry["metadata"])

    def export_public_bundle(self, key_id: str) -> dict[str, Any]:
        """Export a public key bundle (never exports private or symmetric secrets)."""
        entry, meta = self._get_entry(key_id)
        if meta.key_type not in ("asymmetric", "peer_public") or not entry["public_pem"]:
            raise KeyManagementError(f"Key '{key_id}' has no public key to export")
        return {
            "key_id": meta.key_id,
            "label": meta.label,
            "algorithm": meta.algorithm,
            "fingerprint": meta.fingerprint,
            "public_pem": entry["public_pem"],
            "created_at": meta.created_at,
            "expires_at": meta.expires_at,
            "status": meta.status,
        }

    def import_peer_public_key(
        self,
        label: str,
        public_pem: bytes | str,
        expected_fingerprint: str | None = None,
    ) -> KeyMetadata:
        """Verify and import a peer's public key, optionally checking its out-of-band fingerprint."""
        self._ensure_unlocked()
        pem_bytes = public_pem.encode("utf-8") if isinstance(public_pem, str) else public_pem
        alg = public_key.detect_key_algorithm(pem_bytes)
        fp = public_key.public_key_fingerprint(pem_bytes)
        if expected_fingerprint is not None:
            if not hmac.compare_digest(fp.lower(), expected_fingerprint.strip().lower()):
                raise KeyManagementError("Peer public key fingerprint mismatch")

        key_id = uuid.uuid4().hex[:16]
        now = _utcnow()
        meta = KeyMetadata(
            key_id=key_id,
            label=label,
            key_type="peer_public",
            algorithm=alg,
            created_at=now.isoformat(),
            expires_at=None,
            status="active",
            version=self._next_version_for_label(label),
            fingerprint=fp,
        )
        self._entries[key_id] = {
            "metadata": asdict(meta),
            "secret": None,
            "public_pem": pem_bytes.decode("utf-8"),
        }
        self._save()
        return meta

    def import_symmetric_key(
        self,
        label: str,
        raw_key: bytes,
        algorithm: str = block_cipher.AES_256_GCM,
        ttl_days: int | None = 90,
    ) -> KeyMetadata:
        """Store an externally received symmetric key (e.g. from a distribution envelope)."""
        enc_key, _ = self._ensure_unlocked()
        expected_len = block_cipher.key_size(algorithm)
        if len(raw_key) != expected_len:
            raise KeyManagementError(f"{algorithm} requires a {expected_len}-byte key")
        key_id = uuid.uuid4().hex[:16]
        now = _utcnow()
        expires = (now + timedelta(days=ttl_days)).isoformat() if ttl_days is not None else None
        meta = KeyMetadata(
            key_id=key_id,
            label=label,
            key_type="symmetric",
            algorithm=algorithm,
            created_at=now.isoformat(),
            expires_at=expires,
            status="active",
            version=self._next_version_for_label(label),
            fingerprint=hashlib.sha256(raw_key).hexdigest(),
        )
        secret_pkt = block_cipher.encrypt(
            enc_key,
            bytes(raw_key),
            algorithm=block_cipher.AES_256_GCM,
            aad=self._entry_aad(meta),
        )
        self._entries[key_id] = {
            "metadata": asdict(meta),
            "secret": secret_pkt.to_dict(),
            "public_pem": None,
        }
        self._save()
        return meta

    def get_peer_public_key(self, key_id: str) -> bytes:
        entry, meta = self._get_entry(key_id)
        self._check_usable(meta)
        if not entry["public_pem"]:
            raise KeyManagementError(f"Key '{key_id}' has no public PEM")
        return entry["public_pem"].encode("utf-8")

    def create_key_distribution_envelope(
        self,
        session_key: bytes,
        sender_signing_key_id: str,
        recipient_public_pem: bytes,
        purpose: str = "session",
        ttl_seconds: int = 300,
    ) -> dict[str, Any]:
        """Hybrid-encrypt a session key to a recipient and sign the distribution envelope."""
        sender_pair = self.get_keypair(sender_signing_key_id)
        now = int(time.time())
        meta = {
            "envelope_id": uuid.uuid4().hex,
            "sender_key_id": sender_signing_key_id,
            "sender_fingerprint": sender_pair.fingerprint,
            "recipient_fingerprint": public_key.public_key_fingerprint(recipient_public_pem),
            "purpose": purpose,
            "issued_at": now,
            "expires_at": now + ttl_seconds,
            "nonce": secrets.token_hex(16),
        }
        meta_bytes = _canonical_json(meta)
        encrypted_payload = public_key.hybrid_encrypt(
            recipient_public_pem,
            session_key,
            aad=meta_bytes,
        )
        signed_body = _canonical_json(
            {"metadata": meta, "encrypted_payload": encrypted_payload}
        )
        signature = public_key.sign_data(sender_pair.private_pem, signed_body)
        return {
            "metadata": meta,
            "encrypted_payload": encrypted_payload,
            "signature": base64.b64encode(signature).decode("ascii"),
        }

    def open_key_distribution_envelope(
        self,
        envelope: dict[str, Any],
        recipient_key_id: str,
        sender_public_pem: bytes,
        now: float | None = None,
    ) -> tuple[bytes, dict[str, Any]]:
        """Verify sender signature, expiry, and recipient binding, then unwrap session key."""
        try:
            meta = envelope["metadata"]
            encrypted_payload = envelope["encrypted_payload"]
            signature = base64.b64decode(envelope["signature"], validate=True)
        except (KeyError, ValueError, TypeError) as exc:
            raise IntegrityError(f"Malformed key distribution envelope: {exc}") from exc

        signed_body = _canonical_json(
            {"metadata": meta, "encrypted_payload": encrypted_payload}
        )
        if not public_key.verify_signature(sender_public_pem, signed_body, signature):
            raise IntegrityError("Key distribution envelope signature verification failed")

        expected_sender_fp = public_key.public_key_fingerprint(sender_public_pem)
        if not hmac.compare_digest(str(meta.get("sender_fingerprint", "")), expected_sender_fp):
            raise IntegrityError("Sender public key fingerprint mismatch")

        current_ts = time.time() if now is None else float(now)
        try:
            issued_at = float(meta["issued_at"])
            expires_at = float(meta["expires_at"])
            envelope_id = str(meta["envelope_id"])
            if len(bytes.fromhex(str(meta["nonce"]))) < 16:
                raise ValueError("envelope nonce shorter than 128 bits")
        except (KeyError, ValueError, TypeError) as exc:
            raise IntegrityError(f"Malformed key distribution envelope metadata: {exc}") from exc
        if current_ts < issued_at - 30 or current_ts > expires_at:
            raise KeyManagementError("Key distribution envelope is expired or not yet valid")
        if envelope_id in self._consumed_envelopes:
            raise KeyManagementError("Key distribution envelope has already been used (replay)")

        recipient_pair = self.get_keypair(recipient_key_id)
        if not hmac.compare_digest(
            str(meta.get("recipient_fingerprint", "")),
            recipient_pair.fingerprint,
        ):
            raise KeyManagementError("Envelope is addressed to a different recipient key")

        session_key = public_key.hybrid_decrypt(
            recipient_pair.private_pem,
            encrypted_payload,
            aad=_canonical_json(meta),
        )
        # Remember the envelope until it expires so the same envelope cannot be opened twice.
        self._consumed_envelopes[envelope_id] = expires_at
        self._save()
        return session_key, meta
