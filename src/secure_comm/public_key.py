"""Asymmetric cryptography (RSA-2048/3072 OAEP/PSS, ECC P-256 ECDH/ECDSA) and hybrid encryption."""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from typing import Any

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF
from Crypto.PublicKey import ECC, RSA
from Crypto.Random import get_random_bytes
from Crypto.Signature import DSS, pss

from .block_cipher import AES_256_GCM, CiphertextPacket, decrypt, encrypt
from .exceptions import IntegrityError

RSA_SCHEME = "RSA-OAEP-AES256-GCM"
ECC_SCHEME = "ECDHE-P256-HKDF-AES256-GCM"


@dataclass(frozen=True)
class AsymmetricKeyPair:
    """Container for PEM-encoded asymmetric key material and its SHA-256 fingerprint."""

    algorithm: str
    private_pem: bytes
    public_pem: bytes
    fingerprint: str


def _import_any_public_key(public_pem: bytes) -> tuple[str, Any]:
    text = public_pem.decode("utf-8") if isinstance(public_pem, bytes) else public_pem
    try:
        key = RSA.import_key(text)
        return "RSA", key.public_key()
    except (ValueError, IndexError, TypeError):
        pass
    try:
        key = ECC.import_key(text)
        return _ecc_alg_label(key.curve), key.public_key()
    except (ValueError, IndexError, TypeError) as exc:
        raise ValueError("Unsupported or malformed public key PEM") from exc


def _import_any_private_key(private_pem: bytes) -> tuple[str, Any]:
    text = private_pem.decode("utf-8") if isinstance(private_pem, bytes) else private_pem
    try:
        key = RSA.import_key(text)
        if not key.has_private():
            raise ValueError("RSA key does not contain private material")
        return "RSA", key
    except (ValueError, IndexError, TypeError):
        pass
    try:
        key = ECC.import_key(text)
        if not key.has_private():
            raise ValueError("ECC key does not contain private material")
        return _ecc_alg_label(key.curve), key
    except (ValueError, IndexError, TypeError) as exc:
        raise ValueError("Unsupported or malformed private key PEM") from exc


def _ecc_alg_label(curve_name: str) -> str:
    normalized = curve_name.upper()
    if "256" in normalized:
        return "ECC-P256"
    if "384" in normalized:
        return "ECC-P384"
    return f"ECC-{curve_name}"


def _ecc_coord_size(key: ECC.EccKey) -> int:
    return (key.pointQ.size_in_bits() + 7) // 8


def public_key_fingerprint(public_pem: bytes) -> str:
    """Compute SHA-256 hex fingerprint over canonical DER encoding of a public key."""
    _alg, pub_key = _import_any_public_key(public_pem)
    der = pub_key.export_key(format="DER")
    return hashlib.sha256(der).hexdigest()


def public_key_from_private(private_pem: bytes) -> bytes:
    """Return the PEM-encoded public key that matches a private RSA or ECC key."""
    _alg, key = _import_any_private_key(private_pem)
    exported = key.public_key().export_key(format="PEM")
    return exported.encode("utf-8") if isinstance(exported, str) else exported


def detect_key_algorithm(pem: bytes) -> str:
    """Identify whether a PEM key is RSA or ECC."""
    try:
        alg, _ = _import_any_public_key(pem)
        return alg
    except ValueError:
        alg, _ = _import_any_private_key(pem)
        return alg


def generate_rsa_keypair(bits: int = 2048) -> AsymmetricKeyPair:
    """Generate an RSA keypair with minimum 2048-bit modulus."""
    if bits < 2048:
        raise ValueError("RSA modulus must be at least 2048 bits")
    key = RSA.generate(bits)
    private_pem = key.export_key(format="PEM")
    public_pem = key.public_key().export_key(format="PEM")
    if isinstance(private_pem, str):
        private_pem = private_pem.encode("utf-8")
    if isinstance(public_pem, str):
        public_pem = public_pem.encode("utf-8")
    return AsymmetricKeyPair(
        algorithm=f"RSA-{bits}",
        private_pem=private_pem,
        public_pem=public_pem,
        fingerprint=public_key_fingerprint(public_pem),
    )


def rsa_encrypt(public_pem: bytes, plaintext: bytes) -> bytes:
    """Encrypt small payloads (such as symmetric keys) with RSA-OAEP (SHA-256)."""
    pub = RSA.import_key(public_pem)
    cipher = PKCS1_OAEP.new(pub, hashAlgo=SHA256)
    try:
        return cipher.encrypt(plaintext)
    except ValueError as exc:
        raise ValueError(f"RSA-OAEP encryption failed (payload may exceed limit): {exc}") from exc


def rsa_decrypt(private_pem: bytes, ciphertext: bytes) -> bytes:
    """Decrypt an RSA-OAEP (SHA-256) ciphertext."""
    priv = RSA.import_key(private_pem)
    if not priv.has_private():
        raise ValueError("Private RSA key is required for decryption")
    cipher = PKCS1_OAEP.new(priv, hashAlgo=SHA256)
    try:
        return cipher.decrypt(ciphertext)
    except (ValueError, TypeError) as exc:
        raise IntegrityError(f"RSA-OAEP decryption failed: {exc}") from exc


def rsa_sign(private_pem: bytes, message: bytes) -> bytes:
    """Sign a message using RSA-PSS with SHA-256."""
    priv = RSA.import_key(private_pem)
    if not priv.has_private():
        raise ValueError("Private RSA key is required for signing")
    digest = SHA256.new(message)
    return pss.new(priv).sign(digest)


def rsa_verify(public_pem: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an RSA-PSS (SHA-256) signature."""
    pub = RSA.import_key(public_pem).public_key()
    digest = SHA256.new(message)
    try:
        pss.new(pub).verify(digest, signature)
        return True
    except (ValueError, TypeError):
        return False


def generate_ecc_keypair(curve: str = "P-256") -> AsymmetricKeyPair:
    """Generate an ECC keypair (default NIST P-256)."""
    if curve not in {"P-256", "P-384"}:
        raise ValueError(f"Unsupported ECC curve '{curve}'. Expected 'P-256' or 'P-384'")
    key = ECC.generate(curve=curve)
    private_pem = key.export_key(format="PEM").encode("utf-8")
    public_pem = key.public_key().export_key(format="PEM").encode("utf-8")
    return AsymmetricKeyPair(
        algorithm=f"ECC-{curve}",
        private_pem=private_pem,
        public_pem=public_pem,
        fingerprint=public_key_fingerprint(public_pem),
    )


def ecdh_derive_shared_key(
    private_pem: bytes,
    peer_public_pem: bytes,
    salt: bytes,
    info: bytes = b"scs-ecdh-v1",
    key_len: int = 32,
) -> bytes:
    """Perform ECDH scalar multiplication and derive a symmetric key via HKDF-SHA256."""
    priv = ECC.import_key(private_pem)
    if not priv.has_private():
        raise ValueError("Private ECC key is required for ECDH")
    pub = ECC.import_key(peer_public_pem)
    if priv.curve != pub.curve:
        raise IntegrityError(f"ECDH curve mismatch: {priv.curve} vs {pub.curve}")
    if pub.pointQ.is_point_at_infinity():
        raise IntegrityError("Peer ECC public point is at infinity")

    shared_point = pub.pointQ * priv.d
    if shared_point.is_point_at_infinity():
        raise IntegrityError("Derived ECDH shared point is at infinity")

    coord_bytes = _ecc_coord_size(priv)
    shared_x = int(shared_point.x).to_bytes(coord_bytes, "big")
    return HKDF(
        master=shared_x,
        key_len=key_len,
        salt=salt,
        hashmod=SHA256,
        context=info,
    )


def ecc_sign(private_pem: bytes, message: bytes) -> bytes:
    """Sign a message with deterministic ECDSA (RFC 6979 nonces, SHA-256, DER-encoded).

    Deriving the per-signature nonce k deterministically from the private key and message
    removes the catastrophic failure mode of randomized ECDSA, where a repeated or biased
    k from a weak RNG leaks the private key. Signatures verify with any standard ECDSA
    (FIPS 186-5) verifier.
    """
    priv = ECC.import_key(private_pem)
    if not priv.has_private():
        raise ValueError("Private ECC key is required for signing")
    digest = SHA256.new(message)
    signer = DSS.new(priv, "deterministic-rfc6979", encoding="der")
    return signer.sign(digest)


def ecc_verify(public_pem: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a DER-encoded ECDSA (SHA-256) signature."""
    pub = ECC.import_key(public_pem).public_key()
    digest = SHA256.new(message)
    verifier = DSS.new(pub, "fips-186-3", encoding="der")
    try:
        verifier.verify(digest, signature)
        return True
    except (ValueError, TypeError):
        return False


def sign_data(private_pem: bytes, message: bytes) -> bytes:
    """Sign data using the algorithm implied by the private PEM key."""
    alg, _ = _import_any_private_key(private_pem)
    if alg == "RSA":
        return rsa_sign(private_pem, message)
    return ecc_sign(private_pem, message)


def verify_signature(public_pem: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a signature using the algorithm implied by the public PEM key."""
    alg, _ = _import_any_public_key(public_pem)
    if alg == "RSA":
        return rsa_verify(public_pem, message, signature)
    return ecc_verify(public_pem, message, signature)


def hybrid_encrypt(
    recipient_public_pem: bytes,
    plaintext: bytes,
    aad: bytes = b"",
) -> dict[str, Any]:
    """Encrypt arbitrarily sized data using RSA-OAEP or ephemeral ECDH + AES-256-GCM."""
    alg, _pub = _import_any_public_key(recipient_public_pem)

    if alg == "RSA":
        dek = get_random_bytes(32)
        wrapped_key = rsa_encrypt(recipient_public_pem, dek)
        wrapped_digest = hashlib.sha256(wrapped_key).digest()
        bound_aad = b"HYBRID-RSA|" + wrapped_digest + b"|" + aad
        packet = encrypt(dek, plaintext, algorithm=AES_256_GCM, aad=bound_aad)
        return {
            "scheme": RSA_SCHEME,
            "wrapped_key": base64.b64encode(wrapped_key).decode("ascii"),
            "packet": packet.to_dict(),
        }

    curve = "P-384" if "384" in alg else "P-256"
    ephemeral = generate_ecc_keypair(curve=curve)
    salt = get_random_bytes(16)
    dek = ecdh_derive_shared_key(
        ephemeral.private_pem,
        recipient_public_pem,
        salt=salt,
        info=b"scs-hybrid-v1",
        key_len=32,
    )
    bound_aad = b"HYBRID-ECC|" + ephemeral.public_pem + b"|" + salt + b"|" + aad
    packet = encrypt(dek, plaintext, algorithm=AES_256_GCM, aad=bound_aad)
    return {
        "scheme": ECC_SCHEME,
        "ephemeral_public_pem": ephemeral.public_pem.decode("utf-8"),
        "salt": base64.b64encode(salt).decode("ascii"),
        "packet": packet.to_dict(),
    }


def hybrid_decrypt(
    recipient_private_pem: bytes,
    envelope: dict[str, Any],
    aad: bytes = b"",
) -> bytes:
    """Decrypt a hybrid encryption envelope produced by hybrid_encrypt."""
    try:
        scheme = envelope["scheme"]
        packet = CiphertextPacket.from_dict(envelope["packet"])
    except (KeyError, TypeError) as exc:
        raise IntegrityError(f"Malformed hybrid envelope: {exc}") from exc

    alg, _priv = _import_any_private_key(recipient_private_pem)

    if scheme == RSA_SCHEME:
        if alg != "RSA":
            raise IntegrityError("Recipient key algorithm mismatch for RSA hybrid envelope")
        try:
            wrapped_key = base64.b64decode(envelope["wrapped_key"], validate=True)
        except (KeyError, ValueError, TypeError) as exc:
            raise IntegrityError(f"Invalid wrapped key field: {exc}") from exc
        dek = rsa_decrypt(recipient_private_pem, wrapped_key)
        bound_aad = b"HYBRID-RSA|" + hashlib.sha256(wrapped_key).digest() + b"|" + aad
        return decrypt(dek, packet, aad=bound_aad)

    if scheme == ECC_SCHEME:
        if not alg.startswith("ECC"):
            raise IntegrityError("Recipient key algorithm mismatch for ECC hybrid envelope")
        try:
            ephem_pub_pem = envelope["ephemeral_public_pem"].encode("utf-8")
            salt = base64.b64decode(envelope["salt"], validate=True)
        except (KeyError, AttributeError, ValueError, TypeError) as exc:
            raise IntegrityError(f"Invalid ECC hybrid envelope metadata: {exc}") from exc
        dek = ecdh_derive_shared_key(
            recipient_private_pem,
            ephem_pub_pem,
            salt=salt,
            info=b"scs-hybrid-v1",
            key_len=32,
        )
        bound_aad = b"HYBRID-ECC|" + ephem_pub_pem + b"|" + salt + b"|" + aad
        return decrypt(dek, packet, aad=bound_aad)

    raise IntegrityError(f"Unsupported hybrid scheme: {scheme}")
