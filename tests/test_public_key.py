"""Tests for RSA-OAEP/PSS, ECC P-256 ECDH/ECDSA, and hybrid encryption."""

from __future__ import annotations

import pytest

from secure_comm import public_key
from secure_comm.exceptions import IntegrityError


def test_rsa_oaep_and_pss_roundtrip(rsa_pair: public_key.AsymmetricKeyPair) -> None:
    secret = b"32-byte-session-key-material-001"
    ct = public_key.rsa_encrypt(rsa_pair.public_pem, secret)
    assert public_key.rsa_decrypt(rsa_pair.private_pem, ct) == secret

    tampered = bytearray(ct)
    tampered[0] ^= 0xFF
    with pytest.raises(IntegrityError):
        public_key.rsa_decrypt(rsa_pair.private_pem, bytes(tampered))

    msg = b"Signed RSA-PSS document"
    sig = public_key.rsa_sign(rsa_pair.private_pem, msg)
    assert public_key.rsa_verify(rsa_pair.public_pem, msg, sig) is True
    assert public_key.rsa_verify(rsa_pair.public_pem, b"Altered document", sig) is False


def test_rsa_rejects_weak_modulus() -> None:
    with pytest.raises(ValueError):
        public_key.generate_rsa_keypair(1024)


def test_ecc_ecdh_and_ecdsa_roundtrip(ecc_pair: public_key.AsymmetricKeyPair) -> None:
    peer = public_key.generate_ecc_keypair("P-256")
    salt = b"handshake-salt-16"
    k_a = public_key.ecdh_derive_shared_key(ecc_pair.private_pem, peer.public_pem, salt=salt)
    k_b = public_key.ecdh_derive_shared_key(peer.private_pem, ecc_pair.public_pem, salt=salt)
    assert k_a == k_b
    assert len(k_a) == 32

    msg = b"Signed ECDSA P-256 transcript"
    sig = public_key.ecc_sign(ecc_pair.private_pem, msg)
    assert public_key.ecc_verify(ecc_pair.public_pem, msg, sig) is True
    # RFC 6979 deterministic ECDSA: same key + message always yields the same signature.
    assert public_key.ecc_sign(ecc_pair.private_pem, msg) == sig
    assert public_key.ecc_verify(peer.public_pem, msg, sig) is False


def test_ecdh_curve_mismatch_rejected(ecc_pair: public_key.AsymmetricKeyPair) -> None:
    p384 = public_key.generate_ecc_keypair("P-384")
    with pytest.raises(IntegrityError):
        public_key.ecdh_derive_shared_key(ecc_pair.private_pem, p384.public_pem, salt=b"salt")


@pytest.mark.parametrize("pair_fixture", ["rsa_pair", "ecc_pair"])
def test_hybrid_encrypt_decrypt_and_tamper_checks(
    request: pytest.FixtureRequest,
    pair_fixture: str,
) -> None:
    pair: public_key.AsymmetricKeyPair = request.getfixturevalue(pair_fixture)
    large_payload = b"Hybrid encryption test block " * 4000
    env = public_key.hybrid_encrypt(pair.public_pem, large_payload, aad=b"channel-meta")
    assert public_key.hybrid_decrypt(pair.private_pem, env, aad=b"channel-meta") == large_payload

    with pytest.raises(IntegrityError):
        public_key.hybrid_decrypt(pair.private_pem, env, aad=b"wrong-meta")

    wrong_key = (
        public_key.generate_rsa_keypair(2048)
        if pair.algorithm.startswith("RSA")
        else public_key.generate_ecc_keypair("P-256")
    )
    with pytest.raises(IntegrityError):
        public_key.hybrid_decrypt(wrong_key.private_pem, env, aad=b"channel-meta")


def test_deterministic_ecdsa_rfc6979_known_answer_vector() -> None:
    """RFC 6979 Appendix A.2.5: P-256, SHA-256, message "sample"."""
    from Crypto.PublicKey import ECC
    from Crypto.Util.asn1 import DerSequence

    d = int("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721", 16)
    priv_pem = ECC.construct(curve="P-256", d=d).export_key(format="PEM").encode("utf-8")
    sig = public_key.ecc_sign(priv_pem, b"sample")
    r, s = DerSequence().decode(sig)
    assert r == int("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716", 16)
    assert s == int("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8", 16)
    pub_pem = public_key.public_key_from_private(priv_pem)
    assert public_key.ecc_verify(pub_pem, b"sample", sig)
