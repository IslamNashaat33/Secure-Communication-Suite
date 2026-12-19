"""Tests for password authentication (scrypt + HMAC tokens + lockout) and X.509 PKI + CRL."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from secure_comm.auth import CertificateAuthenticator, LocalCA, PasswordAuthManager
from secure_comm.exceptions import AuthenticationError


def test_password_registration_validation_and_token_lifecycle(fast_pw_mgr: PasswordAuthManager) -> None:
    with pytest.raises(AuthenticationError):
        fast_pw_mgr.register_user("a", "ValidPass123")
    with pytest.raises(AuthenticationError):
        fast_pw_mgr.register_user("bob", "short")

    fast_pw_mgr.register_user("alice", "CorrectPass!2026", role="admin")
    with pytest.raises(AuthenticationError):
        fast_pw_mgr.register_user("alice", "AnotherPass!2026")

    now = time.time()
    token = fast_pw_mgr.authenticate("alice", "CorrectPass!2026", now=now)
    claims = fast_pw_mgr.verify_token(token, now=now + 10)
    assert claims["sub"] == "alice"
    assert claims["role"] == "admin"

    # Expired token rejected.
    with pytest.raises(AuthenticationError):
        fast_pw_mgr.verify_token(token, now=now + 1000)

    # Tampered token signature rejected.
    tampered = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
    with pytest.raises(AuthenticationError):
        fast_pw_mgr.verify_token(tampered, now=now + 10)

    # Revoked token rejected.
    fast_pw_mgr.revoke_token(token)
    with pytest.raises(AuthenticationError):
        fast_pw_mgr.verify_token(token, now=now + 10)


def test_password_bruteforce_lockout(fast_pw_mgr: PasswordAuthManager) -> None:
    fast_pw_mgr.register_user("target", "SecretPass#99")
    t0 = 1_700_000_000.0
    for i in range(5):
        with pytest.raises(AuthenticationError):
            fast_pw_mgr.authenticate("target", "wrong-password", now=t0 + i)

    # Even the correct password must be rejected while locked.
    with pytest.raises(AuthenticationError, match="locked"):
        fast_pw_mgr.authenticate("target", "SecretPass#99", now=t0 + 10)

    # After the first lock (30 s) expires, a single wrong guess does not re-lock: a fresh
    # window of attempts is granted ...
    with pytest.raises(AuthenticationError, match="Invalid"):
        fast_pw_mgr.authenticate("target", "wrong-password", now=t0 + 45)
    token = fast_pw_mgr.authenticate("target", "SecretPass#99", now=t0 + 46)
    assert fast_pw_mgr.verify_token(token, now=t0 + 47)["sub"] == "target"


def test_password_lockout_is_progressive(fast_pw_mgr: PasswordAuthManager) -> None:
    """Each consecutive lockout doubles in length (30 s, then 60 s) until a successful login."""
    fast_pw_mgr.register_user("victim", "SecretPass#99")
    t0 = 1_700_000_000.0
    for i in range(5):
        with pytest.raises(AuthenticationError):
            fast_pw_mgr.authenticate("victim", "wrong", now=t0 + i)
    # First lock: 30 s from the 5th failure (t0+4).
    t1 = t0 + 40
    for i in range(5):
        with pytest.raises(AuthenticationError):
            fast_pw_mgr.authenticate("victim", "wrong", now=t1 + i)
    # Second lock lasts 60 s from t1+4: still locked at +45 s, open at +70 s.
    with pytest.raises(AuthenticationError, match="locked"):
        fast_pw_mgr.authenticate("victim", "SecretPass#99", now=t1 + 4 + 45)
    fast_pw_mgr.authenticate("victim", "SecretPass#99", now=t1 + 4 + 70)


def test_x509_ca_issuance_expiry_revocation_and_challenge_auth(
    tmp_path: Path,
    fast_ca: LocalCA,
) -> None:
    cert_pem, key_pem, serial = fast_ca.issue_certificate("alice-client")
    info = fast_ca.verify_certificate(cert_pem)
    assert info["common_name"] == "alice-client"
    assert info["serial_number"] == serial

    # Untrusted CA must reject, even one with an identical name: only the signature check
    # can tell the two CAs apart.
    rogue_ca = LocalCA.create(tmp_path / "rogue_ca", common_name="Test Root CA")
    assert rogue_ca.ca_cert.subject == fast_ca.ca_cert.subject
    with pytest.raises(AuthenticationError, match="signature failed"):
        rogue_ca.verify_certificate(cert_pem)

    # Expired cert must be rejected.
    past = datetime.now(timezone.utc) - timedelta(days=10)
    exp_cert, _, _ = fast_ca.issue_certificate(
        "expired-user",
        not_before=past - timedelta(days=5),
        not_after=past,
    )
    with pytest.raises(AuthenticationError, match="expired"):
        fast_ca.verify_certificate(exp_cert)

    # Challenge-response authentication and replay defense.
    auth = CertificateAuthenticator(fast_ca, challenge_ttl=60)
    challenge = auth.create_challenge()
    resp = CertificateAuthenticator.sign_challenge(challenge, key_pem, cert_pem)
    verified = auth.verify_challenge_response(resp)
    assert verified["common_name"] == "alice-client"

    # Replaying the exact challenge response must fail.
    with pytest.raises(AuthenticationError, match="replayed"):
        auth.verify_challenge_response(resp)

    # A SERVER_AUTH certificate must not be accepted for client authentication (EKU separation).
    srv_cert, srv_key, _ = fast_ca.issue_certificate("rogue-server-as-client", is_server=True)
    srv_resp = CertificateAuthenticator.sign_challenge(auth.create_challenge(), srv_key, srv_cert)
    with pytest.raises(AuthenticationError, match="CLIENT_AUTH"):
        auth.verify_challenge_response(srv_resp)

    # Revoked certificate fails CRL check and challenge verification.
    fast_ca.revoke_certificate(serial)
    with pytest.raises(AuthenticationError, match="revoked"):
        fast_ca.verify_certificate(cert_pem)

    ch2 = auth.create_challenge()
    resp2 = CertificateAuthenticator.sign_challenge(ch2, key_pem, cert_pem)
    with pytest.raises(AuthenticationError, match="revoked"):
        auth.verify_challenge_response(resp2)


def test_verify_only_trust_store_and_hostname_checks(tmp_path: Path, fast_ca: LocalCA) -> None:
    """Relying parties load only ca_cert.pem + crl.pem; the CA private key never leaves the CA."""
    import shutil

    srv_cert, _srv_key, _ = fast_ca.issue_certificate("files.scs.local", is_server=True)
    cli_cert, _cli_key, cli_serial = fast_ca.issue_certificate("alice")
    trust = tmp_path / "trust"
    trust.mkdir()
    shutil.copy(fast_ca.ca_dir / "ca_cert.pem", trust)
    shutil.copy(fast_ca.ca_dir / "crl.pem", trust)
    assert not (trust / "ca_key.pem").exists()

    verifier = LocalCA.load_trust(trust)
    assert not verifier.can_sign
    assert verifier.verify_certificate(cli_cert, require_client=True)["common_name"] == "alice"
    with pytest.raises(AuthenticationError, match="verify-only"):
        verifier.issue_certificate("mallory")

    # Hostname verification against subjectAltName (DNS and loopback IPs for localhost).
    LocalCA.verify_certificate_against_ca(
        srv_cert, fast_ca.ca_cert_pem, require_server=True, expected_hostname="files.scs.local"
    )
    with pytest.raises(AuthenticationError, match="hostname mismatch"):
        LocalCA.verify_certificate_against_ca(
            srv_cert, fast_ca.ca_cert_pem, require_server=True, expected_hostname="bank.example"
        )
    # A certificate for another host must NOT be valid for localhost or loopback addresses,
    # otherwise any CA-issued server certificate could impersonate a local server.
    for host in ("localhost", "127.0.0.1", "::1"):
        with pytest.raises(AuthenticationError, match="hostname mismatch"):
            LocalCA.verify_certificate_against_ca(
                srv_cert, fast_ca.ca_cert_pem, require_server=True, expected_hostname=host
            )
    local_cert, _, _ = fast_ca.issue_certificate("localhost", is_server=True)
    for host in ("localhost", "127.0.0.1", "::1"):
        LocalCA.verify_certificate_against_ca(local_cert, fast_ca.ca_cert_pem, expected_hostname=host)
    # Extra names are granted only explicitly (san_dns / CLI --san), DNS names and IPs alike.
    multi_cert, _, _ = fast_ca.issue_certificate(
        "files.scs.local", is_server=True, san_dns=["files.scs.local", "10.0.0.5"]
    )
    for host in ("files.scs.local", "10.0.0.5"):
        LocalCA.verify_certificate_against_ca(multi_cert, fast_ca.ca_cert_pem, expected_hostname=host)
    with pytest.raises(AuthenticationError, match="hostname mismatch"):
        LocalCA.verify_certificate_against_ca(multi_cert, fast_ca.ca_cert_pem, expected_hostname="localhost")

    # A revocation published by the CA reaches the verify-only trust store via crl.pem.
    fast_ca.revoke_certificate(cli_serial)
    shutil.copy(fast_ca.ca_dir / "crl.pem", trust)
    with pytest.raises(AuthenticationError, match="revoked"):
        LocalCA.load_trust(trust).verify_certificate(cli_cert)


def test_challenge_signature_is_bound_to_the_session(fast_ca: LocalCA) -> None:
    cert_pem, key_pem, _ = fast_ca.issue_certificate("alice")
    auth = CertificateAuthenticator(fast_ca)
    challenge = auth.create_challenge()
    resp = CertificateAuthenticator.sign_challenge(challenge, key_pem, cert_pem, channel_binding=b"A" * 32)
    # Verified against a different session transcript (as in a relay), the response fails.
    with pytest.raises(AuthenticationError, match="signature verification failed"):
        auth.verify_challenge_response(resp, channel_binding=b"B" * 32)
