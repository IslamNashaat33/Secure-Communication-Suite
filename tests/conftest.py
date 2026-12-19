"""Shared pytest fixtures for the Secure Communication Suite test suite."""

from __future__ import annotations

from pathlib import Path

import pytest

from secure_comm import public_key
from secure_comm.auth import LocalCA, PasswordAuthManager


@pytest.fixture(scope="session")
def rsa_pair() -> public_key.AsymmetricKeyPair:
    return public_key.generate_rsa_keypair(2048)


@pytest.fixture(scope="session")
def ecc_pair() -> public_key.AsymmetricKeyPair:
    return public_key.generate_ecc_keypair("P-256")


@pytest.fixture
def fast_ca(tmp_path: Path) -> LocalCA:
    return LocalCA.create(tmp_path / "ca", common_name="Test Root CA")


@pytest.fixture
def fast_pw_mgr(tmp_path: Path):
    mgr = PasswordAuthManager(
        tmp_path / "auth.db",
        scrypt_n=1024,
        max_attempts=5,
        lockout_seconds=30,
        token_ttl_seconds=300,
    )
    yield mgr
    mgr.close()
