"""Secure Communication Suite package."""

from .exceptions import (
    AuthenticationError,
    CryptoSuiteError,
    IntegrityError,
    KeyManagementError,
    ProtocolError,
)

__all__ = [
    "AuthenticationError",
    "CryptoSuiteError",
    "IntegrityError",
    "KeyManagementError",
    "ProtocolError",
]

__version__ = "1.0.0"
