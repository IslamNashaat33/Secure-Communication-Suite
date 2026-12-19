"""Custom exception hierarchy for the Secure Communication Suite."""


class CryptoSuiteError(Exception):
    """Base exception for cryptographic, key-management, and protocol failures."""


class IntegrityError(CryptoSuiteError):
    """Raised when AEAD tag verification, hash matching, HMAC validation, or signature checks fail."""


class AuthenticationError(CryptoSuiteError):
    """Raised when user credentials, session tokens, or X.509 certificates fail validation."""


class KeyManagementError(CryptoSuiteError):
    """Raised on vault access, key lifecycle, or key distribution envelope errors."""


class ProtocolError(CryptoSuiteError):
    """Raised on framing violations, sequence replay/reordering, or handshake state errors."""


class LegacyAlgorithmWarning(UserWarning):
    """Emitted when a deprecated primitive (MD5, DES, 3DES) is used; kept only for comparison."""
