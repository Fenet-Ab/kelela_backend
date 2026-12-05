"""Password hashing and token/session primitives.

- Passwords use Argon2id (argon2-cffi defaults) with a per-password salt.
- Session identifiers are opaque, high-entropy random strings; only a SHA-256
  *hash* of the identifier is stored in the database, never the raw value.
- CSRF tokens are random and compared in constant time.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets

from argon2 import PasswordHasher, Type
from argon2.exceptions import (
    InvalidHashError,
    VerificationError,
    VerifyMismatchError,
)

# Argon2id with argon2-cffi's secure defaults (memory/time/parallelism).
_hasher = PasswordHasher(type=Type.ID)

# Pre-computed hash used to equalise timing when the account does not exist.
_DUMMY_HASH = _hasher.hash("kelela-timing-equalisation-placeholder")


def hash_password(password: str) -> str:
    """Return an Argon2id hash for ``password``."""
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Return True only when ``password`` matches ``password_hash``."""
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def perform_dummy_verify() -> None:
    """Run a throwaway verification to reduce user-enumeration timing signals."""
    try:
        _hasher.verify(_DUMMY_HASH, "kelela-timing-equalisation-placeholder")
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        pass


def generate_session_token() -> str:
    """Return a new opaque session identifier (never stored in plaintext)."""
    return secrets.token_urlsafe(48)


def hash_session_token(token: str) -> str:
    """Return the SHA-256 hex digest stored for a session identifier."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def constant_time_compare(left: str, right: str) -> bool:
    return hmac.compare_digest(left, right)


def normalize_email(email: str) -> str:
    """Normalise an email address for consistent storage and lookups."""
    return email.strip().lower()
