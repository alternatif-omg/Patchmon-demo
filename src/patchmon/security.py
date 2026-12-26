"""Password hashing and cryptographic helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

try:
    from argon2 import PasswordHasher
    from argon2.exceptions import VerifyMismatchError

    _ARGON2_HASHER = PasswordHasher()
    _HAS_ARGON2 = True
except ImportError:  # pragma: no cover - fallback when argon2-cffi is absent in minimal dev env
    _ARGON2_HASHER = None
    _HAS_ARGON2 = False


def hash_password(password: str) -> str:
    """Hash password using Argon2id (preferred) or PBKDF2-scrypt fallback."""
    if _HAS_ARGON2 and _ARGON2_HASHER is not None:
        return _ARGON2_HASHER.hash(password)
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return "scrypt${}${}".format(
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(derived).decode("ascii"),
    )


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against an Argon2id or scrypt hash."""
    if stored_hash.startswith("$argon2"):
        if not _HAS_ARGON2 or _ARGON2_HASHER is None:
            return False
        try:
            return bool(_ARGON2_HASHER.verify(stored_hash, password))
        except VerifyMismatchError:
            return False
        except Exception:
            return False
    if stored_hash.startswith("scrypt$"):
        try:
            _, salt_b64, dk_b64 = stored_hash.split("$", 2)
            salt = base64.b64decode(salt_b64.encode("ascii"))
            expected = base64.b64decode(dk_b64.encode("ascii"))
            actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=len(expected))
            return hmac.compare_digest(actual, expected)
        except Exception:
            return False
    return False


def generate_token(num_bytes: int = 32) -> str:
    return secrets.token_urlsafe(num_bytes)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()
