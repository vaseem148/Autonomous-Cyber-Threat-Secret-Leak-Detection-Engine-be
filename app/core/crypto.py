"""Two secrets per company are stored, encrypted with Fernet (AES-128-CBC + HMAC-SHA256): the key
that turns leaked values into fingerprints, and the one that signs webhooks. SECRETS_KEY opens them.

Leaked values themselves are never stored, not even encrypted.
"""

from functools import lru_cache

from cryptography.fernet import Fernet, InvalidToken

from app.core.errors import AppError


@lru_cache(maxsize=4)
def _fernet(key: str) -> Fernet:
    return Fernet(key.encode())


def encrypt_secret(value: str, key: str) -> str:
    return _fernet(key).encrypt(value.encode()).decode()


def decrypt_secret(token: str, key: str) -> str:
    try:
        return _fernet(key).decrypt(token.encode()).decode()
    except InvalidToken as exc:
        raise AppError(
            "SECRET_UNREADABLE",
            "A stored credential cannot be decrypted (was SECRETS_KEY rotated?). Set it again.",
            409,
        ) from exc
