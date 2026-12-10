"""Authentication/RBAC decorators, bcrypt hashing, JWT tokens, and X25519 + AES-256-GCM E2EE."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
from functools import wraps
import inspect
import os
from typing import Any, Callable

import bcrypt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import jwt

from intrasocial.config import JWT_ALGORITHM, JWT_EXPIRY_HOURS, get_jwt_secret
from intrasocial.models import User

PBKDF2_ITERATIONS = 310_000
E2EE_HKDF_INFO = b"intrasocial-e2ee-dm-v1"


class AuthenticationError(PermissionError):
    """Raised when a caller lacks a valid authenticated user."""


class AuthorizationError(PermissionError):
    """Raised when an authenticated user lacks required role or ownership."""


def _extract_current_user(args: tuple[Any, ...], kwargs: dict[str, Any]) -> User | None:
    user = kwargs.get("current_user")
    if isinstance(user, User):
        return user
    for arg in args:
        if isinstance(arg, User):
            return arg
    return None


def require_auth(func: Callable[..., Any]) -> Callable[..., Any]:
    """Decorator enforcing an active authenticated User in sync or async functions."""
    if inspect.iscoroutinefunction(func):

        @wraps(func)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            user = _extract_current_user(args, kwargs)
            if user is None or not user.is_active:
                raise AuthenticationError("Authentication required: valid active user session missing.")
            return await func(*args, **kwargs)

        return async_wrapper

    @wraps(func)
    def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
        user = _extract_current_user(args, kwargs)
        if user is None or not user.is_active:
            raise AuthenticationError("Authentication required: valid active user session missing.")
        return func(*args, **kwargs)

    return sync_wrapper


def require_role(*allowed_roles: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator restricting execution to users holding one of the allowed roles."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        if inspect.iscoroutinefunction(func):

            @wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                user = _extract_current_user(args, kwargs)
                if user is None or not user.is_active:
                    raise AuthenticationError("Authentication required.")
                if user.role not in allowed_roles:
                    raise AuthorizationError(f"Access denied: requires role {', '.join(allowed_roles)}.")
                return await func(*args, **kwargs)

            return async_wrapper

        @wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            user = _extract_current_user(args, kwargs)
            if user is None or not user.is_active:
                raise AuthenticationError("Authentication required.")
            if user.role not in allowed_roles:
                raise AuthorizationError(f"Access denied: requires role {', '.join(allowed_roles)}.")
            return func(*args, **kwargs)

        return sync_wrapper

    return decorator


def require_ownership(
    owner_resolver: Callable[..., str | None],
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator verifying resource ownership or moderation privileges."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        if inspect.iscoroutinefunction(func):

            @wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                user = _extract_current_user(args, kwargs)
                if user is None or not user.is_active:
                    raise AuthenticationError("Authentication required.")
                owner_username = owner_resolver(*args, **kwargs)
                if owner_username is None:
                    raise LookupError("Target resource not found.")
                if not user.can_edit(owner_username):
                    raise AuthorizationError("Access denied: you do not own this resource.")
                return await func(*args, **kwargs)

            return async_wrapper

        @wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            user = _extract_current_user(args, kwargs)
            if user is None or not user.is_active:
                raise AuthenticationError("Authentication required.")
            owner_username = owner_resolver(*args, **kwargs)
            if owner_username is None:
                raise LookupError("Target resource not found.")
            if not user.can_edit(owner_username):
                raise AuthorizationError("Access denied: you do not own this resource.")
            return func(*args, **kwargs)

        return sync_wrapper

    return decorator


def _b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64decode(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


def hash_password(password: str) -> str:
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12))
    return hashed.decode("ascii")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("ascii"))
    except ValueError:
        return False


def create_access_token(username: str, role: str) -> str:
    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub": username,
        "role": role,
        "iat": now,
        "exp": now + timedelta(hours=JWT_EXPIRY_HOURS),
    }
    return jwt.encode(payload, get_jwt_secret(), algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> dict[str, Any]:
    return jwt.decode(token, get_jwt_secret(), algorithms=[JWT_ALGORITHM])


def _derive_wrapping_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def generate_e2ee_key_bundle(password: str) -> dict[str, str]:
    """Generate an X25519 keypair and wrap the private key with PBKDF2 + AES-GCM."""
    private_key = x25519.X25519PrivateKey.generate()
    raw_private = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    raw_public = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    salt = os.urandom(16)
    wrap_nonce = os.urandom(12)
    wrapping_key = _derive_wrapping_key(password, salt)
    wrapped_private = AESGCM(wrapping_key).encrypt(wrap_nonce, raw_private, b"intrasocial-keywrap-v1")

    return {
        "public_key_b64": _b64encode(raw_public),
        "encrypted_private_key_b64": _b64encode(wrapped_private),
        "kdf_salt_b64": _b64encode(salt),
        "wrap_nonce_b64": _b64encode(wrap_nonce),
    }


def unwrap_private_key(
    password: str,
    encrypted_private_key_b64: str,
    kdf_salt_b64: str,
    wrap_nonce_b64: str,
) -> str:
    salt = _b64decode(kdf_salt_b64)
    wrap_nonce = _b64decode(wrap_nonce_b64)
    wrapped_private = _b64decode(encrypted_private_key_b64)
    wrapping_key = _derive_wrapping_key(password, salt)
    raw_private = AESGCM(wrapping_key).decrypt(wrap_nonce, wrapped_private, b"intrasocial-keywrap-v1")
    return _b64encode(raw_private)


def derive_public_key_from_private(private_key_b64: str) -> str:
    private_key = x25519.X25519PrivateKey.from_private_bytes(_b64decode(private_key_b64))
    raw_public = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return _b64encode(raw_public)


def _derive_shared_aes_key(own_private_key_b64: str, peer_public_key_b64: str) -> bytes:
    own_priv = x25519.X25519PrivateKey.from_private_bytes(_b64decode(own_private_key_b64))
    peer_pub = x25519.X25519PublicKey.from_public_bytes(_b64decode(peer_public_key_b64))
    shared_secret = own_priv.exchange(peer_pub)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=E2EE_HKDF_INFO,
    ).derive(shared_secret)


def encrypt_direct_message(
    plaintext: str,
    sender_private_key_b64: str,
    recipient_public_key_b64: str,
    sender_username: str,
    recipient_username: str,
) -> dict[str, str]:
    """Encrypt DM using X25519 ECDH + HKDF-SHA256 + AES-256-GCM."""
    if not plaintext.strip():
        raise ValueError("Message cannot be empty.")
    aes_key = _derive_shared_aes_key(sender_private_key_b64, recipient_public_key_b64)
    nonce = os.urandom(12)
    aad = f"{sender_username}->{recipient_username}".encode("utf-8")
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext.encode("utf-8"), aad)
    return {
        "ciphertext_b64": _b64encode(ciphertext),
        "nonce_b64": _b64encode(nonce),
    }


def decrypt_direct_message(
    ciphertext_b64: str,
    nonce_b64: str,
    own_private_key_b64: str,
    peer_public_key_b64: str,
    sender_username: str,
    recipient_username: str,
) -> str:
    aes_key = _derive_shared_aes_key(own_private_key_b64, peer_public_key_b64)
    aad = f"{sender_username}->{recipient_username}".encode("utf-8")
    plaintext_bytes = AESGCM(aes_key).decrypt(_b64decode(nonce_b64), _b64decode(ciphertext_b64), aad)
    return plaintext_bytes.decode("utf-8")
