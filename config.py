"""Application configuration, LAN IP detection, and JWT secret management."""

from __future__ import annotations

import os
from pathlib import Path
import secrets
import socket

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("INTRASOCIAL_DATA_DIR", str(BASE_DIR / "data")))
DATA_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = Path(os.getenv("INTRASOCIAL_DB_PATH", str(DATA_DIR / "intrasocial.db")))
JWT_SECRET_PATH = DATA_DIR / ".jwt_secret"

API_HOST = os.getenv("INTRASOCIAL_API_HOST", "0.0.0.0")
API_PORT = int(os.getenv("INTRASOCIAL_API_PORT", "8000"))
UI_HOST = os.getenv("INTRASOCIAL_UI_HOST", "0.0.0.0")
UI_PORT = int(os.getenv("INTRASOCIAL_UI_PORT", "8501"))
API_INTERNAL_URL = os.getenv("INTRASOCIAL_API_URL", f"http://127.0.0.1:{API_PORT}")

JWT_ALGORITHM = "HS256"
JWT_EXPIRY_HOURS = int(os.getenv("INTRASOCIAL_JWT_EXPIRY_HOURS", "24"))

CHANNELS = ("General", "Engineering", "Announcements", "Operations", "Security")
VALID_ROLES = ("member", "moderator", "admin")


def get_jwt_secret() -> str:
    """Return persisted JWT signing secret, generating one on first run."""
    env_secret = os.getenv("INTRASOCIAL_JWT_SECRET")
    if env_secret:
        return env_secret
    if JWT_SECRET_PATH.exists():
        secret = JWT_SECRET_PATH.read_text(encoding="utf-8").strip()
        if secret:
            return secret
    secret = secrets.token_urlsafe(64)
    JWT_SECRET_PATH.write_text(secret, encoding="utf-8")
    return secret


def detect_lan_ip() -> str:
    """Detect the active LAN IPv4 address without external traffic."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("10.255.255.255", 1))
        ip = sock.getsockname()[0]
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    finally:
        sock.close()

    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            candidate = info[4][0]
            if candidate and not candidate.startswith("127."):
                return candidate
    except OSError:
        pass

    return "127.0.0.1"
