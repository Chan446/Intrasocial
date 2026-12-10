"""OOP domain models: User, Post, Comment, and Message."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import re
from typing import Any
import uuid

from intrasocial.config import CHANNELS, VALID_ROLES

USERNAME_PATTERN = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_entity_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


@dataclass
class BaseEntity:
    """Shared identity, timestamp, and serialization behavior."""

    id: str
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def formatted_timestamp(self) -> str:
        try:
            dt = datetime.fromisoformat(self.created_at)
            return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        except ValueError:
            return self.created_at


@dataclass
class User(BaseEntity):
    """Internal network member with role-based permissions and E2EE public key."""

    username: str = ""
    display_name: str = ""
    role: str = "member"
    department: str = "General"
    bio: str = ""
    public_key_b64: str = ""
    is_active: bool = True

    def validate(self) -> None:
        if not USERNAME_PATTERN.match(self.username):
            raise ValueError(
                "Username must be 3-32 characters using letters, numbers, dots, underscores, or hyphens."
            )
        if not self.display_name.strip():
            raise ValueError("Display name cannot be empty.")
        if self.role not in VALID_ROLES:
            raise ValueError(f"Role must be one of: {', '.join(VALID_ROLES)}.")

    def can_moderate(self) -> bool:
        return self.role in ("moderator", "admin")

    def can_edit(self, owner_username: str) -> bool:
        return self.is_active and (self.username == owner_username or self.can_moderate())

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "username": self.username,
            "display_name": self.display_name,
            "role": self.role,
            "department": self.department,
            "bio": self.bio,
            "public_key_b64": self.public_key_b64,
            "is_active": self.is_active,
            "created_at": self.created_at,
        }


@dataclass
class Post(BaseEntity):
    """Feed post authored by a User inside an internal channel."""

    author_username: str = ""
    author_display_name: str = ""
    channel: str = "General"
    title: str = ""
    content: str = ""
    tags: list[str] = field(default_factory=list)
    likes_count: int = 0
    liked_by: list[str] = field(default_factory=list)
    comment_count: int = 0

    def validate(self) -> None:
        if self.channel not in CHANNELS:
            raise ValueError(f"Channel must be one of: {', '.join(CHANNELS)}.")
        if not self.title.strip() or len(self.title.strip()) > 160:
            raise ValueError("Post title must be between 1 and 160 characters.")
        if not self.content.strip() or len(self.content.strip()) > 5000:
            raise ValueError("Post content must be between 1 and 5000 characters.")

    def excerpt(self, max_length: int = 180) -> str:
        clean = " ".join(self.content.split())
        if len(clean) <= max_length:
            return clean
        return f"{clean[: max_length - 3].rstrip()}..."


@dataclass
class Comment(BaseEntity):
    """Reply attached to a Post."""

    post_id: str = ""
    author_username: str = ""
    author_display_name: str = ""
    content: str = ""

    def validate(self) -> None:
        if not self.post_id.strip():
            raise ValueError("Comment must reference a valid post.")
        if not self.content.strip() or len(self.content.strip()) > 2000:
            raise ValueError("Comment content must be between 1 and 2000 characters.")


@dataclass
class Message(BaseEntity):
    """End-to-end encrypted direct message envelope between two Users."""

    sender_username: str = ""
    recipient_username: str = ""
    ciphertext_b64: str = ""
    nonce_b64: str = ""
    sender_public_key_b64: str = ""
    recipient_public_key_b64: str = ""

    def validate(self) -> None:
        if not self.sender_username or not self.recipient_username:
            raise ValueError("Both sender and recipient usernames are required.")
        if self.sender_username == self.recipient_username:
            raise ValueError("Cannot send direct messages to yourself.")
        if not self.ciphertext_b64 or not self.nonce_b64:
            raise ValueError("Encrypted ciphertext and nonce are required.")
        if not self.sender_public_key_b64 or not self.recipient_public_key_b64:
            raise ValueError("Sender and recipient public keys are required for E2EE.")
