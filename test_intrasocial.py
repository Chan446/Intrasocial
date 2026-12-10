"""Automated unit and integration tests for IntraSocial."""

from __future__ import annotations

import asyncio
from pathlib import Path
import tempfile
import unittest

from fastapi.testclient import TestClient
import httpx

from intrasocial.api import create_app
from intrasocial.async_client import fetch_external_sources
from intrasocial.models import Comment, Message, Post, User
from intrasocial.security import (
    AuthenticationError,
    AuthorizationError,
    decrypt_direct_message,
    encrypt_direct_message,
    generate_e2ee_key_bundle,
    hash_password,
    require_auth,
    require_ownership,
    require_role,
    unwrap_private_key,
)
from intrasocial.storage import StorageManager


class IntraSocialTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.storage = StorageManager(db_path=Path(self.tmp.name) / "test.db")
        self.app = create_app(storage=self.storage)
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_oop_models(self) -> None:
        admin = User(id="usr_1", username="alice", display_name="Alice", role="admin")
        member = User(id="usr_2", username="bob", display_name="Bob", role="member")
        admin.validate()
        member.validate()
        self.assertTrue(admin.can_moderate())
        self.assertFalse(member.can_moderate())
        self.assertTrue(admin.can_edit("bob"))
        self.assertFalse(member.can_edit("alice"))

        post = Post(id="pst_1", author_username="alice", author_display_name="Alice", channel="Engineering", title="T", content="Body")
        post.validate()
        cmt = Comment(id="cmt_1", post_id="pst_1", author_username="bob", content="Nice")
        cmt.validate()
        msg = Message(
            id="msg_1",
            sender_username="alice",
            recipient_username="bob",
            ciphertext_b64="abc",
            nonce_b64="def",
            sender_public_key_b64="pub1",
            recipient_public_key_b64="pub2",
        )
        msg.validate()

    def test_decorators(self) -> None:
        @require_auth
        def guarded(current_user: User | None = None) -> str:
            return current_user.username  # type: ignore[union-attr]

        @require_role("admin")
        def admin_only(current_user: User | None = None) -> str:
            return "ok"

        @require_ownership(lambda current_user, owner: owner)
        def edit(current_user: User, owner: str) -> str:
            return owner

        member = User(id="usr_m", username="bob", display_name="Bob", role="member")
        admin = User(id="usr_a", username="alice", display_name="Alice", role="admin")
        with self.assertRaises(AuthenticationError):
            guarded(current_user=None)
        with self.assertRaises(AuthorizationError):
            admin_only(current_user=member)
        self.assertEqual(admin_only(current_user=admin), "ok")
        with self.assertRaises(AuthorizationError):
            edit(current_user=member, owner="alice")
        self.assertEqual(edit(current_user=member, owner="bob"), "bob")

    def test_generator_feed_streaming(self) -> None:
        bundle = generate_e2ee_key_bundle("Password123!")
        alice = self.storage.create_user("alice", "Alice", hash_password("Password123!"), bundle)
        for i in range(5):
            self.storage.create_post(alice, "General", f"Post {i}", f"Content {i}")

        batches = list(self.storage.stream_feed_batches(batch_size=2))
        self.assertEqual([len(b) for b in batches], [2, 2, 1])

    def test_e2ee_roundtrip(self) -> None:
        b1 = generate_e2ee_key_bundle("PassAlice1!")
        b2 = generate_e2ee_key_bundle("PassBob22!")
        b3 = generate_e2ee_key_bundle("PassEve33!")
        p1 = unwrap_private_key("PassAlice1!", b1["encrypted_private_key_b64"], b1["kdf_salt_b64"], b1["wrap_nonce_b64"])
        p2 = unwrap_private_key("PassBob22!", b2["encrypted_private_key_b64"], b2["kdf_salt_b64"], b2["wrap_nonce_b64"])
        p3 = unwrap_private_key("PassEve33!", b3["encrypted_private_key_b64"], b3["kdf_salt_b64"], b3["wrap_nonce_b64"])

        enc = encrypt_direct_message("Secret LAN note", p1, b2["public_key_b64"], "alice", "bob")
        self.assertEqual(
            decrypt_direct_message(enc["ciphertext_b64"], enc["nonce_b64"], p2, b1["public_key_b64"], "alice", "bob"),
            "Secret LAN note",
        )
        with self.assertRaises(Exception):
            decrypt_direct_message(enc["ciphertext_b64"], enc["nonce_b64"], p3, b1["public_key_b64"], "alice", "bob")

    def test_multi_device_rest_api_flow(self) -> None:
        r1 = self.client.post(
            "/api/v1/auth/register",
            json={"username": "alice", "display_name": "Alice", "password": "Password123!"},
        ).json()
        r2 = self.client.post(
            "/api/v1/auth/register",
            json={"username": "bob", "display_name": "Bob", "password": "Password456!"},
        ).json()
        h1 = {"Authorization": f"Bearer {r1['access_token']}"}
        h2 = {"Authorization": f"Bearer {r2['access_token']}"}

        post = self.client.post(
            "/api/v1/posts",
            headers=h1,
            json={"channel": "Engineering", "title": "Device 1 Post", "content": "Hello LAN"},
        ).json()["post"]

        liked = self.client.post(f"/api/v1/posts/{post['id']}/like", headers=h2).json()["post"]
        self.assertEqual(liked["likes_count"], 1)

        cmt = self.client.post(
            f"/api/v1/posts/{post['id']}/comments",
            headers=h2,
            json={"content": "Liked and commented from Device 2"},
        )
        self.assertEqual(cmt.status_code, 201)

    def test_async_io_and_asgi(self) -> None:
        async def probe_and_health() -> tuple[list[dict], int]:
            res = await fetch_external_sources(["http://127.0.0.1:59991/nope"], timeout_seconds=0.3)
            transport = httpx.ASGITransport(app=self.app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
                r = await ac.get("/api/v1/health")
            return res, r.status_code

        res, status_code = asyncio.run(probe_and_health())
        self.assertEqual(len(res), 1)
        self.assertFalse(res[0]["ok"])
        self.assertEqual(status_code, 200)


if __name__ == "__main__":
    unittest.main()
