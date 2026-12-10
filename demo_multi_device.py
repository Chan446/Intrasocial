"""End-to-end multi-device simulation: Device 1 posts, Device 2 likes and comments."""

from __future__ import annotations

import asyncio
from pathlib import Path
import tempfile

from fastapi.testclient import TestClient

from intrasocial.api import create_app
from intrasocial.async_client import fetch_external_sources
from intrasocial.security import decrypt_direct_message, encrypt_direct_message
from intrasocial.storage import StorageManager


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        storage = StorageManager(db_path=Path(tmp) / "demo.db")
        client = TestClient(create_app(storage=storage))

        # 1. Device 1 registers as Alice (first user -> admin)
        d1_reg = client.post(
            "/api/v1/auth/register",
            json={
                "username": "alice.host",
                "display_name": "Alice (Device 1)",
                "password": "StrongPassword1!",
                "department": "Engineering",
                "bio": "LAN Host",
            },
        ).json()
        d1_headers = {"Authorization": f"Bearer {d1_reg['access_token']}"}
        print(f"[Device 1] Registered: {d1_reg['user']['username']} (role={d1_reg['user']['role']})")

        # 2. Device 2 registers as Bob (member)
        d2_reg = client.post(
            "/api/v1/auth/register",
            json={
                "username": "bob.mobile",
                "display_name": "Bob (Device 2)",
                "password": "StrongPassword2!",
                "department": "Operations",
                "bio": "Mobile LAN Client",
            },
        ).json()
        d2_headers = {"Authorization": f"Bearer {d2_reg['access_token']}"}
        print(f"[Device 2] Registered: {d2_reg['user']['username']} (role={d2_reg['user']['role']})")

        # 3. Device 1 publishes a post
        post_resp = client.post(
            "/api/v1/posts",
            headers=d1_headers,
            json={
                "channel": "Engineering",
                "title": "LAN Deployment Ready",
                "content": "IntraSocial API and Streamlit UI are live on the local network.",
                "tags": ["lan", "release"],
            },
        ).json()
        post_id = post_resp["post"]["id"]
        print(f"[Device 1] Created Post {post_id}: {post_resp['post']['title']}")

        # 4. Device 2 loads feed via generator pagination, likes the post, and comments
        feed_resp = client.get("/api/v1/posts?limit=5&offset=0", headers=d2_headers).json()
        print(f"[Device 2] Loaded feed count: {len(feed_resp['posts'])}, first title: {feed_resp['posts'][0]['title']}")

        like_resp = client.post(f"/api/v1/posts/{post_id}/like", headers=d2_headers).json()
        print(
            f"[Device 2] Liked Post {post_id}: likes_count={like_resp['post']['likes_count']}, "
            f"liked_by={like_resp['post']['liked_by']}"
        )

        cmt_resp = client.post(
            f"/api/v1/posts/{post_id}/comments",
            headers=d2_headers,
            json={"content": "Confirmed from Device 2 on the same LAN."},
        ).json()
        print(f"[Device 2] Commented on Post {post_id}: '{cmt_resp['comment']['content']}'")

        # 5. Device 1 refreshes post comments
        cmts = client.get(f"/api/v1/posts/{post_id}/comments", headers=d1_headers).json()["comments"]
        print(f"[Device 1] Verified {len(cmts)} comment(s) on Post {post_id} from {cmts[0]['author_username']}")

        # 6. End-to-End Encrypted Direct Message (Device 1 -> Device 2)
        enc = encrypt_direct_message(
            plaintext="Private LAN token rotation completed.",
            sender_private_key_b64=d1_reg["e2ee_private_key_b64"],
            recipient_public_key_b64=d2_reg["user"]["public_key_b64"],
            sender_username="alice.host",
            recipient_username="bob.mobile",
        )
        client.post(
            "/api/v1/messages",
            headers=d1_headers,
            json={
                "recipient_username": "bob.mobile",
                "ciphertext_b64": enc["ciphertext_b64"],
                "nonce_b64": enc["nonce_b64"],
                "sender_public_key_b64": d1_reg["user"]["public_key_b64"],
                "recipient_public_key_b64": d2_reg["user"]["public_key_b64"],
            },
        )
        convo = client.get("/api/v1/messages/with/alice.host", headers=d2_headers).json()["messages"]
        decrypted = decrypt_direct_message(
            ciphertext_b64=convo[0]["ciphertext_b64"],
            nonce_b64=convo[0]["nonce_b64"],
            own_private_key_b64=d2_reg["e2ee_private_key_b64"],
            peer_public_key_b64=convo[0]["sender_public_key_b64"],
            sender_username="alice.host",
            recipient_username="bob.mobile",
        )
        print(f"[E2EE] Stored ciphertext prefix={convo[0]['ciphertext_b64'][:16]}... | Device 2 decrypted='{decrypted}'")

        # 7. Async I/O concurrent probe check
        probe_results = asyncio.run(fetch_external_sources(["http://127.0.0.1:59991/status"], timeout_seconds=0.3))
        print(f"[Async I/O] Probed {len(probe_results)} endpoint(s) concurrently (handled cleanly: ok={probe_results[0]['ok']})")


if __name__ == "__main__":
    main()
