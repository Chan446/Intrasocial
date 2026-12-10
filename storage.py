"""SQLite persistence and Python generator-based lazy feed streaming."""

from __future__ import annotations

from contextlib import contextmanager
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterator

from intrasocial.config import DB_PATH
from intrasocial.models import Comment, Message, Post, User, new_entity_id, utc_now_iso


class StorageManager:
    """Thread-safe SQLite repository with generator-backed feed pagination."""

    def __init__(self, db_path: Path | str = DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connection() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    display_name TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'member',
                    department TEXT NOT NULL DEFAULT 'General',
                    bio TEXT NOT NULL DEFAULT '',
                    public_key_b64 TEXT NOT NULL,
                    encrypted_private_key_b64 TEXT NOT NULL,
                    kdf_salt_b64 TEXT NOT NULL,
                    wrap_nonce_b64 TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS posts (
                    id TEXT PRIMARY KEY,
                    author_username TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    title TEXT NOT NULL,
                    content TEXT NOT NULL,
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (author_username) REFERENCES users(username) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS post_likes (
                    post_id TEXT NOT NULL,
                    username TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (post_id, username),
                    FOREIGN KEY (post_id) REFERENCES posts(id) ON DELETE CASCADE,
                    FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS comments (
                    id TEXT PRIMARY KEY,
                    post_id TEXT NOT NULL,
                    author_username TEXT NOT NULL,
                    content TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (post_id) REFERENCES posts(id) ON DELETE CASCADE,
                    FOREIGN KEY (author_username) REFERENCES users(username) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS messages (
                    id TEXT PRIMARY KEY,
                    sender_username TEXT NOT NULL,
                    recipient_username TEXT NOT NULL,
                    ciphertext_b64 TEXT NOT NULL,
                    nonce_b64 TEXT NOT NULL,
                    sender_public_key_b64 TEXT NOT NULL,
                    recipient_public_key_b64 TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (sender_username) REFERENCES users(username) ON DELETE CASCADE,
                    FOREIGN KEY (recipient_username) REFERENCES users(username) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS webhooks (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    target_url TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_posts_created ON posts(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_comments_post ON comments(post_id, created_at ASC);
                CREATE INDEX IF NOT EXISTS idx_messages_pair ON messages(sender_username, recipient_username, created_at ASC);
                """
            )

    @staticmethod
    def _row_to_user(row: sqlite3.Row) -> User:
        return User(
            id=row["id"],
            username=row["username"],
            display_name=row["display_name"],
            role=row["role"],
            department=row["department"],
            bio=row["bio"],
            public_key_b64=row["public_key_b64"],
            is_active=bool(row["is_active"]),
            created_at=row["created_at"],
        )

    def _hydrate_posts(self, conn: sqlite3.Connection, rows: list[sqlite3.Row]) -> list[Post]:
        if not rows:
            return []
        post_ids = [r["id"] for r in rows]
        placeholders = ",".join("?" for _ in post_ids)

        like_rows = conn.execute(
            f"SELECT post_id, username FROM post_likes WHERE post_id IN ({placeholders}) ORDER BY created_at ASC",
            post_ids,
        ).fetchall()
        likes_map: dict[str, list[str]] = {pid: [] for pid in post_ids}
        for lr in like_rows:
            likes_map[lr["post_id"]].append(lr["username"])

        comment_rows = conn.execute(
            f"SELECT post_id, COUNT(*) AS cnt FROM comments WHERE post_id IN ({placeholders}) GROUP BY post_id",
            post_ids,
        ).fetchall()
        comments_map: dict[str, int] = {cr["post_id"]: int(cr["cnt"]) for cr in comment_rows}

        posts: list[Post] = []
        for row in rows:
            pid = row["id"]
            liked_by = likes_map.get(pid, [])
            posts.append(
                Post(
                    id=pid,
                    author_username=row["author_username"],
                    author_display_name=row["author_display_name"],
                    channel=row["channel"],
                    title=row["title"],
                    content=row["content"],
                    tags=json.loads(row["tags_json"]),
                    likes_count=len(liked_by),
                    liked_by=liked_by,
                    comment_count=comments_map.get(pid, 0),
                    created_at=row["created_at"],
                )
            )
        return posts

    def user_count(self) -> int:
        with self._connection() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
            return int(row["cnt"]) if row else 0

    def create_user(
        self,
        username: str,
        display_name: str,
        password_hash: str,
        key_bundle: dict[str, str],
        department: str = "General",
        bio: str = "",
        role: str | None = None,
    ) -> User:
        assigned_role = role or ("admin" if self.user_count() == 0 else "member")
        user = User(
            id=new_entity_id("usr"),
            username=username.strip().lower(),
            display_name=display_name.strip(),
            role=assigned_role,
            department=department.strip() or "General",
            bio=bio.strip(),
            public_key_b64=key_bundle["public_key_b64"],
            is_active=True,
        )
        user.validate()

        with self._connection() as conn:
            existing = conn.execute("SELECT 1 FROM users WHERE username = ?", (user.username,)).fetchone()
            if existing:
                raise ValueError(f"Username '{user.username}' is already taken.")
            conn.execute(
                """
                INSERT INTO users (
                    id, username, display_name, password_hash, role, department, bio,
                    public_key_b64, encrypted_private_key_b64, kdf_salt_b64, wrap_nonce_b64,
                    is_active, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user.id,
                    user.username,
                    user.display_name,
                    password_hash,
                    user.role,
                    user.department,
                    user.bio,
                    user.public_key_b64,
                    key_bundle["encrypted_private_key_b64"],
                    key_bundle["kdf_salt_b64"],
                    key_bundle["wrap_nonce_b64"],
                    1,
                    user.created_at,
                ),
            )
        return user

    def get_user_auth_record(self, username: str) -> dict[str, Any] | None:
        with self._connection() as conn:
            row = conn.execute("SELECT * FROM users WHERE username = ?", (username.strip().lower(),)).fetchone()
            if not row:
                return None
            return {
                "user": self._row_to_user(row),
                "password_hash": row["password_hash"],
                "encrypted_private_key_b64": row["encrypted_private_key_b64"],
                "kdf_salt_b64": row["kdf_salt_b64"],
                "wrap_nonce_b64": row["wrap_nonce_b64"],
            }

    def get_user(self, username: str) -> User | None:
        with self._connection() as conn:
            row = conn.execute("SELECT * FROM users WHERE username = ?", (username.strip().lower(),)).fetchone()
            return self._row_to_user(row) if row else None

    def list_users(self) -> list[User]:
        with self._connection() as conn:
            rows = conn.execute("SELECT * FROM users ORDER BY created_at ASC").fetchall()
            return [self._row_to_user(r) for r in rows]

    def update_user_profile(self, username: str, display_name: str, department: str, bio: str) -> User | None:
        clean_name = display_name.strip()
        if not clean_name:
            raise ValueError("Display name cannot be empty.")
        with self._connection() as conn:
            conn.execute(
                "UPDATE users SET display_name = ?, department = ?, bio = ? WHERE username = ?",
                (clean_name, department.strip() or "General", bio.strip(), username.strip().lower()),
            )
            row = conn.execute("SELECT * FROM users WHERE username = ?", (username.strip().lower(),)).fetchone()
            return self._row_to_user(row) if row else None

    def update_user_role(self, username: str, new_role: str) -> User | None:
        target = self.get_user(username)
        if not target:
            return None
        target.role = new_role
        target.validate()
        with self._connection() as conn:
            conn.execute("UPDATE users SET role = ? WHERE username = ?", (new_role, target.username))
            row = conn.execute("SELECT * FROM users WHERE username = ?", (target.username,)).fetchone()
            return self._row_to_user(row) if row else None

    def create_post(
        self,
        author: User,
        channel: str,
        title: str,
        content: str,
        tags: list[str] | None = None,
    ) -> Post:
        cleaned_tags = [t.strip().lower() for t in (tags or []) if t.strip()][:8]
        post = Post(
            id=new_entity_id("pst"),
            author_username=author.username,
            author_display_name=author.display_name,
            channel=channel.strip(),
            title=title.strip(),
            content=content.strip(),
            tags=cleaned_tags,
        )
        post.validate()

        with self._connection() as conn:
            conn.execute(
                """
                INSERT INTO posts (id, author_username, channel, title, content, tags_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    post.id,
                    post.author_username,
                    post.channel,
                    post.title,
                    post.content,
                    json.dumps(post.tags),
                    post.created_at,
                ),
            )
        return post

    def get_post(self, post_id: str) -> Post | None:
        with self._connection() as conn:
            row = conn.execute(
                """
                SELECT p.*, u.display_name AS author_display_name
                FROM posts p
                JOIN users u ON u.username = p.author_username
                WHERE p.id = ?
                """,
                (post_id,),
            ).fetchone()
            if not row:
                return None
            return self._hydrate_posts(conn, [row])[0]

    def delete_post(self, post_id: str) -> bool:
        with self._connection() as conn:
            cur = conn.execute("DELETE FROM posts WHERE id = ?", (post_id,))
            return cur.rowcount > 0

    def toggle_post_like(self, post_id: str, username: str) -> Post | None:
        with self._connection() as conn:
            exists = conn.execute("SELECT 1 FROM posts WHERE id = ?", (post_id,)).fetchone()
            if not exists:
                return None
            liked = conn.execute(
                "SELECT 1 FROM post_likes WHERE post_id = ? AND username = ?",
                (post_id, username),
            ).fetchone()
            if liked:
                conn.execute("DELETE FROM post_likes WHERE post_id = ? AND username = ?", (post_id, username))
            else:
                conn.execute(
                    "INSERT INTO post_likes (post_id, username, created_at) VALUES (?, ?, ?)",
                    (post_id, username, utc_now_iso()),
                )
        return self.get_post(post_id)

    def stream_feed_batches(
        self,
        channel: str | None = None,
        search_query: str | None = None,
        batch_size: int = 10,
        start_offset: int = 0,
    ) -> Iterator[list[Post]]:
        """Generator: lazily yield batches of Post objects without loading the full table."""
        offset = max(0, start_offset)
        size = max(1, min(batch_size, 50))

        while True:
            clauses: list[str] = []
            params: list[Any] = []
            if channel and channel != "All":
                clauses.append("p.channel = ?")
                params.append(channel)
            if search_query and search_query.strip():
                like_term = f"%{search_query.strip().lower()}%"
                clauses.append(
                    "(LOWER(p.title) LIKE ? OR LOWER(p.content) LIKE ? OR LOWER(p.author_username) LIKE ?)"
                )
                params.extend([like_term, like_term, like_term])

            where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            query_sql = f"""
                SELECT p.*, u.display_name AS author_display_name
                FROM posts p
                JOIN users u ON u.username = p.author_username
                {where_sql}
                ORDER BY p.created_at DESC
                LIMIT ? OFFSET ?
            """
            with self._connection() as conn:
                rows = conn.execute(query_sql, (*params, size, offset)).fetchall()
                if not rows:
                    break
                posts = self._hydrate_posts(conn, rows)
            yield posts
            if len(posts) < size:
                break
            offset += size

    def iter_feed_posts(
        self,
        channel: str | None = None,
        search_query: str | None = None,
        batch_size: int = 10,
        start_offset: int = 0,
    ) -> Iterator[Post]:
        """Generator: yield individual Post items across lazy batches."""
        for batch in self.stream_feed_batches(
            channel=channel,
            search_query=search_query,
            batch_size=batch_size,
            start_offset=start_offset,
        ):
            yield from batch

    def get_feed_page(
        self,
        channel: str | None = None,
        search_query: str | None = None,
        limit: int = 10,
        offset: int = 0,
    ) -> tuple[list[Post], bool]:
        """Fetch one page via the generator, probing limit+1 for has_more."""
        safe_limit = max(1, min(limit, 50))
        gen = self.iter_feed_posts(
            channel=channel,
            search_query=search_query,
            batch_size=safe_limit + 1,
            start_offset=offset,
        )
        collected: list[Post] = []
        for post in gen:
            collected.append(post)
            if len(collected) > safe_limit:
                break
        has_more = len(collected) > safe_limit
        return collected[:safe_limit], has_more

    def create_comment(self, post_id: str, author: User, content: str) -> Comment:
        comment = Comment(
            id=new_entity_id("cmt"),
            post_id=post_id,
            author_username=author.username,
            author_display_name=author.display_name,
            content=content.strip(),
        )
        comment.validate()
        with self._connection() as conn:
            exists = conn.execute("SELECT 1 FROM posts WHERE id = ?", (post_id,)).fetchone()
            if not exists:
                raise LookupError("Target post not found.")
            conn.execute(
                "INSERT INTO comments (id, post_id, author_username, content, created_at) VALUES (?, ?, ?, ?, ?)",
                (comment.id, comment.post_id, comment.author_username, comment.content, comment.created_at),
            )
        return comment

    def list_comments(self, post_id: str) -> list[Comment]:
        with self._connection() as conn:
            rows = conn.execute(
                """
                SELECT c.*, u.display_name AS author_display_name
                FROM comments c
                JOIN users u ON u.username = c.author_username
                WHERE c.post_id = ?
                ORDER BY c.created_at ASC
                """,
                (post_id,),
            ).fetchall()
            return [
                Comment(
                    id=r["id"],
                    post_id=r["post_id"],
                    author_username=r["author_username"],
                    author_display_name=r["author_display_name"],
                    content=r["content"],
                    created_at=r["created_at"],
                )
                for r in rows
            ]

    def create_message(
        self,
        sender_username: str,
        recipient_username: str,
        ciphertext_b64: str,
        nonce_b64: str,
        sender_public_key_b64: str,
        recipient_public_key_b64: str,
    ) -> Message:
        msg = Message(
            id=new_entity_id("msg"),
            sender_username=sender_username.strip().lower(),
            recipient_username=recipient_username.strip().lower(),
            ciphertext_b64=ciphertext_b64.strip(),
            nonce_b64=nonce_b64.strip(),
            sender_public_key_b64=sender_public_key_b64.strip(),
            recipient_public_key_b64=recipient_public_key_b64.strip(),
        )
        msg.validate()
        with self._connection() as conn:
            recipient = conn.execute("SELECT 1 FROM users WHERE username = ?", (msg.recipient_username,)).fetchone()
            if not recipient:
                raise LookupError(f"Recipient '{msg.recipient_username}' not found.")
            conn.execute(
                """
                INSERT INTO messages (
                    id, sender_username, recipient_username, ciphertext_b64, nonce_b64,
                    sender_public_key_b64, recipient_public_key_b64, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    msg.id,
                    msg.sender_username,
                    msg.recipient_username,
                    msg.ciphertext_b64,
                    msg.nonce_b64,
                    msg.sender_public_key_b64,
                    msg.recipient_public_key_b64,
                    msg.created_at,
                ),
            )
        return msg

    def list_conversation_messages(self, user_a: str, user_b: str, limit: int = 100) -> list[Message]:
        ua = user_a.strip().lower()
        ub = user_b.strip().lower()
        with self._connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM messages
                WHERE (sender_username = ? AND recipient_username = ?)
                   OR (sender_username = ? AND recipient_username = ?)
                ORDER BY created_at ASC
                LIMIT ?
                """,
                (ua, ub, ub, ua, max(1, min(limit, 500))),
            ).fetchall()
            return [
                Message(
                    id=r["id"],
                    sender_username=r["sender_username"],
                    recipient_username=r["recipient_username"],
                    ciphertext_b64=r["ciphertext_b64"],
                    nonce_b64=r["nonce_b64"],
                    sender_public_key_b64=r["sender_public_key_b64"],
                    recipient_public_key_b64=r["recipient_public_key_b64"],
                    created_at=r["created_at"],
                )
                for r in rows
            ]

    def list_conversation_partners(self, username: str) -> list[dict[str, Any]]:
        uname = username.strip().lower()
        with self._connection() as conn:
            rows = conn.execute(
                """
                SELECT
                    CASE WHEN sender_username = ? THEN recipient_username ELSE sender_username END AS partner,
                    MAX(created_at) AS last_message_at,
                    COUNT(*) AS message_count
                FROM messages
                WHERE sender_username = ? OR recipient_username = ?
                GROUP BY partner
                ORDER BY last_message_at DESC
                """,
                (uname, uname, uname),
            ).fetchall()
            return [
                {
                    "partner_username": r["partner"],
                    "last_message_at": r["last_message_at"],
                    "message_count": int(r["message_count"]),
                }
                for r in rows
            ]

    def create_webhook(self, name: str, target_url: str, event_type: str, created_by: str) -> dict[str, Any]:
        if not name.strip():
            raise ValueError("Webhook name cannot be empty.")
        webhook = {
            "id": new_entity_id("whk"),
            "name": name.strip(),
            "target_url": target_url.strip(),
            "event_type": event_type.strip() or "post.created",
            "created_by": created_by,
            "is_active": True,
            "created_at": utc_now_iso(),
        }
        with self._connection() as conn:
            conn.execute(
                """
                INSERT INTO webhooks (id, name, target_url, event_type, created_by, is_active, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    webhook["id"],
                    webhook["name"],
                    webhook["target_url"],
                    webhook["event_type"],
                    webhook["created_by"],
                    1,
                    webhook["created_at"],
                ),
            )
        return webhook

    def list_webhooks(self, event_type: str | None = None) -> list[dict[str, Any]]:
        with self._connection() as conn:
            if event_type:
                rows = conn.execute(
                    "SELECT * FROM webhooks WHERE event_type = ? ORDER BY created_at DESC",
                    (event_type,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM webhooks ORDER BY created_at DESC").fetchall()
            return [
                {
                    "id": r["id"],
                    "name": r["name"],
                    "target_url": r["target_url"],
                    "event_type": r["event_type"],
                    "created_by": r["created_by"],
                    "is_active": bool(r["is_active"]),
                    "created_at": r["created_at"],
                }
                for r in rows
            ]

    def delete_webhook(self, webhook_id: str) -> bool:
        with self._connection() as conn:
            cur = conn.execute("DELETE FROM webhooks WHERE id = ?", (webhook_id,))
            return cur.rowcount > 0
