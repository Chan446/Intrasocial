"""FastAPI REST API for IntraSocial user profiles, posts, E2EE messages, and external integrations."""

from __future__ import annotations

from typing import Any

from fastapi import BackgroundTasks, Depends, FastAPI, Header, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
import jwt
from pydantic import BaseModel, Field

from intrasocial.async_client import dispatch_webhooks, fetch_external_sources, validate_http_url
from intrasocial.config import API_PORT, CHANNELS, UI_PORT, detect_lan_ip
from intrasocial.models import User
from intrasocial.security import (
    AuthenticationError,
    AuthorizationError,
    create_access_token,
    decode_access_token,
    generate_e2ee_key_bundle,
    hash_password,
    require_auth,
    require_ownership,
    require_role,
    unwrap_private_key,
    verify_password,
)
from intrasocial.storage import StorageManager


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=32)
    display_name: str = Field(..., min_length=1, max_length=80)
    password: str = Field(..., min_length=8, max_length=128)
    department: str = Field(default="General", max_length=60)
    bio: str = Field(default="", max_length=280)


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=32)
    password: str = Field(..., min_length=1, max_length=128)


class ProfileUpdateRequest(BaseModel):
    display_name: str = Field(..., min_length=1, max_length=80)
    department: str = Field(default="General", max_length=60)
    bio: str = Field(default="", max_length=280)


class RoleUpdateRequest(BaseModel):
    role: str = Field(...)


class CreatePostRequest(BaseModel):
    channel: str = Field(default="General")
    title: str = Field(..., min_length=1, max_length=160)
    content: str = Field(..., min_length=1, max_length=5000)
    tags: list[str] = Field(default_factory=list)


class CreateCommentRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=2000)


class SendMessageRequest(BaseModel):
    recipient_username: str = Field(..., min_length=3, max_length=32)
    ciphertext_b64: str = Field(..., min_length=1)
    nonce_b64: str = Field(..., min_length=1)
    sender_public_key_b64: str = Field(..., min_length=1)
    recipient_public_key_b64: str = Field(..., min_length=1)


class CreateWebhookRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=80)
    target_url: str = Field(..., min_length=8, max_length=500)
    event_type: str = Field(default="post.created", max_length=40)


class ExternalFetchRequest(BaseModel):
    urls: list[str] = Field(..., min_length=1, max_length=10)


def create_app(storage: StorageManager | None = None) -> FastAPI:
    repo = storage or StorageManager()

    app = FastAPI(
        title="IntraSocial LAN API",
        version="1.0.0",
        description="LAN-based internal social platform REST API with JWT auth, RBAC decorators, generator feeds, async I/O, and X25519 + AES-256-GCM E2EE messaging.",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.exception_handler(AuthenticationError)
    async def auth_exc_handler(_request: Request, exc: AuthenticationError) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_401_UNAUTHORIZED, content={"detail": str(exc)})

    @app.exception_handler(AuthorizationError)
    async def authz_exc_handler(_request: Request, exc: AuthorizationError) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_403_FORBIDDEN, content={"detail": str(exc)})

    @app.exception_handler(ValueError)
    async def value_exc_handler(_request: Request, exc: ValueError) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_400_BAD_REQUEST, content={"detail": str(exc)})

    @app.exception_handler(LookupError)
    async def lookup_exc_handler(_request: Request, exc: LookupError) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_404_NOT_FOUND, content={"detail": str(exc)})

    def get_current_user(authorization: str | None = Header(default=None)) -> User:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise AuthenticationError("Missing Bearer token.")
        token = authorization.split(" ", 1)[1].strip()
        try:
            payload = decode_access_token(token)
        except jwt.PyJWTError as exc:
            raise AuthenticationError("Invalid or expired session token.") from exc
        username = str(payload.get("sub", ""))
        user = repo.get_user(username)
        if not user or not user.is_active:
            raise AuthenticationError("Authenticated user no longer exists or is inactive.")
        return user

    @require_auth
    def _build_feed_response(
        current_user: User,
        channel: str | None,
        q: str | None,
        limit: int,
        offset: int,
    ) -> dict[str, Any]:
        posts, has_more = repo.get_feed_page(channel=channel, search_query=q, limit=limit, offset=offset)
        return {
            "posts": [p.to_dict() for p in posts],
            "limit": limit,
            "offset": offset,
            "has_more": has_more,
            "requested_by": current_user.username,
        }

    @require_auth
    def _create_post_action(current_user: User, body: CreatePostRequest) -> dict[str, Any]:
        return repo.create_post(
            author=current_user,
            channel=body.channel,
            title=body.title,
            content=body.content,
            tags=body.tags,
        ).to_dict()

    @require_ownership(lambda post_id, **_kwargs: (p.author_username if (p := repo.get_post(post_id)) else None))
    def _delete_post_action(post_id: str, current_user: User) -> bool:
        _ = current_user
        return repo.delete_post(post_id)

    @require_role("admin")
    def _set_user_role_action(current_user: User, target_username: str, role: str) -> User:
        _ = current_user
        updated = repo.update_user_role(target_username, role)
        if not updated:
            raise LookupError("Target user not found.")
        return updated

    @require_role("admin")
    def _create_webhook_action(current_user: User, body: CreateWebhookRequest) -> dict[str, Any]:
        validated_url = validate_http_url(body.target_url)
        return repo.create_webhook(
            name=body.name,
            target_url=validated_url,
            event_type=body.event_type,
            created_by=current_user.username,
        )

    @require_role("admin")
    def _delete_webhook_action(current_user: User, webhook_id: str) -> bool:
        _ = current_user
        return repo.delete_webhook(webhook_id)

    @app.get("/api/v1/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "intrasocial-api"}

    @app.get("/api/v1/system/lan-info")
    def lan_info(current_user: User = Depends(get_current_user)) -> dict[str, Any]:
        _ = current_user
        lan_ip = detect_lan_ip()
        return {
            "lan_ip": lan_ip,
            "api_url": f"http://{lan_ip}:{API_PORT}",
            "ui_url": f"http://{lan_ip}:{UI_PORT}",
            "channels": list(CHANNELS),
        }

    @app.post("/api/v1/auth/register", status_code=status.HTTP_201_CREATED)
    def register(body: RegisterRequest) -> dict[str, Any]:
        pwd_hash = hash_password(body.password)
        key_bundle = generate_e2ee_key_bundle(body.password)
        try:
            user = repo.create_user(
                username=body.username,
                display_name=body.display_name,
                password_hash=pwd_hash,
                key_bundle=key_bundle,
                department=body.department,
                bio=body.bio,
            )
        except ValueError as exc:
            msg = str(exc)
            if "already taken" in msg:
                return JSONResponse(status_code=status.HTTP_409_CONFLICT, content={"detail": msg})
            raise

        private_key_b64 = unwrap_private_key(
            body.password,
            key_bundle["encrypted_private_key_b64"],
            key_bundle["kdf_salt_b64"],
            key_bundle["wrap_nonce_b64"],
        )
        token = create_access_token(user.username, user.role)
        return {
            "access_token": token,
            "token_type": "bearer",
            "user": user.to_public_dict(),
            "e2ee_private_key_b64": private_key_b64,
        }

    @app.post("/api/v1/auth/login")
    def login(body: LoginRequest) -> dict[str, Any]:
        record = repo.get_user_auth_record(body.username)
        if not record or not verify_password(body.password, record["password_hash"]):
            raise AuthenticationError("Invalid username or password.")
        user: User = record["user"]
        if not user.is_active:
            raise AuthenticationError("Account is disabled.")

        private_key_b64 = unwrap_private_key(
            body.password,
            record["encrypted_private_key_b64"],
            record["kdf_salt_b64"],
            record["wrap_nonce_b64"],
        )
        token = create_access_token(user.username, user.role)
        return {
            "access_token": token,
            "token_type": "bearer",
            "user": user.to_public_dict(),
            "e2ee_private_key_b64": private_key_b64,
        }

    @app.get("/api/v1/auth/me")
    def me(current_user: User = Depends(get_current_user)) -> dict[str, Any]:
        return {"user": current_user.to_public_dict()}

    @app.get("/api/v1/users")
    def list_users(current_user: User = Depends(get_current_user)) -> dict[str, Any]:
        _ = current_user
        return {"users": [u.to_public_dict() for u in repo.list_users()]}

    @app.get("/api/v1/users/{username}")
    def get_user_profile(username: str, current_user: User = Depends(get_current_user)) -> dict[str, Any]:
        _ = current_user
        user = repo.get_user(username)
        if not user:
            raise LookupError("User not found.")
        return {"user": user.to_public_dict()}

    @app.put("/api/v1/users/me")
    def update_my_profile(body: ProfileUpdateRequest, current_user: User = Depends(get_current_user)) -> dict[str, Any]:
        updated = repo.update_user_profile(current_user.username, body.display_name, body.department, body.bio)
        if not updated:
            raise LookupError("User not found.")
        return {"user": updated.to_public_dict()}

    @app.patch("/api/v1/users/{username}/role")
    def update_role(username: str, body: RoleUpdateRequest, current_user: User = Depends(get_current_user)) -> dict[str, Any]:
        updated = _set_user_role_action(current_user=current_user, target_username=username, role=body.role)
        return {"user": updated.to_public_dict()}

    @app.get("/api/v1/posts")
    def list_posts(
        channel: str | None = Query(default=None),
        q: str | None = Query(default=None),
        limit: int = Query(default=10, ge=1, le=50),
        offset: int = Query(default=0, ge=0),
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        return _build_feed_response(current_user=current_user, channel=channel, q=q, limit=limit, offset=offset)

    @app.post("/api/v1/posts", status_code=status.HTTP_201_CREATED)
    def create_post(
        body: CreatePostRequest,
        background_tasks: BackgroundTasks,
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        post_dict = _create_post_action(current_user=current_user, body=body)
        webhooks = repo.list_webhooks(event_type="post.created")
        if webhooks:
            background_tasks.add_task(dispatch_webhooks, webhooks, "post.created", post_dict)
        return {"post": post_dict}

    @app.delete("/api/v1/posts/{post_id}")
    def delete_post(post_id: str, current_user: User = Depends(get_current_user)) -> dict[str, Any]:
        deleted = _delete_post_action(post_id=post_id, current_user=current_user)
        if not deleted:
            raise LookupError("Target post not found.")
        return {"deleted": True, "post_id": post_id}

    @app.post("/api/v1/posts/{post_id}/like")
    def toggle_like(post_id: str, current_user: User = Depends(get_current_user)) -> dict[str, Any]:
        updated = repo.toggle_post_like(post_id, current_user.username)
        if not updated:
            raise LookupError("Post not found.")
        return {"post": updated.to_dict()}

    @app.get("/api/v1/posts/{post_id}/comments")
    def get_comments(post_id: str, current_user: User = Depends(get_current_user)) -> dict[str, Any]:
        _ = current_user
        if not repo.get_post(post_id):
            raise LookupError("Post not found.")
        return {"comments": [c.to_dict() for c in repo.list_comments(post_id)]}

    @app.post("/api/v1/posts/{post_id}/comments", status_code=status.HTTP_201_CREATED)
    def add_comment(
        post_id: str,
        body: CreateCommentRequest,
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        comment = repo.create_comment(post_id=post_id, author=current_user, content=body.content)
        return {"comment": comment.to_dict()}

    @app.post("/api/v1/messages", status_code=status.HTTP_201_CREATED)
    def send_message(body: SendMessageRequest, current_user: User = Depends(get_current_user)) -> dict[str, Any]:
        msg = repo.create_message(
            sender_username=current_user.username,
            recipient_username=body.recipient_username,
            ciphertext_b64=body.ciphertext_b64,
            nonce_b64=body.nonce_b64,
            sender_public_key_b64=body.sender_public_key_b64,
            recipient_public_key_b64=body.recipient_public_key_b64,
        )
        return {"message": msg.to_dict()}

    @app.get("/api/v1/messages/conversations")
    def list_conversations(current_user: User = Depends(get_current_user)) -> dict[str, Any]:
        return {"conversations": repo.list_conversation_partners(current_user.username)}

    @app.get("/api/v1/messages/with/{peer_username}")
    def get_conversation(
        peer_username: str,
        limit: int = Query(default=100, ge=1, le=500),
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        if not repo.get_user(peer_username):
            raise LookupError("Peer user not found.")
        msgs = repo.list_conversation_messages(current_user.username, peer_username, limit=limit)
        return {"messages": [m.to_dict() for m in msgs]}

    @app.get("/api/v1/integrations/webhooks")
    def list_webhooks(current_user: User = Depends(get_current_user)) -> dict[str, Any]:
        _ = current_user
        return {"webhooks": repo.list_webhooks()}

    @app.post("/api/v1/integrations/webhooks", status_code=status.HTTP_201_CREATED)
    def create_webhook(body: CreateWebhookRequest, current_user: User = Depends(get_current_user)) -> dict[str, Any]:
        return {"webhook": _create_webhook_action(current_user=current_user, body=body)}

    @app.delete("/api/v1/integrations/webhooks/{webhook_id}")
    def delete_webhook(webhook_id: str, current_user: User = Depends(get_current_user)) -> dict[str, Any]:
        deleted = _delete_webhook_action(current_user=current_user, webhook_id=webhook_id)
        if not deleted:
            raise LookupError("Webhook not found.")
        return {"deleted": True, "webhook_id": webhook_id}

    @app.post("/api/v1/integrations/fetch-external")
    async def fetch_external(
        body: ExternalFetchRequest,
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        _ = current_user
        results = await fetch_external_sources(body.urls)
        return {"results": results}

    return app


app = create_app()
