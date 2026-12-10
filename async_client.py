"""Async I/O service layer for concurrent dashboard fetching and external integrations."""

from __future__ import annotations

import asyncio
from typing import Any, Coroutine, TypeVar
from urllib.parse import urlparse

import httpx

from intrasocial.config import API_INTERNAL_URL

T = TypeVar("T")


def run_async(coro: Coroutine[Any, Any, T]) -> T:
    """Execute an async coroutine safely from synchronous UI handlers."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


def validate_http_url(url: str) -> str:
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("URL must begin with http:// or https:// and include a valid host.")
    return url.strip()


async def _fetch_single_json(
    client: httpx.AsyncClient,
    url: str,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    response = await client.get(url, headers=headers, params=params)
    response.raise_for_status()
    return response.json()


async def fetch_dashboard_bundle(
    token: str,
    base_url: str = API_INTERNAL_URL,
    channel: str = "All",
    search_query: str = "",
    limit: int = 10,
    offset: int = 0,
) -> dict[str, Any]:
    """Concurrently fetch posts, user directory, conversations, and LAN info."""
    headers = {"Authorization": f"Bearer {token}"}
    post_params: dict[str, Any] = {"limit": limit, "offset": offset}
    if channel and channel != "All":
        post_params["channel"] = channel
    if search_query.strip():
        post_params["q"] = search_query.strip()

    async with httpx.AsyncClient(base_url=base_url, timeout=8.0) as client:
        posts_data, users_data, convos_data, lan_data = await asyncio.gather(
            _fetch_single_json(client, "/api/v1/posts", headers=headers, params=post_params),
            _fetch_single_json(client, "/api/v1/users", headers=headers),
            _fetch_single_json(client, "/api/v1/messages/conversations", headers=headers),
            _fetch_single_json(client, "/api/v1/system/lan-info", headers=headers),
        )

    return {
        "feed": posts_data,
        "users": users_data.get("users", []),
        "conversations": convos_data.get("conversations", []),
        "lan_info": lan_data,
    }


async def fetch_external_sources(urls: list[str], timeout_seconds: float = 5.0) -> list[dict[str, Any]]:
    """Concurrently query external or LAN JSON/status endpoints."""
    cleaned_urls = [validate_http_url(u) for u in urls if u.strip()]
    if not cleaned_urls:
        return []

    async def probe(client: httpx.AsyncClient, target: str) -> dict[str, Any]:
        try:
            resp = await client.get(target)
            content_type = resp.headers.get("content-type", "")
            payload: Any = resp.json() if "json" in content_type.lower() else resp.text[:400]
            return {
                "url": target,
                "ok": resp.is_success,
                "status_code": resp.status_code,
                "payload": payload,
            }
        except Exception as exc:
            return {
                "url": target,
                "ok": False,
                "status_code": None,
                "error": str(exc),
            }

    async with httpx.AsyncClient(timeout=timeout_seconds, follow_redirects=False) as client:
        results = await asyncio.gather(*(probe(client, url) for url in cleaned_urls))
    return list(results)


async def dispatch_webhooks(
    webhooks: list[dict[str, Any]],
    event_type: str,
    payload: dict[str, Any],
) -> list[dict[str, Any]]:
    """Concurrently deliver outbound webhook notifications."""
    matching = [w for w in webhooks if w.get("is_active") and w.get("event_type") == event_type]
    if not matching:
        return []

    body = {"event": event_type, "data": payload}

    async def send_one(client: httpx.AsyncClient, hook: dict[str, Any]) -> dict[str, Any]:
        try:
            resp = await client.post(hook["target_url"], json=body)
            return {
                "webhook_id": hook["id"],
                "target_url": hook["target_url"],
                "status_code": resp.status_code,
                "delivered": resp.is_success,
            }
        except Exception as exc:
            return {
                "webhook_id": hook["id"],
                "target_url": hook["target_url"],
                "status_code": None,
                "delivered": False,
                "error": str(exc),
            }

    async with httpx.AsyncClient(timeout=4.0, follow_redirects=False) as client:
        results = await asyncio.gather(*(send_one(client, hook) for hook in matching))
    return list(results)
