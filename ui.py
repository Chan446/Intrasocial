"""Streamlit interactive web interface for IntraSocial (mobile-friendly, emoji-free)."""

from __future__ import annotations

import html
from pathlib import Path
import sys
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import httpx
import streamlit as st

from intrasocial.async_client import fetch_dashboard_bundle, run_async
from intrasocial.config import API_INTERNAL_URL, CHANNELS, VALID_ROLES
from intrasocial.security import decrypt_direct_message, encrypt_direct_message

APP_CSS = """
<style>
.block-container {
    max-width: 820px;
    padding-top: 1.1rem;
    padding-bottom: 2.5rem;
}
.intra-header {
    background: #0f172a;
    color: #f8fafc;
    padding: 1rem 1.2rem;
    border-radius: 10px;
    margin-bottom: 1rem;
}
.intra-header h1 {
    margin: 0;
    font-size: 1.35rem;
    font-weight: 700;
    letter-spacing: -0.01em;
}
.intra-header p {
    margin: 0.25rem 0 0 0;
    color: #cbd5e1;
    font-size: 0.88rem;
}
.post-card {
    background: #ffffff;
    border: 1px solid #e2e8f0;
    border-radius: 10px;
    padding: 1rem 1.1rem;
    margin-bottom: 0.65rem;
}
.post-meta {
    font-size: 0.8rem;
    color: #475569;
    margin-bottom: 0.35rem;
}
.post-title {
    font-size: 1.05rem;
    font-weight: 600;
    color: #0f172a;
    margin-bottom: 0.35rem;
}
.post-body {
    font-size: 0.94rem;
    color: #1e293b;
    line-height: 1.5;
    white-space: pre-wrap;
}
.badge {
    display: inline-block;
    background: #eff6ff;
    color: #1d4ed8;
    border: 1px solid #bfdbfe;
    border-radius: 999px;
    padding: 0.1rem 0.55rem;
    font-size: 0.74rem;
    font-weight: 600;
    margin-right: 0.4rem;
}
.msg-box {
    background: #f8fafc;
    border: 1px solid #e2e8f0;
    border-radius: 8px;
    padding: 0.65rem 0.85rem;
    margin-bottom: 0.45rem;
}
@media (max-width: 640px) {
    .block-container {
        padding-left: 0.75rem;
        padding-right: 0.75rem;
    }
    .stButton > button {
        width: 100%;
    }
}
</style>
"""

st.set_page_config(
    page_title="IntraSocial | LAN Network",
    layout="centered",
    initial_sidebar_state="collapsed",
)
st.markdown(APP_CSS, unsafe_allow_html=True)


def _auth_headers() -> dict[str, str]:
    token = st.session_state.get("access_token", "")
    return {"Authorization": f"Bearer {token}"} if token else {}


def _format_error(detail: Any) -> str:
    if isinstance(detail, list):
        parts: list[str] = []
        for item in detail:
            if isinstance(item, dict):
                loc = item.get("loc", [])
                field = str(loc[-1]) if loc else "input"
                parts.append(f"{field}: {item.get('msg', 'Invalid value')}")
            else:
                parts.append(str(item))
        return "; ".join(parts) if parts else "Validation error."
    return str(detail)


def _api_request(
    method: str,
    path: str,
    json_body: dict[str, Any] | None = None,
    params: dict[str, Any] | None = None,
) -> tuple[bool, Any]:
    try:
        with httpx.Client(base_url=API_INTERNAL_URL, timeout=10.0) as client:
            resp = client.request(method, path, headers=_auth_headers(), json=json_body, params=params)
        if resp.is_success:
            return True, resp.json()
        try:
            detail = resp.json().get("detail", resp.text)
        except Exception:
            detail = resp.text
        return False, _format_error(detail)
    except Exception as exc:
        return False, f"API connection error: {exc}"


def _clear_session() -> None:
    for key in ("access_token", "user", "e2ee_private_key_b64", "feed_offset"):
        st.session_state.pop(key, None)


def _render_auth_view() -> None:
    st.markdown(
        '<div class="intra-header">'
        "<h1>IntraSocial</h1>"
        "<p>LAN-Based Internal Social Media Platform with End-to-End Encrypted Messaging</p>"
        "</div>",
        unsafe_allow_html=True,
    )

    tab_login, tab_register = st.tabs(["Sign In", "Create Account"])

    with tab_login:
        with st.form("login_form"):
            username = st.text_input("Username", placeholder="e.g. alice")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button("Sign In", type="primary", use_container_width=True)
        if submitted:
            ok, data = _api_request("POST", "/api/v1/auth/login", json_body={"username": username, "password": password})
            if ok:
                st.session_state["access_token"] = data["access_token"]
                st.session_state["user"] = data["user"]
                st.session_state["e2ee_private_key_b64"] = data["e2ee_private_key_b64"]
                st.session_state["feed_offset"] = 0
                st.rerun()
            else:
                st.error(str(data))

    with tab_register:
        with st.form("register_form"):
            r_username = st.text_input("Username (3-32 chars)", placeholder="e.g. bob.ops")
            r_display = st.text_input("Display Name", placeholder="e.g. Bob Operations")
            r_dept = st.text_input("Department", value="Engineering")
            r_bio = st.text_area("Short Bio", height=70)
            r_password = st.text_input("Password (min 8 chars)", type="password")
            r_submit = st.form_submit_button("Create Account", type="primary", use_container_width=True)
        if r_submit:
            ok, data = _api_request(
                "POST",
                "/api/v1/auth/register",
                json_body={
                    "username": r_username,
                    "display_name": r_display,
                    "department": r_dept,
                    "bio": r_bio,
                    "password": r_password,
                },
            )
            if ok:
                st.session_state["access_token"] = data["access_token"]
                st.session_state["user"] = data["user"]
                st.session_state["e2ee_private_key_b64"] = data["e2ee_private_key_b64"]
                st.session_state["feed_offset"] = 0
                st.rerun()
            else:
                st.error(str(data))


def _render_feed_tab(current_user: dict[str, Any], feed_data: dict[str, Any]) -> None:
    with st.expander("Create New Post", expanded=False):
        with st.form("create_post_form", clear_on_submit=True):
            channel = st.selectbox("Channel", list(CHANNELS))
            title = st.text_input("Title", max_chars=160)
            content = st.text_area("Content", height=110, max_chars=5000)
            tags_raw = st.text_input("Tags (comma-separated)", placeholder="lan, release, update")
            post_submit = st.form_submit_button("Publish Post", type="primary", use_container_width=True)
        if post_submit:
            tags = [t.strip() for t in tags_raw.split(",") if t.strip()]
            ok, res = _api_request(
                "POST",
                "/api/v1/posts",
                json_body={"channel": channel, "title": title, "content": content, "tags": tags},
            )
            if ok:
                st.success("Post published.")
                st.rerun()
            else:
                st.error(str(res))

    col_ch, col_q = st.columns([1, 2])
    with col_ch:
        selected_channel = st.selectbox("Filter Channel", ["All", *CHANNELS], key="filter_channel")
    with col_q:
        search_q = st.text_input("Search Posts", key="search_query", placeholder="Title, body, or username")

    if selected_channel != "All" or search_q.strip():
        ok, filtered = _api_request(
            "GET",
            "/api/v1/posts",
            params={
                "channel": None if selected_channel == "All" else selected_channel,
                "q": search_q.strip() or None,
                "limit": 10,
                "offset": st.session_state.get("feed_offset", 0),
            },
        )
        if ok:
            feed_data = filtered

    posts = feed_data.get("posts", [])
    has_more = bool(feed_data.get("has_more", False))
    offset = int(st.session_state.get("feed_offset", 0))

    if not posts:
        st.info("No posts match the current filter. Publish the first post above.")
    else:
        for post in posts:
            pid = post["id"]
            liked_by = post.get("liked_by", [])
            user_liked = current_user["username"] in liked_by
            tags_html = " ".join(f'<span class="badge">#{html.escape(t)}</span>' for t in post.get("tags", []))

            st.markdown(
                f'<div class="post-card">'
                f'<div class="post-meta">'
                f'<span class="badge">{html.escape(post["channel"])}</span>'
                f'<strong>{html.escape(post["author_display_name"])}</strong> (@{html.escape(post["author_username"])}) '
                f'| {html.escape(post["created_at"][:19].replace("T", " "))} UTC'
                f"</div>"
                f'<div class="post-title">{html.escape(post["title"])}</div>'
                f'<div class="post-body">{html.escape(post["content"])}</div>'
                f'<div style="margin-top:0.5rem;">{tags_html}</div>'
                f"</div>",
                unsafe_allow_html=True,
            )

            c_like, c_stat, c_del = st.columns([1.2, 2.2, 1])
            with c_like:
                like_label = f"Unlike ({post['likes_count']})" if user_liked else f"Like ({post['likes_count']})"
                if st.button(like_label, key=f"like_{pid}", use_container_width=True):
                    ok, err = _api_request("POST", f"/api/v1/posts/{pid}/like")
                    if ok:
                        st.rerun()
                    else:
                        st.error(str(err))
            with c_stat:
                st.caption(f"Comments: {post['comment_count']}")
            with c_del:
                can_del = current_user["username"] == post["author_username"] or current_user["role"] in ("moderator", "admin")
                if can_del and st.button("Delete", key=f"del_{pid}", use_container_width=True):
                    ok, err = _api_request("DELETE", f"/api/v1/posts/{pid}")
                    if ok:
                        st.rerun()
                    else:
                        st.error(str(err))

            with st.expander(f"Comments ({post['comment_count']})"):
                ok_c, c_data = _api_request("GET", f"/api/v1/posts/{pid}/comments")
                if ok_c:
                    for cmt in c_data.get("comments", []):
                        st.markdown(
                            f"**{html.escape(cmt['author_display_name'])}** (@{html.escape(cmt['author_username'])}): "
                            f"{html.escape(cmt['content'])}"
                        )
                with st.form(f"cmt_form_{pid}", clear_on_submit=True):
                    cmt_text = st.text_input("Write a comment", key=f"cmt_input_{pid}", max_chars=2000)
                    cmt_btn = st.form_submit_button("Post Comment", use_container_width=True)
                if cmt_btn:
                    ok_add, add_res = _api_request("POST", f"/api/v1/posts/{pid}/comments", json_body={"content": cmt_text})
                    if ok_add:
                        st.rerun()
                    else:
                        st.error(str(add_res))

    nav_prev, nav_next = st.columns(2)
    with nav_prev:
        if offset > 0 and st.button("Previous Page", use_container_width=True):
            st.session_state["feed_offset"] = max(0, offset - 10)
            st.rerun()
    with nav_next:
        if has_more and st.button("Next Page", use_container_width=True):
            st.session_state["feed_offset"] = offset + 10
            st.rerun()


def _render_messages_tab(current_user: dict[str, Any], users: list[dict[str, Any]]) -> None:
    st.subheader("End-to-End Encrypted Direct Messages (X25519 + AES-256-GCM)")
    peers = [u for u in users if u["username"] != current_user["username"]]
    if not peers:
        st.info("Register at least one other user on the network to send encrypted messages.")
        return

    peer_map = {f"{u['display_name']} (@{u['username']})": u for u in peers}
    selected_label = st.selectbox("Select Recipient", list(peer_map.keys()))
    peer = peer_map[selected_label]

    own_priv = st.session_state.get("e2ee_private_key_b64", "")
    ok_msgs, msg_data = _api_request("GET", f"/api/v1/messages/with/{peer['username']}")
    if ok_msgs:
        for msg in msg_data.get("messages", []):
            is_sender = msg["sender_username"] == current_user["username"]
            peer_pub = msg["recipient_public_key_b64"] if is_sender else msg["sender_public_key_b64"]
            try:
                plaintext = decrypt_direct_message(
                    ciphertext_b64=msg["ciphertext_b64"],
                    nonce_b64=msg["nonce_b64"],
                    own_private_key_b64=own_priv,
                    peer_public_key_b64=peer_pub,
                    sender_username=msg["sender_username"],
                    recipient_username=msg["recipient_username"],
                )
            except Exception:
                plaintext = "[Unable to decrypt with current key]"
            who = "You" if is_sender else peer["display_name"]
            st.markdown(
                f'<div class="msg-box"><strong>{html.escape(who)}</strong> '
                f'<span style="color:#64748b;font-size:0.78rem;">({html.escape(msg["created_at"][:19].replace("T", " "))} UTC)</span><br>'
                f'{html.escape(plaintext)}</div>',
                unsafe_allow_html=True,
            )

    with st.form("dm_form", clear_on_submit=True):
        body_text = st.text_area("Encrypted Message", height=80)
        send_btn = st.form_submit_button("Encrypt and Send", type="primary", use_container_width=True)
    if send_btn:
        try:
            enc = encrypt_direct_message(
                plaintext=body_text,
                sender_private_key_b64=own_priv,
                recipient_public_key_b64=peer["public_key_b64"],
                sender_username=current_user["username"],
                recipient_username=peer["username"],
            )
            ok_send, send_res = _api_request(
                "POST",
                "/api/v1/messages",
                json_body={
                    "recipient_username": peer["username"],
                    "ciphertext_b64": enc["ciphertext_b64"],
                    "nonce_b64": enc["nonce_b64"],
                    "sender_public_key_b64": current_user["public_key_b64"],
                    "recipient_public_key_b64": peer["public_key_b64"],
                },
            )
            if ok_send:
                st.rerun()
            else:
                st.error(str(send_res))
        except Exception as exc:
            st.error(str(exc))


def _render_profile_tab(current_user: dict[str, Any], users: list[dict[str, Any]]) -> None:
    st.subheader("Your Profile")
    with st.form("profile_form"):
        p_name = st.text_input("Display Name", value=current_user["display_name"])
        p_dept = st.text_input("Department", value=current_user["department"])
        p_bio = st.text_area("Bio", value=current_user["bio"], height=80)
        p_save = st.form_submit_button("Update Profile", type="primary", use_container_width=True)
    if p_save:
        ok, res = _api_request(
            "PUT",
            "/api/v1/users/me",
            json_body={"display_name": p_name, "department": p_dept, "bio": p_bio},
        )
        if ok:
            st.session_state["user"] = res["user"]
            st.success("Profile updated.")
            st.rerun()
        else:
            st.error(str(res))

    st.subheader("LAN Directory")
    for u in users:
        st.write(f"**{u['display_name']}** (@{u['username']}) | Role: `{u['role']}` | Dept: {u['department']}")

    if current_user["role"] == "admin":
        st.subheader("Role Management (Admin)")
        with st.form("role_form"):
            target = st.selectbox("User", [u["username"] for u in users])
            role = st.selectbox("New Role", list(VALID_ROLES))
            r_btn = st.form_submit_button("Update Role", use_container_width=True)
        if r_btn:
            ok, res = _api_request("PATCH", f"/api/v1/users/{target}/role", json_body={"role": role})
            if ok:
                st.success(f"Updated {target} to {role}.")
                st.rerun()
            else:
                st.error(str(res))


def _render_integrations_tab(current_user: dict[str, Any], lan_info: dict[str, Any]) -> None:
    st.subheader("LAN Connection Details")
    st.code(
        f"Web UI URL (LAN):  {lan_info.get('ui_url', '')}\n"
        f"REST API URL (LAN): {lan_info.get('api_url', '')}\n"
        f"Swagger Docs:       {lan_info.get('api_url', '')}/docs",
        language="text",
    )

    st.subheader("Async External / LAN Endpoint Probe")
    with st.form("probe_form"):
        urls_raw = st.text_area(
            "HTTP/HTTPS URLs (one per line)",
            value=f"{API_INTERNAL_URL}/api/v1/health",
            height=90,
        )
        probe_btn = st.form_submit_button("Fetch Concurrently", type="primary", use_container_width=True)
    if probe_btn:
        urls = [line.strip() for line in urls_raw.splitlines() if line.strip()]
        ok, res = _api_request("POST", "/api/v1/integrations/fetch-external", json_body={"urls": urls})
        if ok:
            st.json(res["results"])
        else:
            st.error(str(res))

    st.subheader("Webhooks")
    ok_wh, wh_data = _api_request("GET", "/api/v1/integrations/webhooks")
    if ok_wh:
        for wh in wh_data.get("webhooks", []):
            st.write(f"- **{wh['name']}** (`{wh['event_type']}`) -> `{wh['target_url']}`")

    if current_user["role"] == "admin":
        with st.form("wh_form", clear_on_submit=True):
            wh_name = st.text_input("Webhook Name", placeholder="Ops Alert Hook")
            wh_url = st.text_input("Target URL", placeholder="http://127.0.0.1:9000/hook")
            wh_btn = st.form_submit_button("Register Webhook", use_container_width=True)
        if wh_btn:
            ok, res = _api_request(
                "POST",
                "/api/v1/integrations/webhooks",
                json_body={"name": wh_name, "target_url": wh_url, "event_type": "post.created"},
            )
            if ok:
                st.success("Webhook registered.")
                st.rerun()
            else:
                st.error(str(res))


def main() -> None:
    if not st.session_state.get("access_token") or not st.session_state.get("user"):
        _render_auth_view()
        return

    token = st.session_state["access_token"]
    current_user = st.session_state["user"]

    try:
        bundle = run_async(
            fetch_dashboard_bundle(
                token=token,
                base_url=API_INTERNAL_URL,
                limit=10,
                offset=int(st.session_state.get("feed_offset", 0)),
            )
        )
    except Exception:
        _clear_session()
        st.rerun()
        return

    lan_info = bundle["lan_info"]
    top_left, top_right = st.columns([3, 1])
    with top_left:
        st.markdown(
            f'<div class="intra-header">'
            f"<h1>IntraSocial</h1>"
            f'<p>Signed in as {html.escape(current_user["display_name"])} (@{html.escape(current_user["username"])}) '
            f'| Role: {html.escape(current_user["role"])} | LAN UI: {html.escape(lan_info.get("ui_url", ""))}</p>'
            f"</div>",
            unsafe_allow_html=True,
        )
    with top_right:
        if st.button("Refresh", use_container_width=True):
            st.rerun()
        if st.button("Sign Out", use_container_width=True):
            _clear_session()
            st.rerun()

    tab_feed, tab_dm, tab_profile, tab_net = st.tabs(["Feed", "Encrypted Messages", "Profile", "LAN & Integrations"])
    with tab_feed:
        _render_feed_tab(current_user, bundle["feed"])
    with tab_dm:
        _render_messages_tab(current_user, bundle["users"])
    with tab_profile:
        _render_profile_tab(current_user, bundle["users"])
    with tab_net:
        _render_integrations_tab(current_user, lan_info)


if __name__ == "__main__":
    main()
