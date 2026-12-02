"""OAuth authorization for the single-owner ChatGPT MCP connection."""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
import time
from contextlib import closing
from html import escape
from urllib.parse import urlencode, urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from itsdangerous import BadSignature, URLSafeSerializer

from mi_health.api.auth import AuthContext, hash_key
from mi_health.config import Settings
from mi_health.credentials import CredentialStore
from mi_health.db import Database

REDIRECT_URI = "https://chatgpt.com/connector_platform_oauth_redirect"
AUTH_METADATA = "/.well-known/oauth-authorization-server"
RESOURCE_METADATA = "/.well-known/oauth-protected-resource/mcp"
ACCESS_TTL = 3600
GRANT_TTL = 30 * 86400
PKCE_CHALLENGE = re.compile(r"[A-Za-z0-9_-]{43}")
PKCE_VERIFIER = re.compile(r"[A-Za-z0-9._~-]{43,128}")
NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}
GRANT_TYPES = ["authorization_code", "refresh_token"]


def oauth_error(error: str, status: int = 400) -> JSONResponse:
    return JSONResponse({"error": error}, status_code=status, headers=NO_STORE)


class ChatGPTOAuth:
    def __init__(self, settings: Settings, db: Database, store: CredentialStore):
        origin = settings.oauth_origin.rstrip("/")
        uri = urlsplit(origin)
        if (
            uri.scheme != "https"
            or not uri.hostname
            or uri.username is not None
            or uri.password is not None
            or uri.path
            or uri.query
            or uri.fragment
            or not origin.isascii()
            or not re.fullmatch(r"https://[a-z0-9.-]+(?::[0-9]+)?", origin)
            or not settings.https_only
            or not settings.session_secret
            or not settings.admin_password_hash
        ):
            raise ValueError("OAuth requires a canonical HTTPS origin and secure admin sessions")
        self.origin = origin
        self.resource = origin + "/mcp/"
        self.db = db
        self.store = store
        self.clients = URLSafeSerializer(settings.session_secret, salt="mi-health-chatgpt-clients-v1")
        self.challenge = (
            f'Bearer resource_metadata="{origin}{RESOURCE_METADATA}", scope="read"'
        )

    def install(self, app: FastAPI) -> None:
        for path in (RESOURCE_METADATA, RESOURCE_METADATA + "/", "/.well-known/oauth-protected-resource"):
            app.add_api_route(path, self.resource_metadata, methods=["GET"], include_in_schema=False)
        app.add_api_route(AUTH_METADATA, self.server_metadata, methods=["GET"], include_in_schema=False)
        app.add_api_route("/oauth/register", self.register, methods=["POST"], include_in_schema=False)
        app.add_api_route("/oauth/authorize", self.authorize, methods=["GET"], include_in_schema=False)
        app.add_api_route("/oauth/authorize", self.consent, methods=["POST"], include_in_schema=False)
        app.add_api_route("/oauth/token", self.exchange, methods=["POST"], include_in_schema=False)
        app.add_api_route("/oauth/revoke", self.revoke, methods=["POST"], include_in_schema=False)

    async def resource_metadata(self):
        return {
            "resource": self.resource,
            "authorization_servers": [self.origin],
            "scopes_supported": ["read"],
            "bearer_methods_supported": ["header"],
        }

    async def server_metadata(self):
        return {
            "issuer": self.origin,
            "authorization_endpoint": self.origin + "/oauth/authorize",
            "token_endpoint": self.origin + "/oauth/token",
            "registration_endpoint": self.origin + "/oauth/register",
            "revocation_endpoint": self.origin + "/oauth/revoke",
            "revocation_endpoint_auth_methods_supported": ["none"],
            "response_types_supported": ["code"],
            "grant_types_supported": GRANT_TYPES,
            "token_endpoint_auth_methods_supported": ["none"],
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": ["read", "offline_access"],
            "authorization_response_iss_parameter_supported": True,
        }

    async def register(self, request: Request):
        try:
            registration = await request.json()
        except ValueError:
            return oauth_error("invalid_client_metadata")
        if not isinstance(registration, dict):
            return oauth_error("invalid_client_metadata")
        if registration.get("redirect_uris") != [REDIRECT_URI]:
            return oauth_error("invalid_redirect_uri")
        method = registration.get("token_endpoint_auth_method", "none")
        if (
            method != "none"
            or registration.get("response_types", ["code"]) != ["code"]
            or registration.get("grant_types", ["authorization_code"])
            not in (GRANT_TYPES, list(reversed(GRANT_TYPES)), ["authorization_code"])
        ):
            return oauth_error("invalid_client_metadata")
        return JSONResponse(
            {
                "client_id": self.clients.dumps(secrets.token_urlsafe(24)),
                "client_id_issued_at": int(time.time()),
                "redirect_uris": [REDIRECT_URI],
                "grant_types": GRANT_TYPES,
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            },
            status_code=201,
            headers=NO_STORE,
        )

    def valid_client(self, client_id: str) -> bool:
        if not 1 <= len(client_id) <= 256:
            return False
        try:
            identifier = self.clients.loads(client_id)
        except BadSignature:
            return False
        return isinstance(identifier, str) and len(identifier) == 32

    def redirect(self, state: str, **fields: str) -> RedirectResponse:
        params = {"iss": self.origin, **fields}
        if state:
            params["state"] = state
        return RedirectResponse(
            REDIRECT_URI + "?" + urlencode(params),
            status_code=303,
            headers={**NO_STORE, "Referrer-Policy": "no-referrer"},
        )

    async def authorize(self, request: Request):
        q = request.query_params
        client_id = q.get("client_id", "")
        if (
            any(len(q.getlist(k)) > 1 for k in q)
            or q.get("redirect_uri") != REDIRECT_URI
            or not self.valid_client(client_id)
        ):
            return oauth_error("invalid_request")
        state = q.get("state", "")
        if len(state) > 512:
            return oauth_error("invalid_request")
        if q.get("response_type") != "code":
            return self.redirect(state, error="unsupported_response_type")
        if q.get("resource") != self.resource:
            return self.redirect(state, error="invalid_target")
        scopes = set(q.get("scope", "read").split())
        if "read" not in scopes or scopes - {"read", "offline_access"}:
            return self.redirect(state, error="invalid_scope")
        challenge = q.get("code_challenge", "")
        if q.get("code_challenge_method") != "S256" or not PKCE_CHALLENGE.fullmatch(challenge):
            return self.redirect(state, error="invalid_request")

        nonce = secrets.token_urlsafe(24)
        if request.session.get("admin"):
            request.session["mcp_oauth"] = {
                "nonce": nonce, "client": client_id, "state": state, "challenge": challenge,
                "expires": int(time.time()) + 600,
            }
            body = f"""
<h1>允许 ChatGPT 读取小米健康数据？</h1>
<p>此连接可以在授权后读取小米健康和体成分记录，授权最长持续 30 天。</p>
<form method="post" action="/oauth/authorize">
  <input type="hidden" name="nonce" value="{escape(nonce, quote=True)}">
  <button name="decision" value="allow">允许只读访问</button>
  <button name="decision" value="deny">取消</button>
</form>"""
        else:
            body = f"""
<h1>登录小米健康控制台</h1>
<p>请输入 Railway 服务原有的控制台密码。</p>
<form id="login">
  <label>控制台密码 <input id="password" type="password" maxlength="1024" required autocomplete="current-password"></label>
  <button type="submit">登录</button>
  <p id="status" role="status"></p>
</form>
<script nonce="{nonce}">
document.getElementById('login').addEventListener('submit', async (event) => {{
  event.preventDefault();
  const field = document.getElementById('password');
  const status = document.getElementById('status');
  try {{
    const response = await fetch('/api/auth/login', {{
      method: 'POST',
      headers: {{'Content-Type': 'application/json'}},
      body: JSON.stringify({{password: field.value}})
    }});
    if (response.ok) {{ location.reload(); return; }}
  }} catch {{}}
  field.value = '';
  status.textContent = '登录未成功，请重新输入控制台密码。';
}});
</script>"""
        return HTMLResponse(
            '<!doctype html><html lang="zh-CN"><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<title>小米健康授权</title><main>' + body + "</main></html>",
            headers={
                **NO_STORE,
                "Content-Security-Policy": (
                    f"default-src 'none'; script-src 'nonce-{nonce}'; connect-src 'self'; "
                    f"form-action 'self' {REDIRECT_URI}; frame-ancestors 'none'; base-uri 'none'"
                ),
                "Referrer-Policy": "same-origin",
                "X-Frame-Options": "DENY",
            },
        )

    async def consent(self, request: Request):
        if not request.session.get("admin") or request.headers.get("origin") != self.origin:
            return oauth_error("access_denied", 403)
        form = await request.form()
        pending = request.session.get("mcp_oauth", {})
        nonce = form.get("nonce")
        now = int(time.time())
        if (
            not isinstance(nonce, str)
            or not secrets.compare_digest(nonce.encode(), pending.get("nonce", "").encode())
            or pending.get("expires", 0) <= now
        ):
            return oauth_error("access_denied", 403)
        decision = form.get("decision")
        if decision not in ("allow", "deny"):
            return oauth_error("invalid_request")
        del request.session["mcp_oauth"]
        if decision == "deny":
            return self.redirect(pending["state"], error="access_denied")
        credentials = self.store.get()
        if credentials is None:
            return self.redirect(pending["state"], error="access_denied")
        subject = credentials.subject
        # The digest of the consent nonce prevents replay of a signed session cookie.
        code = secrets.token_urlsafe(32)
        with self.db._write() as conn:
            used = conn.execute(
                "INSERT OR IGNORE INTO mcp_oauth_tokens VALUES (?, 'consent', ?, ?, ?, NULL, ?, ?)",
                (hash_key(nonce), pending["client"], self.resource, subject, pending["expires"], pending["expires"]),
            )
            if not used.rowcount:
                return oauth_error("access_denied", 403)
            conn.execute(
                "INSERT INTO mcp_oauth_tokens VALUES (?, 'code', ?, ?, ?, ?, ?, ?)",
                (hash_key(code), pending["client"], self.resource, subject, pending["challenge"],
                 now + 120, now + GRANT_TTL),
            )
        return self.redirect(pending["state"], code=code)

    async def exchange(self, request: Request):
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/x-www-form-urlencoded":
            return oauth_error("invalid_request")
        form = await request.form()
        if any(len(form.getlist(k)) > 1 for k in form):
            return oauth_error("invalid_request")
        client_id = form.get("client_id", "")
        if not self.valid_client(client_id) or request.headers.get("authorization"):
            return oauth_error("invalid_client", 401)
        if form.get("resource") != self.resource:
            return oauth_error("invalid_target")

        grant = form.get("grant_type")
        if grant == "authorization_code":
            verifier = form.get("code_verifier", "")
            if form.get("redirect_uri") != REDIRECT_URI or not PKCE_VERIFIER.fullmatch(verifier):
                return oauth_error("invalid_grant")
            challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
            credential, kind = form.get("code", ""), "code"
        elif grant == "refresh_token":
            challenge = None
            credential, kind = form.get("refresh_token", ""), "refresh"
        else:
            return oauth_error("unsupported_grant_type")
        if not 1 <= len(credential) <= 128:
            return oauth_error("invalid_grant")

        now = int(time.time())
        with self.db._write() as conn:
            conn.execute("DELETE FROM mcp_oauth_tokens WHERE expires_at <= ?", (now,))
            record = conn.execute(
                """DELETE FROM mcp_oauth_tokens
                   WHERE digest = ? AND kind = ? AND client_id = ?
                   AND resource = ? AND challenge IS ?
                   RETURNING grant_expires_at, subject""",
                (hash_key(credential), kind, client_id, self.resource, challenge),
            ).fetchone()
            if not record:
                return oauth_error("invalid_grant")
            grant_expiry = record["grant_expires_at"]
            subject = record["subject"]
            ttl = min(ACCESS_TTL, grant_expiry - now)
            access = "mhoa_" + secrets.token_urlsafe(32)
            refresh = "mhor_" + secrets.token_urlsafe(32)
            conn.executemany(
                "INSERT INTO mcp_oauth_tokens VALUES (?, ?, ?, ?, ?, NULL, ?, ?)",
                [
                    (hash_key(access), "access", client_id, self.resource, subject, now + ttl, grant_expiry),
                    (hash_key(refresh), "refresh", client_id, self.resource, subject, grant_expiry, grant_expiry),
                ],
            )
        return JSONResponse(
            {
                "access_token": access,
                "refresh_token": refresh,
                "token_type": "Bearer",
                "expires_in": ttl,
                "scope": "read",
            },
            headers=NO_STORE,
        )

    async def revoke(self, request: Request):
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/x-www-form-urlencoded":
            return oauth_error("invalid_request")
        form = await request.form()
        if any(len(form.getlist(k)) > 1 for k in form):
            return oauth_error("invalid_request")
        client_id = form.get("client_id", "")
        if not self.valid_client(client_id) or request.headers.get("authorization"):
            return oauth_error("invalid_client", 401)
        token = form.get("token", "")
        if not 1 <= len(token) <= 128:
            return oauth_error("invalid_request")
        with self.db._write() as conn:
            registered = conn.execute(
                """SELECT 1 FROM mcp_oauth_tokens WHERE digest = ?
                   AND client_id = ? AND resource = ? AND kind IN ('access', 'refresh')""",
                (hash_key(token), client_id, self.resource),
            ).fetchone()
            if registered:
                conn.execute(
                    "DELETE FROM mcp_oauth_tokens WHERE client_id = ? AND resource = ?",
                    (client_id, self.resource),
                )
        return JSONResponse({}, headers=NO_STORE)

    def authenticate(self, token: str) -> AuthContext | None:
        if not token.startswith("mhoa_") or len(token) != 48:
            return None
        digest = hash_key(token)
        with closing(self.db._connect()) as conn:
            active = conn.execute(
                """SELECT client_id, subject FROM mcp_oauth_tokens WHERE digest = ?
                   AND kind = 'access' AND resource = ? AND expires_at > ?""",
                (digest, self.resource, int(time.time())),
            ).fetchone()
        if not active or not self.valid_client(active["client_id"]):
            return None
        return AuthContext(active["client_id"], "mhoa_", "ChatGPT", frozenset({"read"}), active["subject"])
