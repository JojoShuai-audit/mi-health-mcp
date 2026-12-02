import base64
import hashlib
import json
import re
from dataclasses import replace
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

from mi_health.api.app import create_app
from mi_health.api.oauth import AUTH_METADATA, REDIRECT_URI, RESOURCE_METADATA
from mi_health.mcp_server import create_mcp
from mi_health.services import QueryService
from tests.conftest import make_key

ORIGIN = "https://testserver"
RESOURCE = ORIGIN + "/mcp/"
VERIFIER = "v" * 48
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).decode().rstrip("=")
MCP_HEADERS = {"Accept": "application/json, text/event-stream"}


@pytest.fixture
def oauth(ctx):
    settings, db, store = ctx
    settings = replace(settings, oauth_origin=ORIGIN, https_only=True)
    mcp = create_mcp(QueryService(db, store, settings), settings.allowed_hosts)
    with TestClient(create_app(settings, db, store, mcp), base_url=ORIGIN) as client:
        yield client, db


def authorize_params(client):
    registration = client.post("/oauth/register", json={"redirect_uris": [REDIRECT_URI]})
    assert registration.status_code == 201
    return {
        "client_id": registration.json()["client_id"],
        "redirect_uri": REDIRECT_URI,
        "response_type": "code",
        "scope": "read",
        "state": "example-state",
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
        "resource": RESOURCE,
    }


def obtain_code(client, params):
    assert client.post("/api/auth/login", json={"password": "secret"}).status_code == 200
    page = client.get("/oauth/authorize", params=params)
    assert "frame-ancestors 'none'" in page.headers["content-security-policy"]
    nonce = re.search(r'name="nonce" value="([^"]+)"', page.text)[1]
    result = client.post(
        "/oauth/authorize", data={"nonce": nonce, "decision": "allow"},
        headers={"Origin": ORIGIN}, follow_redirects=False,
    )
    assert result.status_code == 303
    callback = urlsplit(result.headers["location"])
    assert callback.scheme + "://" + callback.netloc + callback.path == REDIRECT_URI
    query = parse_qs(callback.query)
    assert query["iss"] == [ORIGIN]
    assert query["state"] == [params["state"]]
    return query["code"][0]


def exchange_params(client):
    params = authorize_params(client)
    return {
        "client_id": params["client_id"],
        "grant_type": "authorization_code",
        "redirect_uri": REDIRECT_URI,
        "resource": RESOURCE,
        "code": obtain_code(client, params),
        "code_verifier": VERIFIER,
    }


def mcp_call(client, headers, method, params=None, request_id=1):
    message = {"jsonrpc": "2.0", "method": method}
    if request_id is not None:
        message["id"] = request_id
    if params is not None:
        message["params"] = params
    return client.post("/mcp/", headers={**MCP_HEADERS, **headers}, json=message)


def initialize(client, token):
    headers = {"Authorization": f"Bearer {token}"}
    init = mcp_call(client, headers, "initialize", {
        "protocolVersion": "2025-11-25",
        "capabilities": {},
        "clientInfo": {"name": "offline-test", "version": "1"},
    })
    assert init.status_code == 200
    headers["Mcp-Session-Id"] = init.headers["mcp-session-id"]
    headers["MCP-Protocol-Version"] = "2025-11-25"
    assert mcp_call(client, headers, "notifications/initialized", request_id=None).status_code == 202
    return headers


def reply(response):
    assert response.status_code == 200
    return next(json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: "))


def test_chatgpt_discovery_and_read_only_tool(oauth):
    client, db = oauth
    challenge = client.get("/mcp/")
    assert challenge.status_code == 401
    assert f'resource_metadata="{ORIGIN}{RESOURCE_METADATA}"' in challenge.headers["www-authenticate"]
    assert client.get(RESOURCE_METADATA).json()["resource"] == RESOURCE
    assert client.get(AUTH_METADATA).json()["code_challenge_methods_supported"] == ["S256"]

    exchange = exchange_params(client)
    token = client.post("/oauth/token", data=exchange).json()["access_token"]
    assert client.post("/api/auth/logout").status_code == 200
    assert client.get("/api/status", headers={"Authorization": f"Bearer {token}"}).status_code == 401

    headers = initialize(client, token)
    tools = reply(mcp_call(client, headers, "tools/list"))["result"]["tools"]
    assert not {"sync_data", "get_profile", "get_connection_status"} & {t["name"] for t in tools}
    body_tool = next(tool for tool in tools if tool["name"] == "query_body_measurements")
    assert body_tool["annotations"]["readOnlyHint"] is True
    assert body_tool["_meta"]["securitySchemes"][0]["scopes"] == ["read"]
    result = reply(mcp_call(client, headers, "tools/call", {
        "name": "query_body_measurements",
        "arguments": {"start_date": "2026-11-01", "end_date": "2026-11-30"},
    }))
    assert not result["result"].get("isError")
    denied = reply(mcp_call(client, headers, "tools/call", {"name": "sync_data", "arguments": {}}))
    assert denied["result"]["isError"]
    legacy = initialize(client, make_key(db, "read,sync"))
    assert client.post("/mcp/", headers={**MCP_HEADERS, **headers, "Mcp-Session-Id": legacy["Mcp-Session-Id"]},
                       json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).status_code == 404
    assert "sync_data" in {t["name"] for t in reply(mcp_call(client, legacy, "tools/list"))["result"]["tools"]}


def test_oauth_requires_trusted_redirect_session_and_consent(oauth):
    client, _ = oauth
    bad_redirect = "https://unrelated.example/callback"
    assert client.post("/oauth/register", json={"redirect_uris": [bad_redirect]}).status_code == 400
    params = authorize_params(client)
    assert client.get("/oauth/authorize", params={**params, "redirect_uri": bad_redirect}).status_code == 400
    assert "登录小米健康控制台" in client.get("/oauth/authorize", params=params).text
    assert client.post("/oauth/authorize", data={"decision": "allow"}, headers={"Origin": ORIGIN}).status_code == 403
    assert client.post("/api/auth/login", json={"password": "secret"}).status_code == 200
    page = client.get("/oauth/authorize", params=params)
    nonce = re.search(r'name="nonce" value="([^"]+)"', page.text)[1]
    assert client.post("/oauth/authorize", data={"decision": "allow", "nonce": nonce},
                       headers={"Origin": bad_redirect}).status_code == 403
    result = client.post("/oauth/authorize", data={"decision": "deny", "nonce": nonce},
                         headers={"Origin": ORIGIN}, follow_redirects=False)
    assert parse_qs(urlsplit(result.headers["location"]).query)["error"] == ["access_denied"]
    assert client.post("/oauth/authorize", data={"decision": "allow", "nonce": nonce},
                       headers={"Origin": ORIGIN}).status_code == 403


def test_oauth_code_rotation_audience_and_revocation(oauth):
    client, db = oauth
    params = exchange_params(client)
    for field, invalid in (("resource", ORIGIN), ("code_verifier", "x" * 48), ("redirect_uri", ORIGIN)):
        assert client.post("/oauth/token", data={**params, field: invalid}).status_code == 400
    answer = client.post("/oauth/token", data=params)
    assert answer.status_code == 200 and answer.headers["cache-control"] == "no-store"
    assert client.post("/oauth/token", data=params).status_code == 400
    refresh = {
        "client_id": params["client_id"],
        "grant_type": "refresh_token",
        "resource": RESOURCE,
        "refresh_token": answer.json()["refresh_token"],
    }
    rotated = client.post("/oauth/token", data=refresh)
    assert rotated.status_code == 200
    assert client.post("/oauth/token", data=refresh).status_code == 400
    new_token = rotated.json()["access_token"]
    assert client.post("/oauth/revoke", data={"client_id": params["client_id"], "token": new_token}).status_code == 200
    assert client.get("/mcp/", headers={"Authorization": f"Bearer {new_token}"}).status_code == 401
    assert client.post("/oauth/token", data={**refresh, "refresh_token": rotated.json()["refresh_token"]}).status_code == 400

    expired = exchange_params(client)
    with db._write() as conn:
        conn.execute("UPDATE mcp_oauth_tokens SET expires_at = 0 WHERE kind = 'code'")
    assert client.post("/oauth/token", data=expired).status_code == 400


def test_existing_grant_cannot_query_another_xiaomi_account(ctx, oauth):
    client, _ = oauth
    params = exchange_params(client)
    token = client.post("/oauth/token", data=params).json()["access_token"]
    headers = initialize(client, token)
    ctx[2].set("other-user", "synthetic-test-credential", "cn")
    result = reply(mcp_call(client, headers, "tools/call", {
        "name": "query_body_measurements",
        "arguments": {"start_date": "2026-11-01", "end_date": "2026-11-30"},
    }))
    assert result["result"]["isError"]
