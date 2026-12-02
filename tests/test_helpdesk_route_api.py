import hashlib
from ipaddress import IPv4Address
from unittest.mock import Mock

import httpx
import pytest

from app import helpdesk_route_api


@pytest.fixture
def scoped_route(monkeypatch):
    token = "x" * 48
    check = Mock(return_value={
        "status": "route_found",
        "result": {"gateway": "192.0.2.99", "dev": "example-private"},
    })
    monkeypatch.setattr(helpdesk_route_api, "lookup_linux_route", check)
    app = helpdesk_route_api.route_api(
        peer=IPv4Address("192.0.2.1"),
        destination=IPv4Address("192.0.2.2"),
        token_hash=hashlib.sha256(token.encode("ascii")).hexdigest(),
    )
    return app, token, check


@pytest.mark.asyncio
async def test_scoped_route_uses_canonical_lookup_and_minimal_result(scoped_route):
    app, token, check = scoped_route
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=("192.0.2.1", 12345)),
        base_url="https://ui-vpn.example.test",
    ) as client:
        response = await client.post(
            helpdesk_route_api.CHECK_PATH,
            json={"check": "linux_route", "destination": "192.0.2.2"},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    data = response.json()["data"]
    assert data["status"] == "route_found"
    assert data["check"] == "linux_route"
    assert data["target"] == "192.0.2.2"
    assert set(data) == {"status", "check", "target", "checked_at"}
    check.assert_called_once_with(IPv4Address("192.0.2.2"))


@pytest.mark.asyncio
@pytest.mark.parametrize(("peer", "scheme", "method", "path", "body", "credential", "status"), [
    ("192.0.2.3", "https", "POST", "", "valid", "valid", 403),
    ("192.0.2.1", "http", "POST", "", "valid", "valid", 403),
    ("192.0.2.1", "https", "GET", "", "valid", "valid", 404),
    ("192.0.2.1", "https", "POST", "/other", "valid", "valid", 404),
    ("192.0.2.1", "https", "POST", "?test=1", "valid", "valid", 404),
    ("192.0.2.1", "https", "POST", "", "valid", "wrong", 401),
    ("192.0.2.1", "https", "POST", "", "valid", "", 401),
    ("192.0.2.1", "https", "POST", "", "wrong-target", "valid", 403),
    ("192.0.2.1", "https", "POST", "", "wrong-action", "valid", 403),
    ("192.0.2.1", "https", "POST", "", "extra-field", "valid", 403),
    ("192.0.2.1", "https", "POST", "", "oversize", "valid", 413),
])
async def test_route_scope_rejects_other_requests(
    scoped_route, peer, scheme, method, path, body, credential, status,
):
    app, token, check = scoped_route
    bodies = {
        "valid": {"check": "linux_route", "destination": "192.0.2.2"},
        "wrong-target": {"check": "linux_route", "destination": "192.0.2.3"},
        "wrong-action": {"check": "trace_route", "destination": "192.0.2.2"},
        "extra-field": {"check": "linux_route", "destination": "192.0.2.2", "extra": 1},
        "oversize": {"check": "x" * 1024, "destination": "192.0.2.2"},
    }
    headers = {"X-Forwarded-For": "192.0.2.1", "X-Forwarded-Proto": "https"}
    if credential:
        headers["Authorization"] = f"Bearer {token if credential == 'valid' else 'z' * 48}"
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=(peer, 12345)),
        base_url=f"{scheme}://ui-vpn.example.test",
    ) as client:
        response = await client.request(
            method, helpdesk_route_api.CHECK_PATH + path, json=bodies[body], headers=headers,
        )
    assert response.status_code == status
    check.assert_not_called()
