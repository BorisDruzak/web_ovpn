"""A dedicated Helpdesk endpoint for a single passive UI_VPN check."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import re
from datetime import UTC, datetime
from ipaddress import IPv4Address
from pathlib import Path

from .linux_route import lookup_linux_route

CHECK_PATH = "/api/v1/network/diagnostics/checks"
MAX_BODY = 256
LOG = logging.getLogger("uvicorn.error")


async def _reply(send, status: int, payload: dict) -> None:
    body = json.dumps(payload, separators=(",", ":")).encode()
    await send({
        "type": "http.response.start",
        "status": status,
        "headers": [
            (b"content-type", b"application/json"),
            (b"cache-control", b"no-store"),
            (b"content-length", str(len(body)).encode()),
        ],
    })
    await send({"type": "http.response.body", "body": body})


def _unique_fields(pairs: list) -> dict:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate fields")
    return fields


async def _scoped_payload(receive) -> bytes:
    data = bytearray()
    async with asyncio.timeout(3):
        while True:
            message = await receive()
            if message["type"] != "http.request":
                raise ValueError("incomplete request")
            chunk = message.get("body", b"")
            if len(data) + len(chunk) > MAX_BODY:
                raise OverflowError("body too large")
            data.extend(chunk)
            if not message.get("more_body"):
                return bytes(data)


def route_api(*, peer: IPv4Address, destination: IPv4Address, token_hash: str):
    if not re.fullmatch("[0-9a-f]{64}", token_hash):
        raise ValueError("The Helpdesk route token hash is invalid")
    peer_address = str(peer)
    expected = {"check": "linux_route", "destination": str(destination)}

    async def app(scope, receive, send):
        client = scope.get("client")
        if scope["scheme"] != "https" or client is None or client[0] != peer_address:
            return await _reply(send, 403, {"status": "error"})
        if (
            scope["method"] != "POST"
            or scope.get("raw_path") != CHECK_PATH.encode()
            or scope["query_string"]
        ):
            return await _reply(send, 404, {"status": "error"})

        credentials = [value for name, value in scope["headers"] if name == b"authorization"]
        if len(credentials) != 1 or not credentials[0].startswith(b"Bearer "):
            return await _reply(send, 401, {"status": "error"})
        token = credentials[0][7:]
        if not 32 <= len(token) <= 128 or not hmac.compare_digest(hashlib.sha256(token).hexdigest(), token_hash):
            return await _reply(send, 401, {"status": "error"})

        content_types = [value for name, value in scope["headers"] if name == b"content-type"]
        if content_types != [b"application/json"]:
            return await _reply(send, 415, {"status": "error"})
        try:
            body = json.loads(await _scoped_payload(receive), object_pairs_hook=_unique_fields)
        except OverflowError:
            return await _reply(send, 413, {"status": "error"})
        except (TimeoutError, ValueError):
            return await _reply(send, 400, {"status": "error"})
        if body != expected:
            return await _reply(send, 403, {"status": "error"})

        status = (await asyncio.to_thread(lookup_linux_route, destination))["status"]
        LOG.info("Helpdesk diagnostic check=linux_route outcome=%s", status)
        if status not in {"route_found", "no_route"}:
            return await _reply(send, 503, {"status": "error"})
        return await _reply(send, 200, {"status": "ok", "data": {
            "check": "linux_route",
            "target": expected["destination"],
            "checked_at": datetime.now(UTC).isoformat(),
            "status": status,
        }})

    return app


def create_app():
    credentials = Path(os.environ["CREDENTIALS_DIRECTORY"])
    token_hash = (credentials / "token.sha256").read_text(encoding="ascii").strip()
    return route_api(
        peer=IPv4Address(os.environ["HELPDESK_ROUTE_PEER"]),
        destination=IPv4Address(os.environ["HELPDESK_ROUTE_DESTINATION"]),
        token_hash=token_hash,
    )
