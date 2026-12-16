import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from netctl.alerts import shipping


def frame():
    event = {
        "time": 10,
        "opened": 10,
        "id": "a",
        "device": "edge",
        "port": "g7",
        "level": "critical",
        "kind": "Шторм",
        "detail": "4200",
        "context": "Кабинет по инвентаризации: 12 · pc",
    }
    return {
        "events": [event],
        "active": {"a": event},
        "coverage": {
            "edge": {
                "last": 12,
                "ports": 1,
                "unreliable_broadcast": False,
                "reset": 1,
                "crc": 1,
                "missing": [],
            }
        },
        "loss": {"router": 0},
        "ports": {
            "edge": {
                "7": {
                    "cycle": 12,
                    "sample": {"at": 11, "uptime": 88, "bc": 879},
                    "rates": {"bc": 4000},
                }
            }
        },
    }


def test_ship_every_counter_and_event_once(tmp_path):
    state = frame()
    shipping.enqueue(tmp_path, state, {}, 12)
    shipping.enqueue(tmp_path, state, {}, 27)
    assert len(list(tmp_path.glob("events-*.gz"))) == 1
    docs = []
    schema = json.loads(Path("deploy/network-alerts-search/template.json").read_text())[
        "template"
    ]["mappings"]
    for path in tmp_path.glob("*.gz"):
        rows = [
            json.loads(line)
            for line in shipping.gzip.decompress(path.read_bytes()).splitlines()
        ]
        for item, doc in zip(rows[::2], rows[1::2]):
            assert item["index"]["_index"].startswith("logs-netwatch-")
            assert set(doc) <= schema["properties"].keys()
            docs.append(doc)
    samples = [doc for doc in docs if doc["type"] == "port"]
    assert len(samples) == 1
    assert samples[0]["bc_rate"] == 4000
    assert next(doc for doc in docs if doc["type"] == "event")["rooms"] == ["12"]
    assert len({doc["type"] for doc in docs}) == 6


def test_failed_batch_retained_then_retried(monkeypatch, tmp_path):
    shipping.enqueue(tmp_path, frame(), {}, 12)
    monkeypatch.setattr(shipping, "send", MagicMock(side_effect=OSError))
    with pytest.raises(OSError):
        shipping.flush(tmp_path, None)
    assert len(list(tmp_path.iterdir())) == 2
    monkeypatch.setattr(shipping, "send", MagicMock())
    shipping.flush(tmp_path, None)
    assert not list(tmp_path.iterdir())


def test_overflow_prioritizes_events(monkeypatch, tmp_path):
    state = frame()
    shipping.enqueue(tmp_path, state, {}, 12)
    monkeypatch.setattr(
        shipping, "MAX_BYTES", (tmp_path / "events-12.gz").stat().st_size
    )
    shipping.trim(tmp_path, state)
    assert state["queue_drops"] == 1
    assert (tmp_path / "events-12.gz").exists()


def test_sender_rejects_plaintext(tmp_path):
    task = shipping.forward(tmp_path, "http://example.org")
    with pytest.raises(ValueError):
        shipping.asyncio.run(task)


def test_bulk_requires_complete_acknowledgement(tmp_path, monkeypatch):
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path))
    (tmp_path / "search-password").write_bytes(b"fixture")
    tls = MagicMock()
    monkeypatch.setattr(shipping.ssl, "SSLContext", tls)
    factory = MagicMock()
    monkeypatch.setattr(shipping.http.client, "HTTPSConnection", factory)
    conn = factory.return_value
    response = conn.getresponse.return_value
    response.status = 200
    response.read.side_effect = [
        b'{"errors":true}',
        b'{"errors":false,"items":[]}',
        b'{"errors":false,"items":[{}]}',
    ]
    host = shipping.urlsplit("https://search.example.org:9200")
    shipping.enqueue(tmp_path, frame(), {}, 12)
    path = tmp_path / "events-12.gz"
    for reason in ("bulk failed", "partial response"):
        with pytest.raises(ValueError, match=reason):
            shipping.send(path, host)
    shipping.send(path, host)
    assert conn.close.call_count == 3
    assert conn.request.call_args.args[:2] == ("POST", "/_bulk")
    assert factory.call_args.kwargs["context"] is tls.return_value
    tls.assert_called_with(shipping.ssl.PROTOCOL_TLS_CLIENT)
    assert tls.return_value.minimum_version == shipping.ssl.TLSVersion.TLSv1_2
    tls.return_value.load_verify_locations.assert_called_with(
        cafile=str(tmp_path / "search-ca")
    )


def test_pair_locations():
    assert shipping.rooms(
        "Кабинет по инвентаризации: 11 · host / Кабинет по инвентаризации: 23, 11 · host"
    ) == ["11", "23"]
