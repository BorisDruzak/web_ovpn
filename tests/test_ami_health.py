"""End-to-end aggregate AMI report and map projection, without SIP traffic."""

import json
from datetime import datetime, timedelta, timezone

import pytest

from app import infrastructure_service_probes as probes
from app.infrastructure_map import _public_service_check
from netctl import grandstream_ami as ami


ADDRESS = "192.0.2.3"
SPEC = {"type": "ami_tls", "ip": ADDRESS, "port": 5039}


@pytest.fixture
def report(tmp_path, monkeypatch):
    file = tmp_path / "health.json"
    monkeypatch.setattr(probes, "AMI_HEALTH", file)
    monkeypatch.setenv("RUNTIME_DIRECTORY", str(tmp_path))
    monkeypatch.setattr(probes.socket, "create_connection", lambda *a, **k: pytest.fail("unexpected TCP"))
    monkeypatch.setattr(probes, "_sip_options", lambda *a: pytest.fail("unexpected OPTIONS"))
    return file


def probe(address=ADDRESS):
    node = {"kind": "Сервис", "id": "pbx", "probeTargetIP": address}
    probes.apply_service_probes([node], {"pbx": [SPEC]})
    check, = node["serviceChecks"]
    return _public_service_check(check, datetime.now(timezone.utc))


def test_aggregate_from_service_credentials(report, monkeypatch, capsys):
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(report.parent))
    monkeypatch.setenv("AMI_LOOPBACK", "999")
    config = dict(address=ADDRESS, source="192.0.2.1", server_name="pbx.example", username="test")
    (report.parent / "ami.json").write_text(json.dumps(config))
    (report.parent / "ami.secret").write_text("x" * 24)
    stamp = (datetime.now(timezone.utc) - timedelta(seconds=100)).isoformat()
    raw = {"observedAt": stamp, "states": {"999": "idle", "111": "busy", "112": "unavailable", "113": "unknown"}}
    monkeypatch.setattr(ami, "collect", lambda **kw: raw)
    assert ami.main(health=True) == 0
    assert not capsys.readouterr().out
    assert json.loads(report.read_bytes()) == dict(observedAt=stamp, address=ADDRESS, total=3, available=1, unknown=1)
    check = probe()
    assert check["state"] == "reachable"
    assert check["checkedAt"] == stamp
    assert check["method"] == "AMI TLS · доступно 1/3"
    assert check["target"] == ADDRESS
    assert check["port"] == 5039
    assert probe(None)["state"] == probe("192.0.2.8")["state"] == "unknown"
    raw["states"] = {"999": "idle", "110": "unavailable"}
    assert ami.main(health=True) == 0
    assert probe()["state"] == "unreachable"
    raw["states"]["110"] = "unknown"
    assert ami.main(health=True) == 0
    assert probe()["state"] == "unknown"


@pytest.mark.parametrize("changes", [
    {"address": "192.0.2.4"}, {"available": True}, {"available": 3}, {"unknown": -1},
    {"unknown": 2}, {"total": 0}, {"total": 4097}, {"observedAt": "bad"},
    {"observedAt": "2020-01-01T10:00:00"}, {"observedAt": None}, {"age": 301}, {"age": -60},
])
def test_bad_data_not_healthy(report, changes):
    age = changes.pop("age", 1)
    stamp = (datetime.now(timezone.utc) - timedelta(seconds=age)).isoformat()
    ami.publish_health(dict(observedAt=stamp, address=ADDRESS, total=2, available=1, unknown=0) | changes)
    assert probe()["state"] == "unknown"


def test_missing_or_corrupt_report(report):
    assert probe()["state"] == "unknown"
    report.write_bytes(b"{")
    assert probe()["state"] == "unknown"
