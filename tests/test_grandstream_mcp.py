import json
import subprocess
from datetime import datetime, timezone
from unittest.mock import Mock

import pytest

from mcp import openvpn_mcp_server as server


TOOL = "openvpn_grandstream_status"
GRAPH = "/api/v1/network/infrastructure"


@pytest.fixture
def observer(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    calls = []

    def request(method, path):
        calls.append((method, path))
        if path != GRAPH:
            return {"data": {"host": {"ip": "10.1.1.1", "status": "online", "comment": "private"}}}
        return {"infrastructure": {"availability": "ready", "snapshotAt": "sample", "nodes": [
            {"id": "grandstream-ucm6302", "mapStatus": "warn", "properties": {"internal": "private"}},
            {"id": "ucm6302-sip", "serviceChecks": [
                {"method": "SIP OPTIONS (UDP)", "state": "unknown", "reason": "timeout", "stale": True},
                {"method": "TCP", "state": "reachable", "raw": "private"},
                {"method": "TLS", "reason": "tls_certificate_expired", "tlsExpiresAt": "past"}]},
            {"id": "ht814-sip", "serviceChecks": [{"responseCode": 200}]},
            {"id": "other", "name": "private"}]}}

    monkeypatch.setattr(server, "api_request", request)
    return calls


def test_grandstream_read_only_and_minimal(observer):
    assert TOOL in server.TOOLS
    result = server.call_tool(TOOL, {"ip": "10.1.1.1"})
    assert observer == [("GET", "/api/v1/network/hosts/10.1.1.1"), ("GET", GRAPH)]
    assert "private" not in json.dumps(result)
    value = result["grandstream"]
    assert value["liveRegistration"] == "unavailable"
    assert value["observer"]["status"] == "online"
    assert len(value["nodes"]) == 3
    checks = value["nodes"][1]["checks"]
    assert checks[0]["stale"]
    assert checks[0]["state"] == "unknown"
    assert checks[2]["reason"] == "tls_certificate_expired"
    assert value["nodes"][2]["checks"][0]["responseCode"] == 200


@pytest.mark.parametrize("args", [
    {"ip": "127.0.0.1"}, {"ip": "10.0.0.1/../"}, {"ip": 0}, {"ip": "8.8.8.8"},
    {"extension": "123", "ip": "10.0.0.1"}, {"extension": "../"}, {"extension": 123},
    {"command": "reload"}, {"path": "file"}, {"extension": "１２３"}, {"ip": "0.0.0.0"},
    {"live": "true"}, {"live": 1}, {"live": True, "ip": "10.1.1.1"},
    {"live": True, "extension": "123;ls"}, {"live": True, "host": "other"},
])
def test_rejects_bad_arguments_before_io(observer, args):
    with pytest.raises(ValueError):
        server.call_tool(TOOL, args)
    assert not observer


def test_historical_contact_never_becomes_live_or_triggers_host_lookup(tmp_path, observer):
    def read(ext):
        return server.call_tool(TOOL, {"extension": ext})["grandstream"]["contactSnapshot"]

    assert read("123")["state"] == "no_snapshot"
    path = tmp_path / "GrandstreamDiagnostics" / "contacts.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"observedAt": "2025-01-03T00:00:00+05:00",
                                "contacts": {"123": ["10.1.2.3"], "124": [], "125": ["invalid"]}}))
    assert read("123") == {"extension": "123", "live": False, "state": "contact_recorded",
                           "observedAt": "2025-01-03T00:00:00+05:00", "addresses": ["10.1.2.3"]}
    assert read("124")["state"] == "no_contact_recorded"
    assert read("125")["state"] == "invalid_snapshot"
    assert read("126")["state"] == "not_in_snapshot"
    for contacts in ([], {"123": "10.1.1.1"}, {"123": ["10.1.1.1"] * 17}):
        path.write_text(json.dumps({"observedAt": "2025-01-03T00:00:00+05:00", "contacts": contacts}))
        assert read("123")["state"] == "invalid_snapshot"
    for data in ("{", "[]", '{"observedAt": "2099-01-01T00:00:00Z"}', " " * 262145):
        path.write_text(data)
        assert read("123")["state"] == "invalid_snapshot"
    assert set(observer) == {("GET", GRAPH)}


def test_missing_map_is_unknown(monkeypatch):
    monkeypatch.setattr(server, "api_request", lambda *_: {"infrastructure": {"availability": "missing"}})
    result = server.call_tool(TOOL, {})
    assert result["status"] == "unknown"
    assert result["grandstream"]["nodes"] == []


def test_missing_local_appdata_does_not_read_relative_paths(observer, monkeypatch):
    monkeypatch.delenv("LOCALAPPDATA")
    result = server.call_tool(TOOL, {"extension": "123"})
    assert result["grandstream"]["contactSnapshot"]["state"] == "no_snapshot"


def test_optional_live_uses_fixed_relay_and_filters_response(observer, monkeypatch):
    data = {"observedAt": datetime.now(timezone.utc).isoformat(), "states": {"123": "unavailable",
            "124": "idle"}, "extra": "private"}
    run = Mock(return_value=Mock(stdout=json.dumps(data).encode()))
    monkeypatch.setattr(server.subprocess, "run", run)
    server.call_tool(TOOL, {"extension": "123"})
    run.assert_not_called()
    value = server.call_tool(TOOL, {"extension": "123", "live": True})["grandstream"]
    assert value["liveExtension"]["state"] == "unavailable"
    assert value["liveRegistration"] == "unavailable"
    assert value["contactSnapshot"]["state"] == "no_snapshot"
    assert "private" not in json.dumps(value)
    assert "states" not in value["liveExtension"]
    assert server._grandstream_live("125")["state"] == "not_listed"
    summary = server.call_tool(TOOL, {"live": True})["grandstream"]["liveExtension"]
    assert summary["total"] == 2
    assert summary["unavailable"] == ["123"]
    assert summary["states"] == data["states"]
    for call in run.call_args_list:
        assert call.args == (server._AMI_QUERY,)
        assert "StrictHostKeyChecking=yes" in call.args[0]
        assert not call.kwargs.get("shell")


def test_failed_live_query_never_reports_phone_down(observer, monkeypatch):
    run = Mock()
    monkeypatch.setattr(server.subprocess, "run", run)
    for raw in [b"private", b"x" * 262145, b"{}",
                b'{"observedAt":"2020-01-01T10:00:00+00:00","states":{"123":"idle"}}',
                json.dumps({"observedAt": datetime.now(timezone.utc).isoformat(),
                            "states": {"123": "private"}}).encode()]:
        run.return_value = Mock(stdout=raw)
        assert server._grandstream_live("123") == {"status": "query_failed"}
    run.side_effect = subprocess.TimeoutExpired("private", 1)
    value = server.call_tool(TOOL, {"live": True})["grandstream"]
    assert value["liveExtension"] == {"status": "query_failed"}
    assert value["nodes"]
