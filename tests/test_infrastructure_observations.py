import json
import os
import subprocess
from datetime import datetime, timedelta, timezone

import pytest

from app import infrastructure_observations as obs, infrastructure_workers as feed
from app.infrastructure_map import _public_service_check, _service_reachability


NOW = datetime(2026, 12, 29, tzinfo=timezone.utc)
STAMP = NOW.isoformat()
EPOCH = int(NOW.timestamp())
REPORT = {"checked": EPOCH, "brief": ["active", False], "consumer": ["failed", True]}
GOV = "service:gov74-vpn"
BRIEF = "service:ao-os-brief"
CONSUMER = "service:ao-os-consume"
PLACED = "Размещение"
CONTEXT = {"monitoring_identities": {"objects": [{"name": "ai-orchestrator", "vmid": 5, "id": "vm"}]},
           "routing_intent": [{"id": "openvpn-host-gov74-cisco", "source_device": "openvpn-host",
                               "next_interface": "vpn0", "status": "active_verified", "destinations": ["192.0.2.1/32"]}]}


def edge(a, b, kind=PLACED):
    return {"a": a, "b": b, "kind": kind, "confirmed": True}


def service(key):
    return {"id": key, "kind": "Сервис"}


def public(node, now=NOW):
    checks = [_public_service_check(c, now) for c in node.get("serviceChecks", [])]
    return _service_reachability(node.get("reachability"), checks, now)["state"]


@pytest.mark.parametrize("change", [{"checked": EPOCH + 1}, {"checked": EPOCH - 301}, {"checked": True},
                                    {"other": True}, {"consumer": ["active", 0]}, {"brief": ["ok", True]},
                                    {"consumer": []}])
def test_bad_feed(change):
    payload = json.dumps({**REPORT, **change})
    with pytest.raises(ValueError):
        feed.decode(payload, EPOCH)


def test_transit_echo_requires_exact_peer_and_verified_local_interface(monkeypatch, tmp_path):
    from app import infrastructure_collect as collect
    from netctl.drivers.mikrotik_api import MikroTikApiDriver

    driver = MikroTikApiDriver({}, {})
    calls = []

    class Client:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def call(self, words):
            calls.append(words)
            if words[0] == "/ip/address/print":
                return [{"address": "192.0.2.1/30", "interface": "ether8", "disabled": "false", "invalid": "false"}]
            return [{"host": "192.0.2.2", "sent": "1", "received": "1"}]

    monkeypatch.setattr(driver, "_client", Client)
    with pytest.raises(ValueError):
        driver.ping_transit_peer("192.0.2.5", "ether8", "192.0.2.1/30")
    assert not calls
    assert driver.ping_transit_peer("192.0.2.2", "ether7", "192.0.2.1/30") is None
    assert len(calls) == 1
    monkeypatch.setattr(collect, "load_secrets", lambda: {})
    monkeypatch.setattr(collect, "legacy_driver_for", lambda *_: driver)
    node = {**service("transit:test"), "probeTargetIP": "192.0.2.2", "serviceChecks": [
        {"state": "unknown", "source": "UI_VPN", "target": "192.0.2.2", "required": True,
         "checkedAt": STAMP, "method": "ICMP", "reason": "icmp_no_echo_reply"}]}
    sources = [{"name": "edge", "driver": "mikrotik_api", "enabled": True}]
    spec = {"source": "edge", "peer": "192.0.2.2"}
    segment = {"cidr": "192.0.2.0/30", "local_address": "192.0.2.1"}
    collect._transit_echo(node, sources, spec, segment, "ether8")
    assert calls[-1] == ["/ping", "=address=192.0.2.2", "=interface=ether8", "=src-address=192.0.2.1", "=count=1"]
    now = datetime.now(timezone.utc)
    obs.apply_service_observations({"nodes": [node], "links": []}, {}, now, tmp_path)
    assert public(node, now) == "reachable"
    assert "transitEcho" not in node
    assert node["serviceChecks"][0]["supplemental"]
    assert node["serviceChecks"][1]["method"] == "ICMP с edge"
    assert public(node, now + timedelta(minutes=6)) == "unknown"


def test_worker_sender(tmp_path, monkeypatch):
    path = tmp_path / "state"
    def health(faults):
        path.write_text(json.dumps(faults))
        os.utime(path, (EPOCH, EPOCH))
    health({"MonitorDeliveryDelayed/consumer": 1})
    monkeypatch.setattr(subprocess, "check_output",
                        lambda cmd, **kw: "active\n" if cmd[-1] == "ao-os-brief.service" else "failed\n")
    assert feed.collect(EPOCH, path) == REPORT
    with pytest.raises(ValueError):
        feed.collect(EPOCH + 151, path)
    health({"MonitorReadFailed/opensearch": True})
    assert feed.collect(EPOCH, path)["brief"] == ["active", None]
    with pytest.raises(ValueError):
        feed.decode(b" " * 513, EPOCH)


def test_feed_source_timestamp_and_queue(tmp_path):
    path = tmp_path / "latest"
    brief, consume = service(BRIEF), service(CONSUMER)
    graph = {"nodes": [brief, consume], "links": [edge("vm", BRIEF), edge("vm", CONSUMER)]}
    obs.apply_service_observations(graph, CONTEXT, NOW, path)
    assert public(brief) == "unknown"
    path.write_text(json.dumps({**REPORT, "brief": ["active", True]}))
    obs.apply_service_observations(graph, CONTEXT, NOW, path)
    assert public(brief) == "reachable"
    assert public(consume) == "unreachable"
    assert brief["serviceChecks"][1]["component"]
    assert brief["serviceChecks"][1]["state"] == "unreachable"
    assert public(brief, NOW + timedelta(seconds=301)) == "unknown"
    assert obs._worker_state(["unknown", False]) == "unknown"


def test_reject_ambiguous_placement(tmp_path):
    path = tmp_path / "latest"
    path.write_text(json.dumps(REPORT))
    brief = service(BRIEF)
    graph = {"nodes": [brief], "links": [edge("vm", BRIEF), edge("vm2", BRIEF)]}
    obs.apply_service_observations(graph, CONTEXT, NOW, path)
    assert public(brief) == "unknown"


@pytest.mark.parametrize("case,expected", [("ok", "reachable"), ("route", "unreachable"), ("addr", "unreachable"),
                                           ("down", "unreachable"), ("inactive", "unreachable"), ("bad", "unknown")])
def test_vpn_requires_running_interface_address_and_routes(monkeypatch, case, expected):
    def output(*cmd):
        if "systemctl" in cmd[0]:
            return "inactive" if case == "inactive" else "active"
        if case == "bad":
            raise OSError
        if "address" in cmd:
            return json.dumps([{"ifname": "vpn0", "flags": [] if case == "down" else ["UP", "LOWER_UP"],
                                "addr_info": [] if case == "addr" else [{"family": "inet", "scope": "global"}]}])
        assert cmd[-2:] == ("dev", "vpn0")
        return json.dumps([] if case == "route" else [{"scope": "link", "dst": "192.0.2.1"}])
    monkeypatch.setattr(obs, "_output", output)
    gov = service(GOV)
    obs.apply_service_observations({"nodes": [gov], "links": [edge("openvpn-host", GOV)]}, CONTEXT, NOW)
    assert public(gov) == expected
    assert public(gov, NOW + timedelta(seconds=301)) == "unknown"


@pytest.mark.parametrize("case", ["ok", "no_protocol", "mismatch", "inactive", "old", "bad", "duplicate", "refused"])
def test_directum_requires_same_target_running_process_and_protocol(case):
    ip = "192.0.2.4"
    role = {**service("role:directum"), "probeTargetIP": ip, "checks": [
        {"name": "redis_active", "status": "critical" if case == "inactive" else "ok"},
        {"name": "redis_tcp_6379", "status": "ok"},
        {"name": "redis_protocol_6379", "status": "unknown" if case == "no_protocol" else "ok", "observed": 6379}]}
    if case == "duplicate":
        role["checks"].append(role["checks"][0])
    dep = {**service("dep"), "serviceChecks": [
        {"source": "UI_VPN", "target": "192.0.2.5" if case == "mismatch" else ip, "port": 6379,
         "checkedAt": STAMP, "identityCheckedAt": STAMP, "method": "Redis PING", "required": True,
         "reason": "timeout" if case != "refused" else "tcp_connection_refused", "state": "unknown"}]}
    graph = {"nodes": [role, dep], "links": [edge(role["id"], "dep", "Зависимость сервиса")],
             "serverObserverAt": {"old": (NOW - timedelta(minutes=16)).isoformat(), "bad": "x"}.get(case, STAMP)}
    obs.apply_service_observations(graph, CONTEXT, NOW)
    assert public(dep) == ("reachable" if case == "ok" else "unknown")
    if case == "ok":
        assert dep["serviceChecks"][0]["supplemental"]
        assert dep["serviceChecks"][1]["source"] == "Server Observer"
        assert public(dep, NOW + timedelta(minutes=16)) == "unknown"
    else:
        assert dep["serviceChecks"][0]["required"]
