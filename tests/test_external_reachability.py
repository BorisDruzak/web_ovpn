from datetime import datetime, timedelta, timezone

import pytest

from app import infrastructure_collect as collect
from app.infrastructure_map import _map_statuses, _public_node

NOW = datetime.now(timezone.utc)
STAMP = NOW.isoformat()
HOST = "02:00:00:00:00:AF"
GUEST = "02:00:00:00:00:BF"
IP = "192.0.2.10"


def host(mac, ip):
    return dict(mac=mac, ip=ip, last_seen_at=STAMP,
                availability=dict(state="online", checked_at=STAMP, reason="active_probe",
                                  active_method="icmp", run_status="success"))


def snapshot(hosts, *, guest_macs=None, arp=(), links=None, existing=None, configs=None):
    spec = dict(nodes=[dict(id="external", name="PVE", kind="Гипервизор"),
                       dict(id="vm", name="VM", kind="Виртуальная машина", vmid=90)],
                links=links if links is not None else [["server", "external"], ["external", "vm", "Размещение ВМ"]],
                objects=[], rules=[], titles=[], interfaces=[], events=[])
    context = dict(devices=[dict(id="server", management_ip=IP, mac_addresses=[HOST])],
                   monitoring_identities=spec)
    graph = dict(nodes=[dict(id="server", name="Host"), *(existing or [])], links=[])
    bindings = dict(external_guest_macs={"90": GUEST} if guest_macs is None else guest_macs)
    collect._attach_monitoring(graph, context, dict(hosts=hosts, arp=arp), bindings, NOW, configs=configs or {})
    return {n["id"]: n.get("reachability") for n in graph["nodes"]}


def test_external_guest_tracks_dhcp_independently_of_host():
    guest = host(GUEST.lower(), "192.0.2.30")
    result = snapshot([host(HOST, IP), guest])
    assert result["external"] == result["vm"] == dict(state="reachable", source="netctl",
                                                     method="ICMP", checkedAt=STAMP)
    guest["ip"] = "192.0.2.34"
    assert snapshot([guest])["vm"]["state"] == "reachable"
    guest["availability"].update(state="offline", reason="active_negative_no_passive_evidence")
    result = snapshot([host(HOST, IP), guest])
    assert result["external"]["state"] == "reachable"
    assert result["vm"]["state"] == "unreachable"


def test_external_identity_requires_unique_fresh_evidence_and_placement():
    guest = host(GUEST, "192.0.2.30")
    assert not snapshot([host(HOST, "192.0.2.22")])["external"]
    assert not snapshot([host(GUEST, IP)])["external"]
    assert not snapshot([guest, host(GUEST, "192.0.2.31")])["vm"]
    assert not snapshot([guest], arp=[host(HOST, guest["ip"])])["vm"]
    assert not snapshot([guest], guest_macs={})["vm"]
    assert not snapshot([guest], guest_macs={"90": GUEST, "91": GUEST.lower()})["vm"]
    assert not snapshot([guest], links=[])["vm"]
    assert not snapshot([guest], configs={"15": {"net0": "virtio=" + GUEST}})["vm"]
    assert not snapshot([guest], existing=[dict(id="vm", name="Another", kind="Сервис")])["vm"]
    assert not snapshot([guest, host(HOST, guest["ip"])])["vm"]
    assert not snapshot([host(HOST, IP)], guest_macs={"90": HOST})["vm"]
    guest["availability"]["run_status"] = "error"
    assert not snapshot([guest])["vm"]
    guest["availability"]["run_status"] = "success"
    guest["last_seen_at"] = (NOW - timedelta(hours=1)).isoformat()
    assert not snapshot([guest])["vm"]


@pytest.mark.parametrize("status,freshness,expected", [
    ("ok", "current", "reachable"), ("critical", "current", "unreachable"),
    ("unknown", "current", "unknown"), ("ok", "stale", "unknown"),
])
def test_qwen_uses_current_api_health(status, freshness, expected):
    target = dict(role="qwen", observed_at=STAMP, status="ok",
                  checks=[dict(name="api_health", status=status), dict(name="llama_active", status="ok")])
    bindings = {"roles": {"qwen": {"required_observer_checks": ["api_health", "llama_active"]}}}
    graph = collect.build_graph({}, {}, dict(freshness=freshness, targets=[target]), {}, bindings, NOW)
    row, = graph["nodes"]
    assert row["requiredObserverChecks"].count("api_health") == 1
    item = _public_node(row, NOW)
    _map_statuses({item["id"]: item}, [])
    assert item["reachability"]["state"] == expected
    if expected == "reachable":
        assert item["mapStatus"] == "ok"
