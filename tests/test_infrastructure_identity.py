from datetime import datetime, timedelta, timezone

import pytest

from app import infrastructure_identity as identity
from app.infrastructure_endpoint_ports import _confirm_station_echo

NOW = datetime.now(timezone.utc)
STAMP = NOW.isoformat()
OLD = (NOW - timedelta(hours=2)).isoformat()
MAC = "00:11:22:33:44:55"
IP = "192.0.2.2"


def test_router_identity_is_bound_to_inventory_and_probe():
    device = dict(management_ip=IP, mac_addresses=[MAC])
    spec = dict(address=IP, source="router", interface="lan", mac=MAC)
    config = dict(routed_arp={"host": spec}, asset_ip_checks={"host": IP},
                  asset_mac_probes={"host": spec}, arp_identity_assets=["host"])
    network = dict(sources=[], asset_mac_checks={})

    def read(**more):
        def probe(_, name, interface, mac, *, address):
            assert (name, interface, mac, address) == ("router", "lan", MAC, IP)
            return {"checkedAt": STAMP}
        return list(identity.active_rows({"host": device, **more}, config, network, probe))

    row, = read()
    assert row == dict(ip=IP, mac=MAC, source="router", interface="lan", last_seen_at=STAMP)
    assert not read(other=device)
    assert not read(host=dict(management_ip=IP, mac_addresses=["00:11:22:33:44:56"]))
    assert not list(identity.active_rows({"host": device}, config, network, lambda *a, **k: None))
    spec["address"] = "192.0.2.3"
    assert not read()
    spec["address"] = IP
    config["routed_arp"].clear()
    network["asset_mac_checks"]["host"] = dict(checkedAt=STAMP, target=IP)
    assert read() == [row]
    network["asset_mac_checks"]["host"].pop("target")
    assert not read()


@pytest.mark.parametrize("failure", ["", "old", "duplicate", "mismatch", "conflict", "timeout", "wrong-pin", "absent"])
def test_controller_requires_fdb_and_exact_certificate(monkeypatch, failure):
    node = {"probeTargetArpAsset": "bmc", "properties": {}, "probeTargetIP": None}
    device = dict(id="bmc", kind="management_controller", management_ip=IP, mac_addresses=[MAC])
    spec = dict(type="tls_certificate", ip=IP, tls_sha256="a" * 64, port=443)
    profile = dict(asset_fdb_paths={"bmc": "sw"}, controller_identity={"bmc": "web"},
                   asset_services={"web": {"asset": "bmc"}}, service_probes={"web": [spec]})
    row = dict(source_id=1, mac=MAC, port_key="port1", observed_at=STAMP)
    net = dict(sources=[dict(name="sw", enabled=True, driver="snmp_switch", id=1)], asset_fdb=[row])
    if failure == "old":
        row["observed_at"] = OLD
    if failure == "duplicate":
        net["asset_fdb"].append({**row, "port_key": "port2"})
    if failure == "mismatch":
        spec["ip"] = "192.0.2.5"
    if failure == "conflict":
        net["arp"] = [dict(ip=IP, mac="00:11:22:33:44:66", last_seen_at=STAMP)]
    if failure == "absent":
        profile["service_probes"].clear()
    if failure == "wrong-pin":
        profile["service_probes"]["other"] = [{**spec, "ip": "192.0.2.5"}]
    result = {"state": "unknown"} if failure else dict(state="reachable", tlsExpiresAt=STAMP)
    monkeypatch.setattr(identity, "_tls_certificate", lambda _: result)
    identity.confirm_management({"nodes": [node]}, {"devices": [device]}, net, profile, NOW, {})
    assert node["probeTargetIP"] == (None if failure else IP)


@pytest.mark.parametrize("failure", ["", "stale", "wrong-bridge", "wrong-name", "untrusted", "conflict"])
def test_hypervisor_fallback_requires_cluster_bridge_switch_and_trusted_tls(monkeypatch, failure):
    cert = dict(type="tls_certificate", ip=IP, port=8006, tls_ca_file="/ca", tls_server_name="host.example")
    profile = dict(asset_fdb_paths={"host": "sw"}, pve_identity={"host": "web"},
                   asset_services={"web": {"asset": "host"}}, service_probes={"web": [cert]},
                   routed_arp={"host": dict(address=IP, mac=MAC)})
    net = dict(sources=[dict(name="sw", enabled=True, driver="snmp_switch", id=1)],
               asset_fdb=[dict(source_id=1, mac=MAC, port_key="port1", observed_at=STAMP)])
    pve = dict(at=STAMP, management={"host": dict(port="nic", address=IP)})
    node = {"probeTargetArpAsset": "host", "properties": {}, "probeTargetIP": None}
    if failure == "stale":
        pve["at"] = OLD
    if failure == "wrong-bridge":
        pve["management"]["host"]["address"] = "192.0.2.3"
    if failure == "wrong-name":
        cert["tls_server_name"] = "other.example"
    if failure == "conflict":
        net["arp"] = [dict(ip=IP, mac="00:11:22:33:44:66", last_seen_at=STAMP)]
    result = "unreachable" if failure == "untrusted" else "reachable"
    monkeypatch.setattr(identity, "_tls_certificate", lambda _: {"state": result})
    context = dict(devices=[dict(id="host", management_ip=IP)])
    identity.confirm_management({"nodes": [node]}, context, net, profile, NOW, pve)
    assert node["probeTargetIP"] == (None if failure else IP)


def test_lan_gateway_needs_both_local_mac_and_current_echo(monkeypatch):
    gateway = dict(id="hp")
    check = dict(method="ICMP", target=IP, state="reachable", checkedAt=STAMP)
    graph = dict(nodes=[gateway, dict(id="lan", serviceChecks=[check])])
    context = dict(devices=[dict(id="hp", lan_mac=MAC)],
                   segments=[dict(id="central-lan", gateway_device="hp", gateway=IP),
                             dict(id="other", gateway_device="hp", gateway="192.0.2.5")])
    config = dict(gateway_lan_checks={"hp": "lan"})
    result = {"state": "different_mac"}
    monkeypatch.setattr(identity, "_local_arp_diagnostic", lambda ip, mac: result)
    identity.confirm_gateways(graph, context, config, NOW)
    assert "reachability" not in gateway
    result.update(state="matched")
    check.update(checkedAt=OLD)
    identity.confirm_gateways(graph, context, config, NOW)
    assert "reachability" not in gateway
    check.update(checkedAt=STAMP)
    identity.confirm_gateways(graph, context, config, NOW)
    assert gateway["reachability"]["state"] == "reachable"


def test_transit_arp_is_separate_from_management():
    node = {"properties": {}}
    spec = dict(peer=IP, peer_mac=MAC, source="router", peer_port="ether8")
    calls = []

    def probe(sources, source, port, mac, *, address):
        calls.append((source, port, mac, address))
        return dict(state="reachable", checkedAt=STAMP)

    identity.confirm_transit(node, spec, "ether1", MAC, [], probe)
    identity.confirm_transit(node, spec, "ether8", "00:11:22:33:44:66", [], probe)
    assert not calls
    identity.confirm_transit(node, spec, "ether8", MAC, [], lambda *a, **k: None)
    assert "reachability" not in node
    identity.confirm_transit(node, spec, "ether8", MAC, [], probe)
    assert calls == [("router", "ether8", MAC, IP)]
    assert IP in node["reachability"]["method"]
    assert "probeTargetIP" not in node


@pytest.mark.parametrize("failure", ["", "wrong-route", "expired", "timeout", "wrong-target"])
def test_management_access_never_inferred_from_transit(monkeypatch, failure):
    web = dict(type="tls_certificate", ip=IP, port=8080, tls_sha256="b" * 64)
    config = dict(asset_services={"web": {"asset": "coordinator"}}, service_probes={"web": [web]},
                  management_tls_checks={"coordinator": dict(service="web", via="gw", address=IP)})
    context = dict(devices=[dict(id="coordinator", management_ip=IP)],
                   segments=[dict(id="central-lan", gateway_device="gw", gateway="192.0.2.1")])
    if failure == "wrong-target":
        web["ip"] = "192.0.2.4"
    route = {"state": "unknown" if failure == "wrong-route" else "reachable"}
    monkeypatch.setattr(identity, "_local_ipv4_route", lambda *args: route)
    cert = {"state": "reachable", "tlsExpiresAt": STAMP}
    if failure == "expired":
        cert.update(state="unreachable", reason="tls_certificate_expired")
    if failure == "timeout":
        cert = {"state": "unknown", "reason": "timeout"}
    monkeypatch.setattr(identity, "_tls_certificate", lambda _: cert)
    node = {"probeTargetArpAsset": "coordinator", "probeTargetIP": None}
    identity.confirm_management({"nodes": [node]}, context, {}, config, NOW, {})
    assert node["probeTargetIP"] == (None if failure else IP)


def test_windows_address_cannot_confirm_another_client_or_stale_route():
    check = dict(reason="icmp_identity_unconfirmed", state="reachable", target=IP,
                 localRoute={"state": "reachable"}, checkedAt=OLD)
    node = {"probeTargetIP": IP, "serviceChecks": [check]}
    _confirm_station_echo(node, dict(address=IP), NOW, NOW)
    check["checkedAt"] = STAMP
    _confirm_station_echo(node, dict(address="192.0.2.3"), NOW, NOW)
    assert "reachability" not in node
    _confirm_station_echo(node, dict(address=IP), NOW, NOW)
    assert node["reachability"]["state"] == "reachable"
    assert "reason" not in check
