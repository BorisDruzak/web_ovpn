"""Corroborate infrastructure targets after the LAN gateway migration."""

import re
from collections import Counter
from datetime import datetime, timedelta, timezone

from .infrastructure_map import observation_is_fresh
from .infrastructure_service_probes import _local_arp_diagnostic, _local_ipv4_route, _tls_certificate

MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")
TARGET = "probeTargetIP"
MANAGEMENT = "management_ip"
SERVICES = "asset_services"


def router_rows(devices, bindings, sources, probe):
    """Only poll explicitly pinned addresses. Never promote DHCP records to ARP."""
    counts = Counter(d.get(MANAGEMENT) for d in devices.values())
    for key, spec in bindings.get("routed_arp", {}).items():
        device = devices.get(key, {})
        ip = device.get(MANAGEMENT)
        mac = str(spec.get("mac", "")).lower()
        declared = {m.lower() for m in device.get("mac_addresses", [])}
        if (not ip or ip != spec.get("address") or counts[ip] != 1 or not MAC.fullmatch(mac)
                or (declared and mac not in declared) or bindings.get("asset_ip_checks", {}).get(key) != ip):
            continue
        result = probe(sources, spec["source"], spec["interface"], mac, address=ip)
        if result:
            yield {"ip": ip, "mac": mac, "source": spec["source"], "interface": spec["interface"],
                   "last_seen_at": result["checkedAt"]}


def active_rows(devices, bindings, network, probe):
    """Reuse the successful address-specific RouterOS probes for inventory devices."""
    yield from router_rows(devices, bindings, network["sources"], probe)
    for key, result in network["asset_mac_checks"].items():
        spec = bindings["asset_mac_probes"][key]
        if (key in bindings.get("arp_identity_assets", []) and result.get("target")
                and result["target"] == spec.get("address")):
            yield {"ip": result["target"], "mac": spec["mac"].lower(), "source": spec["source"],
                   "interface": spec["interface"], "last_seen_at": result["checkedAt"]}


def _pinned_service(bindings, uid, address, *, require_valid=False):
    probes = bindings.get("service_probes", {})
    candidates = [s for s in probes.get(uid, []) if s.get("type") == "tls_certificate"]
    if len(candidates) != 1 or candidates[0].get("ip") != address:
        return False
    spec, = candidates
    pin = str(spec.get("tls_sha256", "")).lower()
    if not re.fullmatch("[0-9a-f]{64}", pin):
        return False
    owners = {s.get("ip") for group in probes.values() for s in group
              if str(s.get("tls_sha256", "")).lower() == pin}
    if owners != {address}:
        return False
    # The existing certificate diagnostic verifies the pin before returning
    # certificate metadata. Expiry remains a failed check in the service card.
    result = _tls_certificate(spec)
    expired = result.get("reason") == "tls_certificate_expired"
    return bool(result.get("tlsExpiresAt") and (result["state"] == "reachable" or (expired and not require_valid)))


def _controller_port(key, mac, network, bindings, now):
    switch = bindings["asset_fdb_paths"].get(key)
    ids = [s["id"] for s in network["sources"] if s["name"] == switch and s.get("enabled")
           and s.get("driver") == "snmp_switch"]
    if len(ids) != 1:
        return None
    ports = {(r["port_key"], r["observed_at"]) for r in network.get("asset_fdb", [])
             if r["source_id"] == ids[0] and r["mac"].lower() == mac
             and observation_is_fresh(r["observed_at"], now)}
    if len(ports) == 1:
        return next(iter(ports))[1]
    return None


def _controller_evidence(key, uid, devices, network, bindings, now):
    device = devices.get(key, {})
    ip = device.get(MANAGEMENT)
    macs = device.get("mac_addresses", [])
    if (device.get("kind") != "management_controller" or not ip or len(macs) != 1
            or bindings[SERVICES].get(uid, {}).get("asset") != key):
        return None
    mac = macs[0].lower()
    owners = [d for d in devices.values() if ip == d.get(MANAGEMENT)
              or mac in {m.lower() for m in d.get("mac_addresses", [])}]
    if len(owners) != 1 or not MAC.fullmatch(mac):
        return None
    if _conflict(network, ip, mac, now):
        return None
    stamp = _controller_port(key, mac, network, bindings, now)
    if stamp and _pinned_service(bindings, uid, ip):
        return ip, stamp
    return None


def _pve_evidence(key, uid, bindings, network, pve, now):
    management = pve.get("management", {}).get(key, {})
    expected = bindings.get("routed_arp", {}).get(key, {})
    ip = expected.get("address")
    mac = str(expected.get("mac", "")).lower()
    if (not ip or not MAC.fullmatch(mac) or management.get("address") != ip or not management.get("port")
            or not observation_is_fresh(pve.get("at"), now)
            or bindings[SERVICES].get(uid, {}).get("asset") != key):
        return None
    if _conflict(network, ip, mac, now):
        return None
    stamp = _controller_port(key, mac, network, bindings, now)
    checks = [s for s in bindings["service_probes"].get(uid, []) if s.get("type") == "tls_certificate"]
    if not stamp or len(checks) != 1:
        return None
    cert, = checks
    if (cert.get("ip") != ip or cert.get("port") != 8006 or not cert.get("tls_ca_file")
            or str(cert.get("tls_server_name", "")).partition(".")[0] != key
            or _tls_certificate(cert)["state"] != "reachable"):
        return None
    return ip, min(datetime.fromisoformat(pve["at"]), datetime.fromisoformat(stamp)).isoformat()


def _conflict(network, ip, mac, now):
    return any(row.get("ip") == ip and str(row.get("mac")).lower() != mac
               and observation_is_fresh(row.get("last_seen_at"), now) for row in network.get("arp", []))


def _management_targets(graph, key):
    return [n for n in graph["nodes"] if n.get("probeTargetArpAsset") == key and not n.get(TARGET)]


def _management_access(graph, context, bindings, devices):
    for key, spec in bindings.get("management_tls_checks", {}).items():
        ip, uid = spec.get("address"), spec.get("service")
        if (not ip or devices.get(key, {}).get(MANAGEMENT) != ip
                or sum(d.get(MANAGEMENT) == ip for d in devices.values()) != 1
                or bindings[SERVICES].get(uid, {}).get("asset") != key):
            continue
        gateways = [s.get("gateway") for s in context.get("segments", [])
                    if s.get("id") == "central-lan" and s.get("gateway_device") == spec.get("via")]
        if len(gateways) != 1 or _local_ipv4_route(ip, gateways[0])["state"] != "reachable":
            continue
        if not _pinned_service(bindings, uid, ip, require_valid=True):
            continue
        for node in _management_targets(graph, key):
            node.update(probeTargetIP=ip, probeTargetIdentityAt=datetime.now(timezone.utc).isoformat())


def confirm_management(graph, context, network, bindings, now, pve):
    devices = {d["id"]: d for d in context.get("devices", [])}
    _management_access(graph, context, bindings, devices)
    hypervisors = bindings.get("pve_identity", {})
    for key, uid in (bindings.get("controller_identity", {}) | hypervisors).items():
        targets = _management_targets(graph, key)
        if not targets or not network.get("sources"):
            continue
        if key in hypervisors:
            evidence = _pve_evidence(key, uid, bindings, network, pve, now)
            method = "Proxmox, сертификат TLS и MAC на коммутаторе"
        else:
            evidence = _controller_evidence(key, uid, devices, network, bindings, now)
            method = "Отпечаток TLS и MAC на коммутаторе"
        if evidence and evidence[0] == devices.get(key, {}).get(MANAGEMENT):
            for node in targets:
                node.update(probeTargetIP=evidence[0], probeTargetIdentityAt=evidence[1])
                node["properties"]["Подтверждение адреса"] = method


def confirm_transit(node, spec, port, mac, sources, probe):
    """Report only the interface that answered, never the management services."""
    if (spec.get("peer_port") != port or not MAC.fullmatch(mac)
            or str(spec.get("peer_mac", "")).lower() != mac):
        return False
    reading = probe(sources, spec["source"], port, mac, address=spec["peer"])
    if reading and reading.get("state") == "reachable":
        node.setdefault("reachability", {**reading, "method": "ARP · " + spec["peer"]})
        node["properties"]["Ответ на ARP"] = f'{spec["peer"]} через {port}'
        return True
    return False


def _confirmed_echo(node, address, now):
    return any(c.get("target") == address and c.get("method") == "ICMP" and c.get("state") == "reachable"
               and observation_is_fresh(c.get("checkedAt"), now, max_age=timedelta(minutes=5))
               for c in node.get("serviceChecks", []))


def confirm_gateways(graph, context, bindings, now):
    nodes = {n["id"]: n for n in graph["nodes"]}
    devices = {d["id"]: d for d in context.get("devices", [])}
    for key, uid in bindings.get("gateway_lan_checks", {}).items():
        mac = str(devices.get(key, {}).get("lan_mac", "")).lower()
        addresses = [s["gateway"] for s in context.get("segments", [])
                     if s.get("gateway_device") == key and s.get("id") == "central-lan" and s.get("gateway")]
        if key not in nodes or len(addresses) != 1 or not MAC.fullmatch(mac):
            continue
        ip, = addresses
        if _confirmed_echo(nodes.get(uid, {}), ip, now) and _local_arp_diagnostic(ip, mac).get("state") == "matched":
            nodes[key]["reachability"] = {"state": "reachable", "source": "UI_VPN", "method": "ICMP и ARP LAN",
                                          "checkedAt": datetime.now(timezone.utc).isoformat()}
