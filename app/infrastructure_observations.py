"""Service evidence from the machine that actually runs the service."""
import ipaddress
import json
import subprocess
from datetime import datetime, timezone

from . import infrastructure_workers as workers
from .server_observer import STALE_AFTER

SERVICE = "Сервис"
LOCAL = "UI_VPN"
OBSERVER = "Server Observer"
WORKER_METHOD = "Оркестратор · systemd"
DIRECTUM = {"MongoDB ping": "mongo", "AMQP Connection.Start": "rabbitmq", "Redis PING": "redis"}


def _record(node, check):
    node.setdefault("serviceChecks", []).append({**check, "required": True})
    node["reachability"] = {**check, "source": "Проверка сервиса"}


def _worker_state(pair):
    state, _ = pair
    if state in ("inactive", "failed"):
        return "unreachable"
    if state == "active":
        return "reachable"
    return "unknown"


def _workers(placed, now, path):
    try:
        feed = workers.decode(path.read_bytes(), now.timestamp())
    except (OSError, ValueError):
        return
    stamp = datetime.fromtimestamp(feed["checked"], timezone.utc).isoformat()
    for unit, name in workers.WORKERS.items():
        node = placed.get("service:" + unit)
        if node is None:
            continue
        pair = feed[name]
        _record(node, {"state": _worker_state(pair), "method": WORKER_METHOD,
                       "checkedAt": stamp, "source": LOCAL})
        queue = {False: "reachable", True: "unreachable", None: "unknown"}[pair[1]]
        node["serviceChecks"].append({"state": queue, "method": "Очередь · срок обработки",
                                      "checkedAt": stamp, "source": LOCAL, "required": True, "component": True})


def _output(*args):
    return subprocess.check_output(args, timeout=3, stderr=subprocess.DEVNULL, text=True)


def _tunnel_state(interface, destinations):
    status = _output("/usr/bin/systemctl", "show", "-p", "ActiveState", "--value",
                     "gov74-anyconnect.service").strip()
    if status != "active":
        return "unreachable" if status in ("failed", "inactive") else "unknown"
    rows = json.loads(_output("/usr/sbin/ip", "-j", "-4", "address", "show"))
    tunnel = next((r for r in rows if r["ifname"] == interface), {})
    if not {"UP", "LOWER_UP"}.issubset(tunnel.get("flags", [])):
        return "unreachable"
    if not any(a["family"] == "inet" and a["scope"] == "global" for a in tunnel["addr_info"]):
        return "unreachable"
    routes = json.loads(_output("/usr/sbin/ip", "-j", "-4", "route", "show", "dev", interface))
    actual = {ipaddress.ip_network(r["dst"]) for r in routes if r.get("scope") == "link"}
    return "reachable" if all(ipaddress.ip_network(d) in actual for d in destinations) else "unreachable"


def _tunnel(node, context, host, now):
    if node is None:
        return
    routes = [r for r in context.get("routing_intent", []) if r.get("id") == "openvpn-host-gov74-cisco"
              and r.get("source_device") == host and r.get("status") == "active_verified"]
    if len(routes) != 1 or not routes[0].get("destinations"):
        return
    try:
        state = _tunnel_state(routes[0]["next_interface"], routes[0]["destinations"])
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        state = "unknown"
    _record(node, {"state": state, "source": LOCAL, "method": "OpenConnect · IPv4 и маршруты",
                   "checkedAt": now.isoformat()})


def _protocol(node, role, checks, stamp):
    remote, = node["serviceChecks"]
    key = DIRECTUM.get(remote["method"])
    port = remote.get("port")
    if (not key or not port or remote.get("source") != LOCAL or remote.get("reason") != "timeout"
            or remote.get("target") != role.get("probeTargetIP") or not remote.get("identityCheckedAt")):
        return
    if not all(checks.get(name, {}).get("status") == "ok" for name in (key + "_active", f"{key}_tcp_{port}")):
        return
    evidence = checks.get(f"{key}_protocol_{port}", {})
    if evidence.get("status") != "ok" or evidence.get("observed") != port:
        return
    remote.pop("required", None)
    remote["supplemental"] = True
    _record(node, {"state": "reachable", "source": OBSERVER, "method": remote["method"] + " · локально",
                   "port": port, "target": "127.0.0.1", "checkedAt": stamp})


def _dependencies(graph, nodes, now):
    role = nodes.get("role:directum")
    stamp = graph.get("serverObserverAt")
    if not role or not stamp or not role.get("probeTargetIP"):
        return
    try:
        age = (now - datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))).total_seconds()
    except (TypeError, ValueError):
        return
    if not 0 <= age <= STALE_AFTER.total_seconds():
        return
    rows = role.get("checks", [])
    checks = {r["name"]: r for r in rows}
    if len(rows) != len(checks):
        return
    for edge in graph["links"]:
        if edge["a"] == role["id"] and edge["kind"] == "Зависимость сервиса" and edge.get("confirmed"):
            node = nodes.get(edge["b"], {})
            if len(node.get("serviceChecks", [])) == 1:
                _protocol(node, role, checks, stamp)


def _transit(node):
    echo = node.pop("transitEcho", None)
    if not echo or node.get("probeTargetIP") != echo["target"]:
        return
    for check in node.get("serviceChecks", []):
        if (check["method"] == "ICMP" and check.get("reason") == "icmp_no_echo_reply"
                and check.get("target") == echo["target"]):
            check.pop("required", None)
            check["supplemental"] = True
            _record(node, echo)
            return


def apply_service_observations(graph, context, now, path=workers.RECEIPT):
    nodes = {n["id"]: n for n in graph["nodes"] if n["kind"] == SERVICE}
    _dependencies(graph, nodes, now)
    for node in nodes.values():
        _transit(node)
    placement = {}
    for link in graph["links"]:
        if link["kind"] == "Размещение" and link.get("confirmed"):
            placement.setdefault(link["b"], set()).add(link["a"])

    def placed_on(host):
        return {key: n for key, n in nodes.items() if placement.get(key) == {host} and not n.get("serviceChecks")}

    objects = context.get("monitoring_identities", {}).get("objects", [])
    hosts = [r["id"] for r in objects if r.get("name") == "ai-orchestrator" and r.get("vmid")]
    if len(hosts) == 1:
        _workers(placed_on(hosts[0]), now, path)
    gateway = "openvpn-host"
    _tunnel(placed_on(gateway).get("service:gov74-vpn"), context, gateway, now)
