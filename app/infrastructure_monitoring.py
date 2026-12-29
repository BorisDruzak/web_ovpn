"""Resolve monitoring identities at the inventory owner, before publication."""

import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path


NODE_ISSUE = "node:"


def observed_router(name, macs, hosts, fresh):
    """Match a DHCP observation without turning it into a configured probe target."""
    matches = [
        row for mac in macs for row in hosts.get(mac, [])
        if fresh.get(row.get("ip")) == {mac} and
        str(row.get("hostname") or "").casefold() == name.casefold()
    ]
    return matches[0] if len(matches) == 1 else {}


def _unique(items):
    counts = Counter(items)
    return {key for key, count in counts.items() if count == 1}


def _extend(graph, spec, issues):
    nodes = {item["id"]: item for item in graph["nodes"]}
    existing = {n.get("vmid") for n in nodes.values() if n.get("vmid")}
    added = set()
    for entry in spec["nodes"]:
        uid, vm = entry["id"], entry.get("vmid")
        if uid in nodes or (vm and vm in existing):
            issues.add(NODE_ISSUE + uid)
            continue
        if vm:
            existing.add(vm)
        node = {"id": uid, "name": entry.get("name", uid), "kind": entry["kind"],
                "origin": "Настройки карты", "vmid": vm, "guest": bool(vm), "site": entry.get("site", ""),
                "properties": {}, "checks": [], "sources": []}
        graph["nodes"].append(node)
        nodes[uid] = node
        added.add(uid)
    for a, b, *relation in spec["links"]:
        kind = relation[0] if relation else "Размещение"
        if (a not in nodes or b not in nodes or a == b or
                not added.intersection((a, b)) or NODE_ISSUE + a in issues or NODE_ISSUE + b in issues):
            issues.add("placement:" + a + "/" + b)
            continue
        if kind == "Размещение ВМ":
            nodes[b]["pveHost"] = a
        graph["links"].append({"a": a, "b": b, "kind": kind, "source": "Настройки карты", "confirmed": True})
    return nodes


def _matches(node, entry):
    return bool(node and all(node.get(field) == entry[field]
                             for field in ("name", "kind", "vmid") if field in entry))


def _candidates(nodes, entries, issues):
    owners = defaultdict(set)
    unique_ids = _unique(x["id"] for x in entries)
    unique_hosts = _unique(x["hostid"] for x in entries if x.get("hostid"))
    candidates = []
    for entry in entries:
        uid = entry["id"]
        node = nodes.get(uid)
        host = entry.get("hostid")
        if (uid not in unique_ids or NODE_ISSUE + uid in issues or not _matches(node, entry)
                or (host and host not in unique_hosts)):
            issues.add("identity:" + uid)
            continue
        if "display" in entry:
            node["name"] = entry["display"]
        candidates.append(entry)
        for label in [entry["label"], *entry.get("aliases", [])]:
            owners[label.casefold()].add(uid)
    return candidates, owners


def _add_names(node, entry, owners, issues):
    names = [*entry.get("aliases", []), entry["label"]]
    if any(len(owners[s.casefold()]) != 1 for s in names):
        issues.add("ambiguous:" + node["id"])
        return False
    aliases = list(node.get("aliases", []))
    known = {s.casefold() for s in [node["id"], node["name"], *aliases]}
    for name in names:
        if name.casefold() not in known:
            aliases.append(name)
            known.add(name.casefold())
    if len(aliases) > 8:
        issues.add("aliases:" + node["id"])
        return False
    node["aliases"] = aliases
    return True


def _add_sources(entry, hid, sources, issues):
    for source in [entry["label"], *entry.get("sources", [])]:
        key = source.casefold()
        if sources.setdefault(key, hid) != hid:
            issues.add("source:" + entry["id"])
            sources[key] = None


def _bind(nodes, entries, issues):
    candidates, owners = _candidates(nodes, entries, issues)
    for uid, node in nodes.items():
        for label in [uid, node["name"], *node.get("aliases", [])]:
            owners[label.casefold()].add(uid)
    labels, hosts, sources, separate = {}, {}, {}, []
    for entry in candidates:
        uid = entry["id"]
        node = nodes[uid]
        label = entry["label"]
        if not _add_names(node, entry, owners, issues):
            continue
        labels[uid] = label
        if entry.get("independent"):
            separate.append(label)
        if hid := entry.get("hostid"):
            hosts[hid] = label
            _add_sources(entry, hid, sources, issues)
    return labels, hosts, {k: v for k, v in sources.items() if v}, separate


def _checks(spec, labels, hosts, issues):
    result = {}
    for family in ("rules", "titles", "interfaces", "events"):
        rows = spec[family]
        unique = _unique((r[0], r[1]) for r in rows)
        records = []
        for source, code, target, *detail in rows:
            if (target not in labels or (source, code) not in unique or
                    (family != "events" and source not in hosts)):
                issues.add(family + ":" + target)
                continue
            records.append([source, code, labels[target], *detail])
        result[family] = records
    return result


def apply_monitoring(graph, spec):
    if not spec:
        return
    issues = set()
    offset = len(graph["links"])
    nodes = _extend(graph, spec, issues)
    labels, hosts, sources, separate = _bind(nodes, spec["objects"], issues)
    declared = {e["id"] for e in spec["objects"]}
    graph["links"][offset:] = [
        link for link in graph["links"][offset:]
        if all(uid not in declared or uid in labels for uid in (link["a"], link["b"]))
    ]
    checks = _checks(spec, labels, hosts, issues)
    graph["monitoring"] = dict(version=1, hosts=hosts, sources=sources,
                               separate=separate, **checks)
    graph["monitoringAudit"] = {"expected": sum("hostid" in e for e in spec["objects"]),
                                "matched": len(hosts), "issues": sorted(issues)}
    if issues:
        print("Monitoring conflicts:", len(issues), file=sys.stderr)


def audit(snapshot, fleet=None):
    report = dict(snapshot["monitoringAudit"], snapshotAt=snapshot["snapshotAt"])
    if fleet is not None:
        ids = [str(row["id"]) for row in fleet]
        if not all(re.fullmatch(r"\d{1,20}", key, re.ASCII) for key in ids):
            raise ValueError("Invalid host id")
        hosts = set(snapshot["monitoring"]["hosts"])
        report.update(unmatched=sorted(set(ids) - hosts), absent=sorted(hosts - set(ids)),
                      duplicates=sorted(set(ids) - _unique(ids)))
    return report


if __name__ == "__main__":
    current = Path("/var/lib/openvpn-web/infrastructure/latest.json")
    result = audit(json.loads(current.read_bytes()), json.load(sys.stdin) if "--fleet" in sys.argv else None)
    print(json.dumps(result, ensure_ascii=False))
    sys.exit(int(any(result.get(k) for k in ("issues", "unmatched", "absent", "duplicates"))))
