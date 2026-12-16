"""Join the latest forwarding tables to confirmed inventory records without changing either database."""

import sqlite3
from collections import defaultdict
from contextlib import closing, contextmanager
from pathlib import Path
from datetime import UTC, datetime, timedelta

from netctl.network_loop_diagnostics import read_loop_diagnostics
from netctl.switch_telemetry import broadcast_counters_unreliable

OBSERVER = "file:/var/lib/netctl/netctl.sqlite?mode=ro"
INVENTORY = "file:/var/lib/openvpn-web/openvpn-web.sqlite?mode=ro"


def inventory():
    with closing(sqlite3.connect(INVENTORY, uri=True, timeout=1)) as db:
        return {
            key.upper(): (name, room)
            for key, name, room in db.execute("""
            SELECT b.network_key, a.custom_name, l.name FROM inventory_netctl_bindings b
            JOIN inventory_assets a ON a.id=b.asset_id
            LEFT JOIN inventory_locations l ON l.id=a.location_id
            WHERE b.status='confirmed' AND b.source='netctl' AND b.ended_at IS NULL
              AND a.deleted_at IS NULL AND b.network_key LIKE 'mac:%'
        """)
        }


def describe(macs, assets, backbone):
    if backbone or len(macs) > 12:
        return f"Транзит или общий сегмент, MAC {len(macs)}. Кабинет не определён"
    rooms, names = set(), set()
    for mac in macs:
        name, room = assets.get("MAC:" + mac.upper(), (None, None))
        if room:
            rooms.add(" ".join(room.split())[:40])
        if name:
            names.add(" ".join(name.split())[:48])
    location = ", ".join(sorted(rooms)) or "не установлен"
    devices = ", ".join(sorted(names)[:6])
    return f"Кабинет по инвентаризации: {location}" + (
        f" · {devices}" if devices else ""
    )


def topology(db, assets, now):
    cutoff = (now - timedelta(minutes=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
    for mac, host in db.execute(
        """
        SELECT mac, hostname FROM network_hosts WHERE last_seen_at >= ?
          AND mac IS NOT NULL AND hostname IS NOT NULL ORDER BY last_seen_at
    """,
        (cutoff,),
    ):
        key = "MAC:" + mac.upper()
        if host and key in assets:
            assets[key] = (host, assets[key][1])
    roles = {
        (r[0], r[1]): r[2]
        for r in db.execute(
            "SELECT source_id,port_key,role FROM current_switch_port_roles"
        )
    }
    links = defaultdict(set)
    aliases = {}
    for sid, index, key, mac in db.execute(
        """
        SELECT source_id,if_index,port_key,mac FROM current_switch_fdb WHERE last_seen_at >= ?
    """,
        (cutoff,),
    ):
        links[sid, index].add(mac)
        aliases[sid, index] = key
    ports = defaultdict(dict)
    for row in db.execute("""
        SELECT s.name, p.source_id,p.if_index,p.port_key,p.name,p.speed_bps,p.alias
        FROM switch_ports p JOIN network_sources s ON s.id=p.source_id WHERE s.enabled=1
    """):
        source, sid, index, key, label, speed, description = row
        macs = links[sid, index]
        alias = aliases.get((sid, index), key)
        backbone = (
            roles.get((sid, alias)) in {"backbone", "uplink", "trunk"} or len(macs) > 12
        )
        context = describe(macs, assets, backbone)
        if description:
            context += " · " + " ".join(description.split())[:80]
        ports[source][index] = {
            "port": label or key,
            "key": key,
            "alias": alias,
            "speed": speed,
            "backbone": backbone,
            "context": context,
        }
    return ports


@contextmanager
def observer():
    path = Path(OBSERVER.removeprefix("file:").split("?")[0])
    wal = Path(str(path) + "-wal")
    before = path.stat()
    offline = not wal.exists()
    uri = OBSERVER + ("&immutable=1" if offline else "")
    with closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
        db.row_factory = sqlite3.Row
        yield db
    after = path.stat()
    if offline and (
        wal.exists()
        or before.st_ino != after.st_ino
        or before.st_mtime_ns != after.st_mtime_ns
    ):
        raise sqlite3.OperationalError("Concurrent observer update")


def snapshot():
    now = datetime.now(UTC)
    assets = inventory()
    with observer() as db:
        ports = topology(db, assets, now)
        flags = {
            s: broadcast_counters_unreliable(profile, model)
            for s, profile, model in db.execute("""
            SELECT s.name, d.profile_id, d.sys_descr FROM switch_devices d
            JOIN network_sources s ON d.source_id=s.id
        """)
        }
        loops = read_loop_diagnostics(db, now=now)["sources"]
    return ports, flags, loops, len(assets)
