import asyncio
import json
import queue
import sqlite3
import sys
import time
from contextlib import closing
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from netctl.alerts import context, desktop, monitor, probes, stream


def test_desktop_window_displays_device_and_location_without_running_commands(
    monkeypatch,
):
    gui = MagicMock()
    text = MagicMock()
    monkeypatch.setitem(sys.modules, "tkinter", gui)
    monkeypatch.setitem(sys.modules, "tkinter.scrolledtext", text)
    root = MagicMock()
    display = desktop.window(root)
    display(
        {
            "time": 1,
            "level": "critical",
            "kind": "Шторм",
            "device": "edge",
            "port": "p7",
            "context": "Кабинет 12",
            "detail": "broadcast 5000",
        }
    )
    message = text.ScrolledText.return_value.insert.call_args.args[1]
    assert "Кабинет 12" in message
    assert "edge · p7" in message
    root.deiconify.assert_called_once()


def test_monitor_cycle_with_switch_and_probe(monkeypatch, tmp_path):
    sources = [{"name": "edge"}]
    monkeypatch.setattr(monitor, "STATE", tmp_path / "state")
    monkeypatch.setattr(monitor, "FEED", tmp_path / "feed")
    monkeypatch.setattr(monitor, "ping", AsyncMock(return_value=0))
    samples = [
        {"at": 15, "uptime": 20, "rx": 10, "tx": 0, "mc": 0, "bc": 0, "link": 1},
        {
            "at": 30,
            "uptime": 35,
            "rx": 99999999,
            "tx": 0,
            "mc": 60000,
            "bc": 1,
            "link": 1,
        },
    ]
    monkeypatch.setattr(
        monitor, "poll", AsyncMock(side_effect=[{7: s} for s in samples])
    )
    ports = {
        "edge": {
            7: {"port": "p7", "backbone": False, "context": "room", "speed": 100000000}
        }
    }
    for _ in samples:
        state = (
            json.loads(monitor.STATE.read_text(encoding="utf-8"))
            if monitor.STATE.exists()
            else {}
        )
        asyncio.run(monitor.cycle(state, sources, {"core": "192.0.2.1"}, {}, ports, {}))
    alert = json.loads(monitor.FEED.read_text(encoding="utf-8"))["active"][0]
    assert alert["kind"] == "Шторм"
    assert alert["context"] == "room"


def test_read_only_snapshot_joins_confirmed_inventory(tmp_path, monkeypatch):
    path = tmp_path / "observer.db"
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
        CREATE TABLE inventory_netctl_bindings(network_key,asset_id,status,source,ended_at);
        CREATE TABLE inventory_assets(id,custom_name,location_id,deleted_at);
        CREATE TABLE inventory_locations(id,name);
        INSERT INTO inventory_netctl_bindings VALUES ('mac:aa',1,'confirmed','netctl',NULL),
           ('mac:bb',1,'confirmed','netctl',5),('mac:cc',1,'candidate','netctl',NULL);
        INSERT INTO inventory_assets VALUES (1,'old',2,NULL);
        INSERT INTO inventory_locations VALUES (2,'12');
        CREATE TABLE network_hosts(mac,hostname,last_seen_at);
        INSERT INTO network_hosts VALUES ('AA','pc','2999');
        CREATE TABLE network_sources(id,name,enabled);
        INSERT INTO network_sources VALUES (1,'edge',1);
        CREATE TABLE switch_devices(source_id,profile_id,sys_descr);
        INSERT INTO switch_devices VALUES (1,'edge','model');
        CREATE TABLE switch_ports(source_id,if_index,port_key,name,speed_bps,alias);
        INSERT INTO switch_ports VALUES (1,107,'ifindex:107','p7',100000000,'office');
        CREATE TABLE current_switch_port_roles(source_id,port_key,role);
        INSERT INTO current_switch_port_roles VALUES (1,'physical:7','shared_edge');
        CREATE TABLE current_switch_fdb(source_id,if_index,port_key,mac,last_seen_at);
        INSERT INTO current_switch_fdb VALUES (1,107,'physical:7','AA','2999');
        """)
    uri = f"file:{path.as_posix()}?mode=ro"
    monkeypatch.setattr(context, "INVENTORY", uri)
    monkeypatch.setattr(context, "OBSERVER", uri)
    monkeypatch.setattr(
        context, "read_loop_diagnostics", lambda *a, **k: {"sources": []}
    )
    assert list(context.inventory()) == ["MAC:AA"]
    state = {}
    ports, flags = monitor.refresh(state, 1, ({}, {}))
    assert ports["edge"][107]["alias"] == "physical:7"
    assert "12 · pc · office" in ports["edge"][107]["context"]
    assert not flags["edge"]
    with context.observer() as conn, pytest.raises(sqlite3.OperationalError):
        conn.execute("DELETE FROM network_hosts")


def test_cache_expires_on_loss_of_observer(monkeypatch):
    monkeypatch.setattr(
        monitor, "snapshot", MagicMock(side_effect=sqlite3.OperationalError)
    )
    monkeypatch.setattr(monitor.time, "sleep", lambda _: None)
    cached = ({"edge": {}}, {})
    state = {"topology_time": 1000}
    assert monitor.refresh(state, 1100, cached) == cached
    assert monitor.refresh(state, 1700, cached) == ({}, {})
    assert len(state["events"]) == 1


def test_listener_watchdog_and_delivery(tmp_path):
    inbox = queue.SimpleQueue()
    events = []
    listener = desktop.Listener(tmp_path / "cursor", events.append, inbox)
    inbox.put({"heartbeat": 0})
    listener.update()
    listener.update()
    assert len(events) == 1
    assert events[0]["level"] == "critical"
    inbox.put({"heartbeat": time.time()})
    listener.update()
    assert events[-1]["level"] == "ok"
    event = {"id": "event"}
    for _ in range(2):
        inbox.put({"heartbeat": time.time(), "active": [event], "events": [event]})
    listener.update()
    assert events.count(event) == 1
    assert listener.file.read_text() == "event"


def test_stream_sends_changes_once_and_indicates_unavailable_feed(
    tmp_path, monkeypatch, capsys
):
    path = tmp_path / "feed"
    monkeypatch.setattr(stream, "Path", lambda _: path)
    ticks = []

    def advance(_):
        ticks.append(1)
        if len(ticks) == 3:
            raise TimeoutError
        path.write_text(json.dumps({"events": [{"id": "sample"}], "heartbeat": 10}))

    monkeypatch.setattr(stream.time, "sleep", advance)
    with pytest.raises(TimeoutError):
        stream.main()
    rows = [json.loads(row) for row in capsys.readouterr().out.splitlines()]
    assert rows[0] == {"heartbeat": 0}
    assert rows[1]["events"][0]["id"] == "sample"
    assert rows[2] == {"heartbeat": 10}


def test_snmp_readonly_walk_and_counter_fallback(monkeypatch):
    snmp = MagicMock()
    row = SimpleNamespace(oid=(1, 7), value=42)
    result = SimpleNamespace(rows=[row])
    snmp.get = AsyncMock(return_value=result)
    snmp.get_instances = AsyncMock(return_value=result)

    async def walk(oid):
        if oid == probes.oids.IF_HC_OUT_OCTETS:
            return SimpleNamespace(rows=[])
        return result

    snmp.walk = walk
    manager = MagicMock()
    manager.__aenter__.return_value = snmp
    monkeypatch.setattr(probes.SnmpTransport, "from_source", lambda *a, **k: manager)
    source = {"name": "edge", "driver_options": {}}
    rows = asyncio.run(probes.poll(source, {}))
    assert rows[7]["tx32"] == 42
    assert rows[7]["reset"] == 42
    assert rows[7]["bc"] == 42
    snmp.get.side_effect = TimeoutError
    assert asyncio.run(probes.poll(source, {})) == {}


def test_loss_and_unknown(monkeypatch):
    proc = SimpleNamespace(
        communicate=AsyncMock(
            side_effect=[(b"4 packets transmitted, 2 received", None), (b"", None)]
        )
    )
    monkeypatch.setattr(
        probes.asyncio, "create_subprocess_exec", AsyncMock(return_value=proc)
    )
    assert asyncio.run(probes.ping("192.0.2.1")) == 2
    assert asyncio.run(probes.ping("192.0.2.1")) is None
