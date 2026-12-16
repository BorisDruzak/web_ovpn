import asyncio
import json
from datetime import UTC, datetime

import pytest

from netctl.alerts import monitor, probes
from netctl.alerts.context import describe
from netctl.alerts.desktop import render, unread
from netctl.alerts.rules import (
    Signal,
    deltas,
    faults,
    link_signal,
    load_signal,
    observe,
    storm,
)


def port():
    return dict(
        port="Gi1/0/7",
        key="ifindex:107",
        alias="physical:7",
        speed=100_000_000,
        backbone=False,
        context="Кабинет 12",
    )


def sample(t, bc, mc=0, **extra):
    return dict(at=t, uptime=t * 100, reset=5, bc=bc, mc=mc, link=1, **extra)


def test_one_port_storm_opens_without_mac_or_stp_and_closes_once():
    state, memory = {}, {}
    for i, count in enumerate([20, 220000, 550000, 550005, 550010, 550015, 550021]):
        monitor.evaluate_port(
            state, i * 15, "edge", port(), memory, sample(i * 15, count), False
        )
    first, last = state["events"]
    assert first["level"] == "critical"
    assert first["time"] == 15
    assert "Gi1/0/7" in render(first)
    assert "Кабинет 12" in render(first)
    assert last["level"] == "ok"
    assert last["time"] == 75
    assert not state["active"]


def test_multicast_and_partial_data():
    assert storm({"mc": 3000})[1] is True
    assert storm({"bc": 1500, "mc": 550})[1] is True
    assert storm({"bc": 501, "mc": 0})[1] is None
    assert storm({"bc": 0})[1] is None
    assert storm({"bc": 0, "mc": 0})[1] is False


@pytest.mark.parametrize(
    "edits", [{"at": 0}, {"at": 1000}, {"reset": 3}, {"uptime": 0}, {"bc": 1}]
)
def test_counter_reset_never_fabricates_broadcast(edits):
    assert "bc" not in deltas(sample(0, 100), dict(sample(15, 55555), **edits))


def test_unreliable_counter_does_not_create_incident():
    state, memory = {}, {}
    for i in range(3):
        monitor.evaluate_port(
            state, i * 15, "edge", port(), memory, sample(i * 15, i * 500000), True
        )
    assert not state["active"]


def test_no_false_room_for_backbone_or_unknown_asset():
    assets = {"MAC:AA": ("pc", "12"), "MAC:BB": ("host", "2")}
    assert "12" in describe(["aa"], assets, False)
    assert "2" in describe(["aa", "bb"], assets, False)
    assert "pc" not in describe(["aa"], assets, True)
    assert "12" not in describe(["ff"], assets, False)


def test_thresholds_for_load_errors_and_drops():
    assert load_signal({"rx": 4_000_000}, 100_000_000, 500_000)[1]
    assert load_signal({"tx32": 12_000_000}, 100_000_000, 0)[1]
    assert load_signal({"rx": 0}, None, 0) is None
    assert [bad for _, bad in faults({"crc": 1, "in_drop": 3})] == [True, True]
    assert [bad for _, bad in faults({"in_err": 0, "out_drop": 0})] == [False, False]


def test_intermittent_errors_are_one_incident():
    state = {}
    for now in range(24):
        signal, bad = next(faults({"in_err": 2 if now in (0, 10) else 0}))
        observe(state, now, "edge", "port", signal, bad)
    assert [e["time"] for e in state["events"]] == [0, 22]


def test_down_at_start_is_not_outage_then_detect_flaps():
    memory = {}
    assert not list(link_signal(memory, 1, 2, False))[0][1]
    for i in range(3):
        list(link_signal(memory, i * 30 + 2, 1, True))
        down, unstable = list(link_signal(memory, i * 30 + 17, 2, True))
        assert down[0].critical
        assert down[1]
    assert unstable[1]
    assert not list(link_signal(memory, 600, 1, True))[1][1]


def test_dedup_escalation_and_missing_observations():
    state = {}
    for now, bad in enumerate([True, True, True, True, False, None, False, False]):
        observe(state, now, "edge", "port", Signal("loss", "detail", now >= 3, 2), bad)
    assert [e["level"] for e in state["events"]] == ["warning", "critical"]
    assert state["active"]
    observe(state, 9, "edge", "port", Signal("loss", ""), False)
    assert state["events"][-1]["level"] == "ok"


def test_reconnect_feed(tmp_path, monkeypatch):
    state = {}
    monkeypatch.setattr(monitor, "STATE", tmp_path / "state.json")
    monkeypatch.setattr(monitor, "FEED", tmp_path / "feed.json")
    for now in range(3):
        observe(state, now, "core", str(now), Signal("loss", ""), True)
    monitor.publish(state, 42)
    data = json.loads(monitor.FEED.read_text("utf-8"))
    assert data["heartbeat"] == 42
    assert unread(data, "") == data["active"]
    assert unread(data, data["events"][0]["id"]) == data["events"][1:]
    assert not unread(data, data["events"][-1]["id"])


def test_fdb_move_maps_physical_names_and_expires_on_healthy_poll():
    state = {}
    stamp = datetime.now(UTC)
    now = int(stamp.timestamp())
    item = dict(
        source="edge",
        last_collect_at=stamp.isoformat(),
        truncated=False,
        coverage={"fdb": {"status": "recent"}},
        unclassified_mac_movements=[],
        evidence=[
            dict(
                ports=["physical:7", "physical:8"],
                mac="aa",
                last_observed_at=stamp.isoformat(),
            )
        ],
    )
    monitor.evaluate_loops(state, now, item, {107: port()})
    assert "Gi1/0/7" in state["events"][0]["port"]
    item["last_collect_at"] = datetime.fromtimestamp(now + 920, UTC).isoformat()
    monitor.evaluate_loops(state, now + 920, item, {107: port()})
    assert state["events"][-1]["level"] == "ok"


def test_missing_snmp_and_partial_poll():
    state = {}
    for now in range(2):
        monitor.evaluate_switch(state, now, "edge", {}, {}, False)
    assert state["events"][0]["kind"] == "Нет опроса SNMP"
    for now in range(3, 6):
        monitor.evaluate_switch(state, now, "edge", {1: sample(now, 0)}, {}, False)
    assert state["events"][-1]["kind"] == "Неполный опрос"


def test_central_loss(monkeypatch):
    async def lost(ip):
        return 2

    monkeypatch.setattr(monitor, "ping", lost)
    monkeypatch.setattr(monitor, "publish", lambda *_: None)
    state = {}
    asyncio.run(monitor.cycle(state, [], {"core": "192.0.2.1"}, {}, {}, {}))
    assert state["events"][0]["level"] == "critical"
    invalid = probes.ping("-V")
    with pytest.raises(ValueError):
        asyncio.run(invalid)
