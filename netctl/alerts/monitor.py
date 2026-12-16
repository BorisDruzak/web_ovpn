"""Fast read-only switch checks, plus independent central-node probes."""

import asyncio
import json
import os
import sqlite3
import time
from datetime import datetime
from pathlib import Path

from netctl.config import DEFAULT_CONFIG, load_config_sources, load_secrets
from .context import snapshot
from .probes import ping, poll
from . import shipping
from .rules import Signal, deltas, faults, link_signal, load_signal, observe, storm

DIRECTORY = Path("/var/lib/network-alerts")
STATE = DIRECTORY / "state.json"
FEED = DIRECTORY / "feed.json"
INTERVAL = 15
SEARCH = os.environ.get("NETWORK_ALERTS_SEARCH", "")
OUTBOX = DIRECTORY / "outbox"
UNKNOWN = "Кабинет не установлен"
MONITOR = "Network Observer"


def save(path, data):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)


def publish(state, now):
    state["heartbeat"] = now
    events = state.setdefault("events", [])
    del events[:-500]
    save(STATE, state)
    save(
        FEED,
        {
            "heartbeat": now,
            "events": events,
            "active": list(state.get("active", {}).values()),
        },
    )


def report(state, now, device, port, signal, bad, context=""):
    event = observe(state, now, device, port, signal, bad, context)
    if event:
        print(json.dumps(event, ensure_ascii=False), flush=True)


def evaluate_port(state, now, device, meta, memory, sample, unreliable):
    label = meta["port"]

    def emit(signal, bad):
        report(state, now, device, label, signal, bad, meta["context"])

    for signal, bad in link_signal(memory, now, sample.get("link"), meta["backbone"]):
        emit(signal, bad)
    rates = deltas(memory.get("sample"), sample)
    memory["sample"] = sample
    if unreliable:
        rates.pop("bc", None)
    memory.update(cycle=now, rates=rates)
    if rates:
        emit(*storm(rates))
        for signal, bad in faults(rates):
            emit(signal, bad)
        load = load_signal(rates, meta["speed"], memory.get("baseline", 0))
        if load:
            signal, high, memory["baseline"] = load
            emit(signal, high)


def evaluate_switch(state, now, device, samples, ports, unreliable):
    missing = Signal("Нет опроса SNMP", "Два неудачных опроса", True, 2)
    report(state, now, device, "", missing, not samples)
    if not samples:
        state.setdefault("coverage", {}).setdefault(device, {"last": 0, "ports": 0})
        return
    required = (
        ("mc", "link", "rx", "tx") if unreliable else ("bc", "mc", "link", "rx", "tx")
    )
    gaps = [
        k
        for k in required
        if not any(k in s or k + "32" in s for s in samples.values())
    ]
    report(
        state,
        now,
        device,
        "",
        Signal("Неполный опрос", ", ".join(gaps), confirm=3),
        bool(gaps),
    )
    history = state.setdefault("ports", {}).setdefault(device, {})
    for index, sample in samples.items():
        meta = ports.get(
            index,
            {
                "port": f"ifIndex {index}",
                "backbone": False,
                "context": UNKNOWN,
                "speed": None,
            },
        )
        memory = history.setdefault(str(index), {})
        evaluate_port(state, now, device, meta, memory, sample, unreliable)
    state.setdefault("coverage", {})[device] = {
        "last": now,
        "ports": len(samples),
        "missing": gaps,
        "unreliable_broadcast": unreliable,
        "crc": sum("crc" in s for s in samples.values()),
        "reset": sum("reset" in s for s in samples.values()),
    }


def evaluate_loops(state, now, item, ports):
    source = item["source"]
    last = item.get("last_collect_at")
    stale = not last or now - int(time_from_iso(last)) > 900
    report(
        state,
        now,
        source,
        "",
        Signal("Нет данных Observer", "Опрос старше 15 минут", True),
        stale,
    )
    if stale:
        return
    known = {m[key]: m for m in ports.values() for key in ("key", "alias")}
    found = set()
    for evidence in item["evidence"] + item["unclassified_mac_movements"]:
        if now - time_from_iso(evidence["last_observed_at"]) > 900:
            continue
        pair = [
            known.get(k, {"port": k, "context": UNKNOWN}) for k in evidence["ports"]
        ]
        label = " ↔ ".join(m["port"] for m in pair)
        found.add(label)
        context = " / ".join(dict.fromkeys(m["context"] for m in pair))
        report(
            state,
            now,
            source,
            label,
            Signal(
                "Перемещение MAC",
                f"{evidence['mac']} вернулся на исходный порт. Возможна петля",
                True,
            ),
            True,
            context,
        )
    fdb = item["coverage"]["fdb"]
    if (
        fdb["status"] == "recent" or fdb.get("reason") == "no_vlan_observations"
    ) and not item["truncated"]:
        for label in state.setdefault("moves", {}).get(source, []):
            if label not in found:
                report(
                    state,
                    now,
                    source,
                    label,
                    Signal("Перемещение MAC", "", clear=1),
                    False,
                )
        state["moves"][source] = sorted(found)
    else:
        previous = state.setdefault("moves", {}).get(source, [])
        state["moves"][source] = sorted(found.union(previous))
    detector = item["coverage"].get("loopback_detection", {})
    if detector.get("status") == "vlan_mode":
        report(
            state,
            now,
            source,
            "",
            Signal(
                "Петля",
                "Loopback Detection VLAN " + str(detector.get("detected_vlans", [])),
                True,
            ),
            bool(detector.get("detected_vlans")),
        )


def time_from_iso(value):
    return datetime.fromisoformat(value).timestamp()


def refresh(state, now, cached):
    try:
        try:
            ports, flags, loops, assets = snapshot()
        except sqlite3.OperationalError:
            time.sleep(0.5)
            ports, flags, loops, assets = snapshot()
        for item in loops:
            evaluate_loops(state, now, item, ports.get(item["source"], {}))
        report(
            state, now, MONITOR, "", Signal("Нет инвентаризации", UNKNOWN), not assets
        )
        report(
            state,
            now,
            MONITOR,
            "",
            Signal("Нет топологии", "Сбой чтения данных", True, clear=1),
            not ports,
        )
        state["topology_time"] = now
        return ports, flags
    except Exception as exc:
        report(
            state,
            now,
            MONITOR,
            "",
            Signal("Нет топологии", type(exc).__name__, True),
            True,
        )
        return cached if now - state.get("topology_time", 0) < 600 else ({}, {})


async def cycle(state, sources, targets, secrets, ports, flags):
    checks = [poll(s, secrets) for s in sources] + [ping(ip) for ip in targets.values()]
    results = await asyncio.gather(*checks)
    now = int(time.time())
    for source, samples in zip(sources, results):
        name = source["name"]
        evaluate_switch(
            state, now, name, samples, ports.get(name, {}), flags.get(name, False)
        )
    for name, loss in zip(targets, results[len(sources) :]):
        state.setdefault("loss", {})[name] = loss
        detail = "Сбой пробы" if loss is None else f"Потеряно {loss} из 4 пакетов"
        report(
            state,
            now,
            name,
            "",
            Signal("Доступность", detail, True, 2 if loss == 1 else 1),
            loss != 0,
        )
    if SEARCH:
        try:
            shipping.enqueue(OUTBOX, state, ports, now)
        except Exception as exc:
            print("OpenSearch staging error", type(exc).__name__, flush=True)
    publish(state, now)


async def main():
    state = json.loads(STATE.read_text()) if STATE.exists() else {}
    targets = json.loads(Path("/etc/network-alerts/targets.json").read_text())
    sources = [
        s
        for s in load_config_sources(DEFAULT_CONFIG)
        if s["enabled"] and s["driver"] == "snmp_switch"
    ]
    if not sources or not targets:
        raise RuntimeError("Missing monitored sources or targets")
    secrets = load_secrets()
    next_refresh = 0
    ports, flags = {}, {}
    sender = asyncio.create_task(shipping.forward(OUTBOX, SEARCH)) if SEARCH else None
    while True:
        if sender and sender.done():
            sender.result()
        started = time.monotonic()
        if started >= next_refresh:
            ports, flags = await asyncio.to_thread(
                refresh, state, int(time.time()), (ports, flags)
            )
            next_refresh = started + 55
        await cycle(state, sources, targets, secrets, ports, flags)
        await asyncio.sleep(max(1, INTERVAL - (time.monotonic() - started)))


if __name__ == "__main__":
    os.umask(0o077)
    asyncio.run(main())
