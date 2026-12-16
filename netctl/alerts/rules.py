"""Evaluate measured intervals. Missing measurements never clear an incident."""

from __future__ import annotations

from dataclasses import dataclass
from uuid import uuid4


@dataclass(frozen=True)
class Signal:
    kind: str
    detail: str
    critical: bool = False
    confirm: int = 1
    clear: int = 3


def _update_existing(active, key, signal, context, level):
    if key not in active or (signal.critical and active[key]["level"] != level):
        return False
    active[key] = dict(
        active[key], context=context or active[key]["context"], detail=signal.detail
    )
    return True


def observe(state, now, device, port, signal, bad, context=""):
    key = f"{device}/{port}/{signal.kind}"
    active = state.setdefault("active", {})
    streaks = state.setdefault("streaks", {})
    if bad is None:
        streaks.pop(key, None)
        return
    if not bad and key not in active:
        streaks.pop(key, None)
        return
    direction = 1 if bad else -1
    count = max(0, direction * streaks.get(key, 0)) + 1
    streaks[key] = count * direction
    if not bad and count >= signal.clear:
        event = dict(active.pop(key), level="ok", detail="Восстановлено")
        streaks.pop(key, None)
    elif bad and count >= signal.confirm:
        level = "critical" if signal.critical else "warning"
        if _update_existing(active, key, signal, context, level):
            return
        event = {
            "device": device,
            "port": port,
            "kind": signal.kind,
            "detail": signal.detail,
            "level": level,
            "context": context,
            "opened": active.get(key, {}).get("opened", now),
        }
        active[key] = event
    else:
        return
    event.update(id=uuid4().hex, time=now)
    state.setdefault("events", []).append(event)
    return event


def deltas(old, new):
    if (
        not old
        or new["uptime"] <= old["uptime"]
        or old.get("reset") != new.get("reset")
    ):
        return {}
    elapsed = new["at"] - old["at"]
    if not 1 <= elapsed <= 900:
        return {}
    return {
        k: (v - old[k]) / elapsed
        for k, v in new.items()
        if k in old and v >= old[k] and k not in ("at", "uptime", "reset", "link")
    }


def storm(rates):
    bc, mc = rates.get("bc"), rates.get("mc")
    total = (bc or 0) + (mc or 0)
    parts = [
        f"{name} {value:.0f}"
        for name, value in (("broadcast", bc), ("multicast", mc))
        if value is not None
    ]
    signal = Signal("Шторм", ", ".join(parts) + " кадр/с. Возможна петля", True)
    if total >= 2000:
        return signal, True
    if bc is None or mc is None or total >= 500:
        return signal, None
    return signal, False


def load_signal(rates, speed, baseline):
    values = [rates[k] * 8 for k in ("rx", "tx", "rx32", "tx32") if k in rates]
    if not values or not speed:
        return None
    bps = max(values)
    ratio = bps / speed
    threshold = max(5_000_000, speed * 0.25, baseline * 5)
    high = ratio >= 0.9 or (baseline > 0 and bps >= threshold)
    detail = f"{bps / 1e6:.1f} Мбит/с ({ratio:.0%}), фон {baseline / 1e6:.1f}"
    return (
        Signal("Рост нагрузки", detail, confirm=2),
        high,
        bps if not baseline else 0.95 * baseline + 0.05 * bps,
    )


def faults(rates):
    for group, keys, threshold in (
        ("Ошибки линии", ("crc", "in_err", "out_err"), 0.05),
        ("Отбросы", ("in_drop", "out_drop"), 1),
    ):
        available = {k: rates[k] for k in keys if k in rates}
        if available:
            detail = ", ".join(f"{k} {v:.2f}/с" for k, v in available.items() if v)
            # Intermittent faults on the same line are one incident until it stays quiet.
            yield Signal(group, detail, clear=12), max(available.values()) >= threshold


def link_signal(memory, now, status, backbone):
    if status not in (1, 2):
        return
    old = memory.get("status")
    if old == 1 and status == 2:
        memory["down"] = True
        memory.setdefault("falls", []).append(now)
    memory["status"] = status
    memory["falls"] = [t for t in memory.get("falls", []) if now - t < 300]
    if status == 1:
        memory["down"] = False
    yield (
        Signal("Обрыв линии", "Линк пропал", backbone, 1 if backbone else 2),
        bool(memory.get("down")),
    )
    yield (
        Signal("Нестабильный линк", "Три и более обрыва за 5 минут"),
        len(memory["falls"]) >= 3,
    )
