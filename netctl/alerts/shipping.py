"""Forward read-only observations to time-partitioned OpenSearch indices."""

import asyncio
import base64
import gzip
import http.client
import json
import os
import re
import ssl
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

ZONE = timezone(timedelta(hours=5))
MAX_BYTES = 32 * 1024 * 1024
MAX_BATCHES = 8
TIMESTAMP = "@timestamp"
COUNTERS = (
    "bc",
    "mc",
    "rx",
    "tx",
    "rx32",
    "tx32",
    "in_err",
    "out_err",
    "in_drop",
    "out_drop",
    "crc",
)


def stamp(seconds):
    return datetime.fromtimestamp(seconds, ZONE).isoformat(timespec="milliseconds")


def rooms(context):
    result = set()
    for segment in context.split(" / "):
        location = segment.partition(" · ")[0].removeprefix(
            "Кабинет по инвентаризации: "
        )
        for value in location.split(","):
            if re.fullmatch(
                r"\d{1,5}[а-яА-Яa-zA-Z]?(?:[-/]\d{1,4})?", value.strip(), re.ASCII
            ):
                result.add(value.strip())
    return sorted(result)


def event_doc(event, kind, now):
    return {
        TIMESTAMP: stamp(event["time"] if kind == "event" else now),
        "type": kind,
        "event_id": event["id"],
        "opened": stamp(event["opened"]),
        "device": event["device"],
        "port": event["port"],
        "level": event["level"],
        "kind": event["kind"],
        "detail": event["detail"],
        "rooms": rooms(event["context"]),
        "context": event["context"][:700],
    }


def port_doc(device, index, memory, meta, unreliable):
    row = memory["sample"]
    rates = memory.get("rates", {})
    doc = {
        TIMESTAMP: stamp(row["at"]),
        "type": "port",
        "device": device,
        "if_index": int(index),
        "port": meta.get("port", f"ifIndex {index}"),
        "rooms": rooms(meta.get("context", "")),
        "speed_bps": meta.get("speed"),
        "baseline_bps": memory.get("baseline"),
        "broadcast_reliable": not unreliable,
        "link": row.get("link"),
        "uptime": row["uptime"],
        "reset": row.get("reset"),
        "falls": len(memory.get("falls", [])),
    }
    for key in COUNTERS:
        if key in row:
            doc[key] = row[key]
        if key in rates:
            doc[key + "_rate"] = round(rates[key], 4)
    return doc


def records(state, ports, now):
    for device, coverage in state["coverage"].items():
        fresh = coverage["last"] == now
        yield (
            "switch-" + device,
            {
                TIMESTAMP: stamp(now),
                "type": "switch",
                "device": device,
                "last_ok": stamp(coverage["last"]),
                "ok": fresh,
                **{k: v for k, v in coverage.items() if k != "last"},
            },
        )
        if fresh:
            for index, mem in state["ports"][device].items():
                if mem.get("cycle") == now:
                    yield (
                        f"port-{device}-{index}",
                        port_doc(
                            device,
                            index,
                            mem,
                            ports.get(device, {}).get(int(index), {}),
                            coverage["unreliable_broadcast"],
                        ),
                    )
    for target, loss in state["loss"].items():
        yield (
            "ping-" + target,
            {
                TIMESTAMP: stamp(now),
                "type": "ping",
                "device": target,
                "lost": loss,
                "sent": 4 if loss is not None else None,
                "ok": loss == 0,
            },
        )
    for event in state["active"].values():
        yield "active-" + event["id"], event_doc(event, "active", now)
    yield (
        "heartbeat",
        {
            TIMESTAMP: stamp(now),
            "type": "heartbeat",
            "active_count": len(state["active"]),
            "queued_loss": state.get("queue_drops", 0),
            "switches": len(state["coverage"]),
        },
    )


def bulk_line(key, doc):
    date = doc[TIMESTAMP][:10].replace("-", ".")
    group = "metrics" if doc["type"] in ("port", "ping", "switch") else "events"
    action = {"index": {"_index": f"logs-netwatch-{group}-{date}", "_id": key}}
    return (
        json.dumps(action)
        + "\n"
        + json.dumps(doc, ensure_ascii=False, allow_nan=False)
        + "\n"
    )


def stage(folder, name, payload):
    tmp = folder / (name + ".tmp")
    tmp.write_bytes(gzip.compress(payload.encode(), compresslevel=2))
    tmp.replace(folder / (name + ".gz"))


def enqueue(folder, state, ports, now):
    folder.mkdir(mode=0o700, exist_ok=True)
    events = state.get("events", [])
    ids = [e["id"] for e in events]
    cursor = state.get("queued_id")
    pending = events[ids.index(cursor) + 1 :] if cursor in ids else events
    if pending:
        stage(
            folder,
            f"events-{now}",
            "".join(bulk_line(e["id"], event_doc(e, "event", now)) for e in pending),
        )
        state["queued_id"] = ids[-1]
    batch = []
    for key, doc in records(state, ports, now):
        doc["cycle"] = now
        batch.append(bulk_line(f"{now}-{key}", doc))
    stage(folder, f"frame-{now}", "".join(batch))
    trim(folder, state)


def trim(folder, state):
    files = sorted(
        folder.glob("*.gz"), key=lambda f: (f.name.startswith("events-"), f.name)
    )
    sizes = {}
    for path in files:
        try:
            sizes[path] = path.stat().st_size
        except FileNotFoundError:
            continue  # The worker already delivered this batch.
    size = sum(sizes.values())
    for path, amount in sizes.items():
        if size <= MAX_BYTES:
            break
        path.unlink(missing_ok=True)
        size -= amount
        state["queue_drops"] = state.get("queue_drops", 0) + 1
        print("OpenSearch queue full, dropped", path.name, flush=True)


def send(path, host):
    cred = Path(os.environ["CREDENTIALS_DIRECTORY"])
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(cafile=str(cred / "search-ca"))
    auth = base64.b64encode(
        b"observer611:" + (cred / "search-password").read_bytes().strip()
    ).decode()
    conn = http.client.HTTPSConnection(host.hostname, host.port, context=ctx, timeout=6)
    try:
        body = gzip.decompress(path.read_bytes())
        conn.request(
            "POST",
            "/_bulk",
            body,
            {"Authorization": "Basic " + auth, "Content-Type": "application/x-ndjson"},
        )
        response = conn.getresponse()
        data = json.loads(response.read(2_000_000))
        if response.status != 200 or data.get("errors") is not False:
            raise ValueError("bulk failed")
        if len(data["items"]) * 2 != body.count(b"\n"):
            raise ValueError("partial response")
    finally:
        conn.close()


def flush(folder, host):
    files = sorted(folder.glob("*.gz"))
    if not files:
        return
    for path in dict.fromkeys([files[-1], *files[: MAX_BATCHES - 1]]):
        send(path, host)
        path.unlink(missing_ok=True)


async def forward(folder, url):
    host = urlsplit(url)
    if (
        host.scheme != "https"
        or not host.hostname
        or host.username is not None
        or host.path
        or host.query
        or host.fragment
    ):
        raise ValueError("OpenSearch requires HTTPS origin")
    while True:
        try:
            await asyncio.to_thread(flush, folder, host)
            await asyncio.sleep(2)
        except Exception as exc:
            print("OpenSearch retry", type(exc).__name__, int(time.time()), flush=True)
            await asyncio.sleep(10)
