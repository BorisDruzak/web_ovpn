"""Bounded two-worker status feed. Run standalone on either side of forced SSH."""
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path


WORKERS = {"ao-os-brief": "brief", "ao-os-consume": "consumer"}
RECEIPT = Path("/var/lib/ui-worker-health/latest.json")
HEALTH = Path("/var/lib/ao-os-health/active.json")
ALLOWED = ("active", "inactive", "failed", "unknown")
LIMIT = 512


def collect(now, path=HEALTH):
    with path.open("rb") as stream:
        checked = int(os.fstat(stream.fileno()).st_mtime)
        faults = json.load(stream)
    if not isinstance(faults, dict) or not 0 <= now - checked <= 150:
        raise ValueError("invalid health snapshot")
    data = {"checked": checked}
    for unit, name in WORKERS.items():
        state = subprocess.check_output(
            ["/usr/bin/systemctl", "show", "-p", "ActiveState", "--value", unit + ".service"],
            text=True, timeout=3,
        ).strip()
        delayed = "MonitorDeliveryDelayed/" + name in faults
        if "MonitorReadFailed/opensearch" in faults:
            delayed = None
        data[name] = [state if state in ALLOWED else "unknown", delayed]
    return data


def decode(raw, now):
    if len(raw) > LIMIT:
        raise ValueError("oversized health report")
    data = json.loads(raw)
    if not isinstance(data, dict) or data.keys() != {"checked", *WORKERS.values()}:
        raise ValueError("invalid health report")
    stamp = data["checked"]
    if type(stamp) is not int or not 0 <= now - stamp <= 300:
        raise ValueError("expired health report")
    for key in WORKERS.values():
        pair = data[key]
        if not isinstance(pair, list) or len(pair) != 2 or pair[0] not in ALLOWED:
            raise ValueError("invalid worker state")
        if pair[1] is not None and type(pair[1]) is not bool:
            raise ValueError("invalid queue state")
    return data


def receive(raw, now, path=RECEIPT):
    import fcntl

    data = decode(raw, now)
    with (path.parent / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if path.exists() and json.loads(path.read_bytes())["checked"] >= data["checked"]:
            return
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
            tmp.write(json.dumps(data).encode("ascii"))
            os.fchmod(tmp.fileno(), 0o640)
        os.replace(tmp.name, path)


def main(args):
    signal.alarm(20)
    if args == ["receive"]:
        receive(sys.stdin.buffer.read(LIMIT + 1), int(time.time()))
    elif args == ["send"]:
        report = collect(int(time.time()))
        subprocess.run(["/usr/bin/ssh", "-F", "/etc/ui-worker-health/config", "ui-worker-health"],
                       input=json.dumps(report).encode("ascii"), check=True, timeout=10)
    else:
        raise ValueError("expected send or receive")


if __name__ == "__main__":
    main(sys.argv[1:])
