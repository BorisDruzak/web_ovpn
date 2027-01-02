"""Publish one OpenSSL ledger entry or receive its bounded status over forced SSH."""

import hashlib
import json
import os
import re
import signal
import ssl
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

RECEIPT = Path("/var/lib/ucm-ca-report/status.json")
SERIAL = r"[0-9A-F]{1,40}"
LIMIT = 1024


def ledger_entry(directory: Path, serial: str, now: datetime) -> dict:
    if not re.fullmatch(SERIAL, serial):
        raise ValueError("invalid serial")
    with (directory / "index.txt").open(encoding="utf-8") as index:
        rows = [line.rstrip("\n").split("\t") for line in index]
    row, = [fields for fields in rows if len(fields) == 6 and fields[3] == serial]
    status, expiry = row[:2]
    if status not in {"V", "R", "E"} or not re.fullmatch(r"\d{12}Z", expiry, re.ASCII):
        raise ValueError("invalid ledger entry")
    expires = datetime.strptime(expiry, "%y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)
    pem = (directory / "newcerts" / (serial + ".pem")).read_text(encoding="ascii")
    der = ssl.PEM_cert_to_DER_cert(pem)
    return {"serial": serial, "sha256": hashlib.sha256(der).hexdigest(), "status": status,
            "observedAt": now.isoformat(), "expiresAt": expires.isoformat()}


def receive(data: bytes, serial: str, now: datetime, path: Path) -> None:
    if len(data) > LIMIT:
        raise ValueError("oversized report")
    report = json.loads(data)
    if set(report) != {"serial", "sha256", "status", "expiresAt", "observedAt"}:
        raise ValueError("unexpected fields")
    if report["serial"] != serial or not re.fullmatch(SERIAL, serial):
        raise ValueError("unexpected serial")
    if report["status"] not in {"V", "R", "E"} or not re.fullmatch("[a-f0-9]{64}", report["sha256"]):
        raise ValueError("invalid status")
    if datetime.fromisoformat(report["expiresAt"]).tzinfo is None:
        raise ValueError("expiry must include offset")
    age = (now - datetime.fromisoformat(report["observedAt"])).total_seconds()
    if not -15 <= age <= 120:
        raise ValueError("outdated report")
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as tmp:
        json.dump(report, tmp)
    try:
        os.chmod(tmp.name, 0o640)
        os.replace(tmp.name, path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def main(args: list[str]) -> int:
    try:
        action, serial = args
        now = datetime.now(timezone.utc)
        if action == "publish":
            print(json.dumps(ledger_entry(Path("/root/sosnadmin-ca"), serial, now)))
        elif action == "receive" and not os.getenv("SSH_ORIGINAL_COMMAND"):
            signal.alarm(10)
            receive(sys.stdin.buffer.read(LIMIT + 1), serial, now, RECEIPT)
        else:
            return 2
    except (OSError, ValueError, TypeError, RecursionError, OverflowError):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
