"""Read local extension hints through AMI TLS without requesting call details."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO


class AmiError(RuntimeError):
    """Only fixed diagnostic codes should leave the collector."""


def _read_frame(stream: BinaryIO) -> dict[str, str]:
    fields = {}
    for _ in range(128):
        line = stream.readline(8193)
        if not line or len(line) > 8192:
            raise AmiError("invalid_frame")
        if line == b"\r\n":
            return fields
        key, sep, value = line.partition(b":")
        if sep:
            fields[key.decode("ascii", "replace").lower()] = value.strip().decode("utf-8", "replace")
    raise AmiError("frame_limit")


STATES = {"0": "idle", "1": "in_use", "2": "busy", "4": "unavailable", "8": "ringing",
          "9": "in_use_ringing", "16": "hold", "17": "in_use_hold"}


def _record_extension(frame: dict[str, str], states: dict[str, str]) -> None:
    number = frame.get("exten", "")
    if frame.get("context") != "ext-local" or not re.fullmatch(r"\d{2,10}", number, re.ASCII):
        return
    if frame.get("hint", "").partition("&")[0] != f"PJSIP/{number}":
        return
    if number in states:
        raise AmiError("duplicate_extension")
    states[number] = STATES.get(frame.get("status", ""), "unknown")


def _list_states(stream: BinaryIO, deadline: float) -> dict[str, str]:
    states: dict[str, str] = {}
    seen = 0
    for _ in range(4096):
        if time.monotonic() > deadline:
            raise AmiError("read_timeout")
        frame = _read_frame(stream)
        if frame.get("actionid") != "inventory":
            continue
        if frame.get("response") == "Error":
            raise AmiError("query_rejected")
        if frame.get("event") == "ExtensionStateListComplete":
            if not states or frame.get("listitems") != str(seen):
                raise AmiError("incomplete_inventory")
            return states
        if frame.get("event") == "ExtensionStatus":
            seen += 1
            _record_extension(frame, states)
    raise AmiError("inventory_limit")


def _session(stream: BinaryIO, username: str, secret: str) -> dict:
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,48}", username) or not re.fullmatch(r"[!-~]{12,128}", secret):
        raise AmiError("invalid_credentials_format")
    if not stream.readline(128).startswith(b"Asterisk Call Manager/"):
        raise AmiError("unexpected_service")
    stream.write((f"Action: Login\r\nUsername: {username}\r\nSecret: {secret}\r\n"
                  "Events: off\r\n\r\n").encode("ascii"))
    stream.flush()
    if _read_frame(stream).get("response") != "Success":
        raise AmiError("authentication_rejected")
    try:
        stream.write(b"Action: ExtensionStateList\r\nActionID: inventory\r\n\r\n")
        stream.flush()
        return _list_states(stream, time.monotonic() + 8)
    finally:
        stream.write(b"Action: Logoff\r\n\r\n")
        stream.flush()


def collect(*, address: str, source: str, server_name: str, ca_file: str, username: str,
            secret: str, port: int = 5039) -> dict:
    """Require a valid, trusted server certificate before sending a login."""
    host = str(ipaddress.IPv4Address(address))
    local = str(ipaddress.IPv4Address(source))
    context = ssl.create_default_context(cafile=ca_file)
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    with socket.create_connection((host, port), timeout=5, source_address=(local, 0)) as tcp:
        with context.wrap_socket(tcp, server_hostname=server_name) as tls:
            with tls.makefile("rwb") as stream:
                states = _session(stream, username, secret)
    return {"observedAt": datetime.now(timezone.utc).isoformat(), "states": states}


def health_report(data: dict, address: str, loopback: str) -> dict:
    """Summarize extension hints, excluding the local loopback and all identifiers."""
    counts = [state for number, state in data["states"].items() if number != loopback]
    unavailable = counts.count("unavailable")
    unknown = counts.count("unknown")
    return {"observedAt": data["observedAt"], "address": address, "total": len(counts),
            "available": len(counts) - unavailable - unknown, "unknown": unknown}


def publish_health(report: dict) -> None:
    folder = Path(os.environ["RUNTIME_DIRECTORY"])
    pending = folder / "health.tmp"
    pending.write_text(json.dumps(report), encoding="ascii")
    pending.replace(folder / "health.json")


def main(*, health: bool = False) -> int:
    """Run once with systemd credentials. Never forward a raw exception or AMI response."""
    try:
        folder = Path(os.environ["CREDENTIALS_DIRECTORY"])
        config = json.loads((folder / "ami.json").read_text(encoding="utf-8"))
        data = collect(address=config["address"], source=config["source"],
                       server_name=config["server_name"], username=config["username"],
                       ca_file=str(folder / "ami.crt"), secret=(folder / "ami.secret").read_text("ascii"))
        if health:
            publish_health(health_report(data, config["address"], os.environ.get("AMI_LOOPBACK", "")))
            return 0
    except (AmiError, OSError, ValueError, KeyError, TypeError):
        return 1
    print(json.dumps(data))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(health=sys.argv[1:] == ["--health"]))
