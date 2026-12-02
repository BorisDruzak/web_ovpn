"""Read-only kernel route checks shared by the web panel and Helpdesk route service."""
from __future__ import annotations

import ipaddress
import json
import os
import subprocess

IP_ROUTE_PATH = "/usr/sbin/ip"
ROUTE_FIELDS = ("dst", "gateway", "dev", "prefsrc", "src", "table", "type", "metric")


def lookup_linux_route(
    destination: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    source: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None,
    interface: str | None = None,
    tcp_port: int | None = None,
) -> dict:
    address = str(destination)
    if "%" in address:
        return {"status": "unavailable", "result": {}}
    argv = [IP_ROUTE_PATH, "-j", f"-{destination.version}", "route", "get", address]
    if source is not None:
        argv.extend(("from", str(source)))
    if interface is not None:
        argv.extend(("oif", interface))
    if tcp_port is not None:
        argv.extend(("ipproto", "tcp", "dport", str(tcp_port)))
    try:
        completed = subprocess.run(
            argv,
            capture_output=True, text=True, timeout=5, check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired):
        return {"status": "unavailable", "result": {}}
    if completed.returncode:
        error = completed.stderr.lower()
        absent = "network is unreachable" in error or "no route to host" in error
        return {"status": "no_route" if absent else "failed", "result": {}}
    try:
        rows = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return {"status": "failed", "result": {}}
    if not isinstance(rows, list) or not rows or not isinstance(rows[0], dict):
        return {"status": "failed", "result": {}}
    route = {key: rows[0][key] for key in ROUTE_FIELDS if key in rows[0]}
    return {"status": "route_found", "result": route}
