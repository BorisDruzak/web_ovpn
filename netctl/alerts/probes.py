"""Bounded read-only probes using the observer's existing SNMP transport."""

import asyncio
import ipaddress
import re
import time

from netctl.snmp import oids
from netctl.snmp.transport import SnmpTransport

# IF-MIB ifHCInMulticastPkts and EtherLike-MIB dot3StatsFCSErrors.
COLUMNS = {
    "bc": oids.IF_HC_IN_BROADCAST_PACKETS,
    "mc": oids.numeric_oid("1.3.6.1.2.1.31.1.1.1.8"),
    "link": oids.IF_OPER_STATUS,
    "rx": oids.IF_HC_IN_OCTETS,
    "tx": oids.IF_HC_OUT_OCTETS,
    "in_err": oids.IF_IN_ERRORS,
    "out_err": oids.IF_OUT_ERRORS,
    "in_drop": oids.IF_IN_DISCARDS,
    "out_drop": oids.IF_OUT_DISCARDS,
    "crc": oids.numeric_oid("1.3.6.1.2.1.10.7.2.1.3"),
}


def add_column(samples, field, result, at, uptime):
    for item in result.rows:
        if isinstance(item.value, int) and item.value >= 0:
            sample = samples.setdefault(item.oid[-1], {"at": at, "uptime": uptime})
            sample[field] = item.value


async def counters(source, secrets):
    options = dict(source["driver_options"], timeout_seconds=1, retries=0)
    config = dict(source, driver_options=options)
    samples = {}
    async with SnmpTransport.from_source(config, secrets=secrets) as snmp:
        up = await snmp.get(oids.SYS_UPTIME)
        if not up.rows:
            return {}
        at = time.time()
        for field, column in COLUMNS.items():
            result = await snmp.walk(column)
            if not result.rows and field in ("rx", "tx"):
                result = await snmp.walk(
                    oids.IF_OUT_OCTETS if field == "tx" else oids.IF_IN_OCTETS
                )
                field += "32"
            add_column(samples, field, result, at, up.rows[0].value)
        if samples:
            reset = await snmp.get_instances(
                oids.IF_COUNTER_DISCONTINUITY_TIME, tuple(sorted(samples))
            )
            for row in reset.rows:
                samples[row.oid[-1]]["reset"] = row.value
    return samples


async def poll(source, secrets):
    try:
        return await asyncio.wait_for(counters(source, secrets), timeout=13)
    except Exception as exc:
        print("SNMP", source["name"], type(exc).__name__, flush=True)
        return {}


async def ping(address):
    ip = str(ipaddress.IPv4Address(address))
    proc = await asyncio.create_subprocess_exec(
        "/usr/bin/ping",
        "-nq",
        "-c",
        "4",
        "-i",
        "0.4",
        "-w",
        "4",
        ip,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
        env={"LC_ALL": "C"},
    )
    raw, _ = await proc.communicate()
    match = re.search(rb"4 packets transmitted, (\d+) received", raw)
    return 4 - int(match[1]) if match else None
