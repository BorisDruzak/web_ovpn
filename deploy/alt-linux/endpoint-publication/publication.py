"""Read-only publication metadata for the ALT controller on the Endpoint server."""
import asyncio
from datetime import datetime, timezone
import hashlib
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import re
import stat
import sys

PUBLIC = Path('/srv/endpoint-platform-distribution/alt')
KIT = re.compile(r'endpoint-alt-pilot-(\d{1,5}\.\d{1,5}\.\d{1,5})-([1-9]\d{0,4})', re.ASCII)
REQUEST = re.compile(rb'GET /downloads/alt/latest\.json\?ip=([0-9.]{7,15}) HTTP/1\.[01]\r\n')


def latest(paths):
    releases = []
    for path in paths:
        match = KIT.fullmatch(path.name)
        if match:
            version, build = match.groups()
            releases.append((tuple(map(int, version.split('.'))), int(build), path, version))
    _, _, path, version = max(releases)
    return path, version


def protected(path, directory=False):
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or not info.st_size:
        raise ValueError('unsafe publication')


def publication():
    protected(PUBLIC, True)
    folder, version = latest(PUBLIC.iterdir())
    protected(folder, True)
    for suffix in ('.manifest.json', '.manifest.json.sig', '.tar.gz', '.tar.gz.sig'):
        protected(folder/(folder.name+suffix))
    protected(folder/'endpoint-rpm-release.asc')
    manifest = folder/(folder.name+'.manifest.json')
    if manifest.stat().st_size > 65536:
        raise ValueError('manifest size')
    raw = manifest.read_bytes()
    return {'kit': folder.name, 'version': version, 'manifest_sha256': hashlib.sha256(raw).hexdigest()}, json.loads(raw)


def matches(row, item, data):
    if row is None or row.retired_at is not None:
        return False
    return (data['schema_version'] == 'endpoint_alt_native_kit_v3'
            and item['version'] == data['agent_version'] == row.version
            and item['kit'] == data['kit_name']
            and data['agent_source_revision'] == row.source_revision
            and data['frozen_manifest_sha256'] == row.frozen_manifest_sha256
            and data['publisher_fingerprint'] == row.signer_fingerprint
            and row.manifest_sha256 in (None, item['manifest_sha256'])
            and data['files'][row.core_nevra+'.rpm']['sha256'] == row.core_rpm_sha256
            and data['files'][row.user_sensor_nevra+'.rpm']['sha256'] == row.user_sensor_rpm_sha256)


async def select_for(address):
    from sqlalchemy import select, text
    from endpoint_server.db.session import create_session_provider
    from endpoint_server.db.models import EnrollmentCampaign
    from endpoint_server.installation_lifecycle.linux_sources import LinuxNativeRelease
    from endpoint_server.enrollment.linux_requests import select_linux_campaign
    item, data = publication()
    provider = create_session_provider(os.environ['DATABASE_URL'])
    try:
        async with provider() as session:
            await session.execute(text('SET TRANSACTION READ ONLY'))
            row = await session.scalar(select(LinuxNativeRelease).where(LinuxNativeRelease.version == item['version']))
            if not matches(row, item, data):
                raise ValueError('unapproved publication')
            campaigns = await session.scalars(select(EnrollmentCampaign).where(EnrollmentCampaign.target_platform == 'linux'))
            decision = select_linux_campaign(campaigns, source_id=row.id, source_address=address, now=datetime.now(timezone.utc))
            return dict(item, campaign=decision.status, reason=decision.reason)
    finally:
        await provider.close()


def request(stream):
    match = REQUEST.fullmatch(stream.readline(256))
    if not match:
        raise ValueError('unsupported request')
    for _ in range(16):
        if stream.readline(1024) == b'\r\n':
            return IPv4Address(match[1].decode('ascii'))
    raise ValueError('header limit')


def main():
    sys.path.insert(0, '/opt/endpoint-platform/current')
    try:
        result = asyncio.run(select_for(request(sys.stdin.buffer)))
        code = '200 OK'
    except Exception:
        code, result = '503 Service Unavailable', {'error': 'publication_unavailable'}
    body = json.dumps(result, separators=(',', ':'))
    sys.stdout.write(f'HTTP/1.1 {code}\r\nConnection: close\r\nContent-Type: application/json\r\n'
                     f'Cache-Control: no-store\r\nContent-Length: {len(body)}\r\n\r\n{body}')


if __name__ == '__main__':
    main()
