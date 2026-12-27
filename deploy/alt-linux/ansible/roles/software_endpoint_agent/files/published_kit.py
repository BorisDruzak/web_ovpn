"""Only the controller downloads Endpoint publications. No tokens or approval calls."""
import argparse
import hashlib
import http.client
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import tarfile
import tempfile

CA = '/etc/alt-deploy-endpoint/ca.crt'
KEY = '12175df39caa5a67336aeb002b5c71d3a9d3047961f5ad90cf959650044b456c'
SIGNER = 'BC24B8EE43DBB05A748E11A4343B5DA748370631'
PUBLIC_KEY = 'endpoint-rpm-release.asc'
LIMIT = 384 * 1024 * 1024


def fetch(name, limit=65536):
    context = ssl.create_default_context(cafile=CA)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    connection = http.client.HTTPSConnection('endpoint.sosnadmin.local', timeout=60, context=context)
    try:
        connection.request('GET', '/downloads/alt/'+name)
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError('publication unavailable')
        data = response.read(limit+1)
        if not 0 < len(data) <= limit:
            raise ValueError('publication size')
        return data
    finally:
        connection.close()


def lookup(address, expected=None):
    value = json.loads(fetch('latest.json?ip='+str(IPv4Address(address))))
    version = value['version']
    if (not re.fullmatch(r'\d{1,5}\.\d{1,5}\.\d{1,5}', version, re.ASCII)
            or not re.fullmatch('endpoint-alt-pilot-'+re.escape(version)+'-[1-9][0-9]{0,4}', value['kit'])
            or not re.fullmatch('[0-9a-f]{64}', value['manifest_sha256'])):
        raise ValueError('publication identity')
    if expected and expected != value['manifest_sha256']:
        raise SystemExit('endpoint_publication_changed')
    if (value['campaign'], value['reason']) != ('auto_approved', 'AUTO_POLICY'):
        if value['reason'] in ('NO_MATCHING_CAMPAIGN', 'AMBIGUOUS_CAMPAIGN', 'MANUAL_POLICY'):
            raise SystemExit('endpoint_'+value['reason'].lower())
        raise SystemExit('endpoint_campaign_unavailable')
    return value


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verify(home, path):
    result = subprocess.run(['/bin/gpg', '--no-options', '--homedir', str(home), '--batch',
                             '--status-fd', '1', '--verify', str(path)+'.sig', str(path)],
                            capture_output=True, check=True, timeout=90)
    valid = [line.split() for line in result.stdout.decode().splitlines() if line.startswith('[GNUPG:] VALIDSIG ')]
    if len(valid) != 1 or valid[0][2] != SIGNER or valid[0][9] not in ('8', '9', '10'):
        raise ValueError('unexpected signer')


def unpack(archive, target, item, manifest):
    kit = item['kit']
    version = item['version']
    files = manifest['files']
    if (manifest['schema_version'] != 'endpoint_alt_native_kit_v3' or manifest['kit_name'] != kit
            or manifest['agent_version'] != version or manifest['publisher_fingerprint'] != SIGNER
            or files[PUBLIC_KEY]['sha256'] != KEY or len(files) != 4):
        raise ValueError('manifest identity')
    result = {}
    for kind, prefix in [('core', 'endpoint-agent-'), ('sensor', 'endpoint-agent-user-sensor-')]:
        pattern = re.escape(prefix+version)+r'-alt[0-9]+\.x86_64\.rpm'
        result[kind], = [name for name in files if re.fullmatch(pattern, name)]
    if result['core'].removeprefix('endpoint-agent-') != result['sensor'].removeprefix('endpoint-agent-user-sensor-'):
        raise ValueError('different releases')
    result['evr'] = result['core'].removeprefix('endpoint-agent-').removesuffix('.x86_64.rpm')
    pending = {PUBLIC_KEY, 'endpoint-agent-setup', result['core'], result['sensor'], 'native-kit-manifest.json'}
    with tarfile.open(archive, 'r|gz') as stream:
        for member in stream:
            name = member.name.removeprefix(kit+'/')
            if (not member.isfile() or name not in pending or member.name != kit+'/'+name
                    or not 0 < member.size <= LIMIT):
                raise ValueError('unexpected archive member')
            pending.remove(name)
            content = stream.extractfile(member).read()
            if name == 'native-kit-manifest.json':
                if digest(content) != item['manifest_sha256']:
                    raise ValueError('inconsistent inner manifest')
            elif files[name] != {'size': len(content), 'sha256': digest(content)}:
                raise ValueError('payload mismatch')
            with (target/name).open('xb') as output:
                output.write(content)
    if pending:
        raise ValueError('incomplete kit')
    return result


def prepare(item, target):
    kit = item['kit']
    with tempfile.TemporaryDirectory() as work:
        home = Path(work)
        key = fetch(kit+'/'+PUBLIC_KEY)
        if digest(key) != KEY:
            raise ValueError('release key changed')
        subprocess.run(['/bin/gpg', '--no-options', '--homedir', work, '--batch', '--import'],
                       input=key, capture_output=True, check=True, timeout=15)
        for suffix, limit in [('.manifest.json', 65536), ('.tar.gz', LIMIT)]:
            name = kit+suffix
            path = home/name
            path.write_bytes(fetch(kit+'/'+name, limit))
            (home/(name+'.sig')).write_bytes(fetch(kit+'/'+name+'.sig'))
            verify(home, path)
        raw = (home/(kit+'.manifest.json')).read_bytes()
        if digest(raw) != item['manifest_sha256']:
            raise ValueError('manifest changed')
        return unpack(home/(kit+'.tar.gz'), target, item, json.loads(raw))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('ip')
    parser.add_argument('--expected')
    parser.add_argument('--prepare', type=Path)
    args = parser.parse_args()
    item = lookup(args.ip, args.expected)
    if args.prepare:
        info = args.prepare.lstat()
        if (not args.expected or not args.prepare.is_dir() or args.prepare.is_symlink()
                or info.st_uid != os.getuid() or info.st_mode & 0o077 or any(args.prepare.iterdir())):
            raise ValueError('unsafe staging')
        item.update(prepare(item, args.prepare))
    print(json.dumps(item))


if __name__ == '__main__':
    try:
        main()
    except Exception:
        raise SystemExit('endpoint_publication_unverified') from None
