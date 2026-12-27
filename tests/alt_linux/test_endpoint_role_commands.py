"""Network-free tests of the shipped Endpoint selection, admission and staging."""
import importlib.util
import io
import json
from pathlib import Path
import tarfile
from types import SimpleNamespace

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]/'deploy/alt-linux'
ROLE = ROOT/'ansible/roles/software_endpoint_agent'


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


kit = load(ROLE/'files/published_kit.py')
server = load(ROOT/'endpoint-publication/publication.py')
target = load(ROLE/'files/target_state.py')
ITEM = dict(version='3.3.10', kit='endpoint-alt-pilot-3.3.10-1', manifest_sha256='1'*64,
            campaign='auto_approved', reason='AUTO_POLICY')


def test_only_published_native_kits_ordered_numerically():
    paths = map(Path, ['endpoint-alt-pilot-3.3.9-1', ITEM['kit'], '.upload-4.0.0', 'latest'])
    assert server.latest(paths) == (Path(ITEM['kit']), '3.3.10')
    assert str(server.request(io.BytesIO(b'GET /downloads/alt/latest.json?ip=192.0.2.1 HTTP/1.0\r\n\r\n'))) == '192.0.2.1'
    post = io.BytesIO(b'POST /downloads/alt/latest.json?ip=192.0.2.1 HTTP/1.0\r\n\r\n')
    with pytest.raises(ValueError):
        server.request(post)


@pytest.mark.parametrize('reason', ['AUTO_POLICY', 'MANUAL_POLICY', 'NO_MATCHING_CAMPAIGN', 'AMBIGUOUS_CAMPAIGN'])
def test_publication_requires_exact_campaign_and_pinned_manifest(monkeypatch, reason):
    monkeypatch.setattr(kit, 'fetch', lambda name: json.dumps(dict(ITEM, reason=reason)))
    if reason == 'AUTO_POLICY':
        assert kit.lookup('192.0.2.1') == ITEM
    else:
        with pytest.raises(SystemExit, match=reason.lower()):
            kit.lookup('192.0.2.1')
    with pytest.raises(SystemExit, match='publication_changed'):
        kit.lookup('192.0.2.1', '2'*64)


@pytest.mark.parametrize('fault', [None, 'extra', 'tampered', 'missing', 'retired'])
def test_exact_release_binding_and_archive_members(tmp_path, monkeypatch, fault):
    core, sensor = ['endpoint-agent'+kind+'-3.3.10-alt6.x86_64' for kind in ('', '-user-sensor')]
    files = {name: b'payload' for name in (core+'.rpm', sensor+'.rpm', kit.PUBLIC_KEY, 'endpoint-agent-setup')}
    sha = kit.digest(b'payload')
    monkeypatch.setattr(kit, 'KEY', sha)
    data = dict(files={name: dict(sha256=sha, size=7) for name in files}, agent_version=ITEM['version'],
                schema_version='endpoint_alt_native_kit_v3', kit_name=ITEM['kit'], publisher_fingerprint=kit.SIGNER,
                agent_source_revision='a'*40, frozen_manifest_sha256='b'*64)
    files['native-kit-manifest.json'] = json.dumps(data).encode()
    item = dict(ITEM, manifest_sha256=kit.digest(files['native-kit-manifest.json']))
    row = SimpleNamespace(core_nevra=core, user_sensor_nevra=sensor, core_rpm_sha256=sha, user_sensor_rpm_sha256=sha,
                          version=item['version'], manifest_sha256=item['manifest_sha256'], source_revision='a'*40,
                          frozen_manifest_sha256='b'*64, signer_fingerprint=kit.SIGNER,
                          retired_at=True if fault == 'retired' else None)
    assert server.matches(row, item, data) == (fault != 'retired')
    if fault == 'retired':
        return
    if fault == 'extra':
        files['../unsafe'] = b'unsafe'
    if fault == 'tampered':
        files['endpoint-agent-setup'] = b'tamper'
    if fault == 'missing':
        files.pop(core+'.rpm')
    path = tmp_path/'kit.tar.gz'
    with tarfile.open(path, 'w:gz') as archive:
        for name, payload in files.items():
            entry = tarfile.TarInfo(ITEM['kit']+'/'+name)
            entry.size = len(payload)
            archive.addfile(entry, io.BytesIO(payload))
    if fault:
        with pytest.raises(ValueError):
            kit.unpack(path, tmp_path, item, data)
    else:
        assert kit.unpack(path, tmp_path, item, data)['evr'] == '3.3.10-alt6'


def test_existing_installation_never_reinitialized(monkeypatch):
    monkeypatch.setattr(target.subprocess, 'run', lambda *args, **kw: SimpleNamespace(returncode=0))
    with pytest.raises(ValueError):
        target.check('clean')
    tasks = yaml.safe_load((ROLE/'tasks/main.yml').read_text())[1]
    assert len(tasks['always']) == 2
    commands = [task['ansible.builtin.command']['argv'] for task in tasks['block'] if 'ansible.builtin.command' in task]
    assert commands[-1][:2] == ['./endpoint-agent-setup', 'install']
    assert '--expected' in commands[-2]
