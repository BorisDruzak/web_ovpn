"""Regression gates for two consecutive installations and immutable failure evidence."""
import copy
from pathlib import Path
from types import SimpleNamespace

import pytest

from alt_deploy.errors import ControlError
from alt_deploy.setup_events import event_task_id
from alt_deploy.setup_runtime import SetupRuntime
from alt_deploy.setup_worker import SetupWorker
from alt_deploy.locks import assert_owned, exclusive_lock
from alt_deploy_backup import setup_partial_observation as history
from alt_deploy_backup.bundle_management import BundleManager
from alt_deploy_backup.repository import BackupRepository
from test_component_catalog import project
from test_full_workflow_binding import full_setup
from test_setup_phases import phase_job
from test_component_setup import component_service
from test_setup_prejoin_compatibility import prejoin
from test_setup_service import UUID, OU

ROOT = Path(__file__).resolve().parents[2] / 'deploy/alt-linux/ansible'


def test_checkpoint_catalog_is_unique_and_tracks_published_roles():
    seen = set()
    for legacy, _, _, path, label in history._checkpoints():
        labels = [line.strip() for line in (ROOT / path).read_text().splitlines()]
        if legacy == 'a02001b53aede56b':
            # The first callback belongs to Ansible's implicit task, which
            # inherits the play's file position but has its own static name.
            assert 'gather_facts: true' in labels
            assert label == 'Gathering Facts'
        else:
            assert labels.count('- name: ' + label) == 1
        assert legacy not in seen
        seen.add(legacy)
        task = SimpleNamespace(name=label, get_path=lambda: '/home/altserver/ansible/' + path + ':12')
        previous = event_task_id(task, True)
        task.get_path = lambda: '/home/altserver/ansible/' + path + ':123'
        assert previous == event_task_id(task, True)
        task.name += ' changed'
        assert previous != event_task_id(task, True)


@pytest.mark.parametrize('semantic', [False, True])
@pytest.mark.parametrize('phase,length', [('preflight', 70), ('upgrade', 137), ('network', 179)])
def test_complete_journal_rejects_mixed_versions_and_missing_or_extra_events(phase, length, semantic):
    original = dict(engine_schema_version=2, computer=dict(exists=False, objects=[]),
                    observed=dict(domain='', trust=False, sssd=False, computer_identity=None),
                    profile=dict(id='workstation-full-v1', version=1, components=[history.ENDPOINT]))
    result = dict(status='failed', phase=phase, reboot_required=phase == 'network',
                  recovered=False, retryable=False, components={}, verification={'group_policy': False},
                  error={'code': 'configure_critical_phase_failed'})
    rows = []
    fields = ('component_id', 'task_id', 'stage', 'type', 'changed', 'code')
    for index, choices in enumerate(history._endpoint_sequence(phase, semantic), 1):
        row = dict(zip(fields, sorted(choices)[0]))
        rows.append(dict(row, sequence=index, component_version=1))
    assert len(rows) == length
    check = history.validate_prejoin_compatibility
    check(original, result, rows)
    other = list(history._endpoint_sequence(phase, not semantic))
    for index, key, value in [(38, 'changed', True), (42, 'component_id', 'system.base'),
                              (-9, 'stage', 'domain_join'), (-2, 'code', 'skipped'),
                              (-1, 'task_id', next(iter(other[-1]))[1])]:
        broken = copy.deepcopy(rows)
        broken[index][key] = value
        with pytest.raises(ControlError):
            check(original, result, broken)
    for broken in (rows[:38] + rows[40:], rows[:38] + rows[38:40] + rows[38:],
                   rows[:38] + rows[40:42] + rows[38:40] + rows[42:]):
        with pytest.raises(ControlError):
            check(original, result, [dict(e, sequence=i) for i, e in enumerate(broken, 1)])


@pytest.mark.parametrize('rc,expected', [(40, 'setup_machine_identity_mismatch'), (41, 'domain_time_unhealthy'),
                                         (42, 'domain_dns_unhealthy'), (43, 'setup_repository_unavailable'),
                                         (255, 'setup_probe_failed')])
def test_first_boot_failure_is_before_planning(full_setup, rc, expected):
    setup, machine, user, *_ = full_setup
    runtime = SetupRuntime(setup.settings, runner=lambda *a, **k: (rc, '', ''))
    setup.first_boot = runtime.first_boot
    probe = setup.probe
    setup.probe = lambda *a: dict(probe(*a), trust=False, domain='')
    with pytest.raises(ControlError) as error:
        setup.plan(UUID, user['login'], OU, 'workstation-full-v1', 'krfb')
    assert error.value.code == expected
    assert not list(setup.plans.root.glob('*.json'))


def test_campaign_switch_invalidates_confirmed_plan(full_setup, monkeypatch):
    setup, _, user, *_ = full_setup
    monkeypatch.setattr('alt_deploy.setup.check_endpoint_publication', lambda *args: 'a'*64)
    plan = setup.plan(UUID, user['login'], OU, 'workstation-full-v1', 'krfb')
    assert plan['payload']['prerequisites']['endpoint_manifest_sha256'] == 'a'*64
    monkeypatch.setattr('alt_deploy.setup.check_endpoint_publication', lambda *args: 'b'*64)
    queued = setup.apply(plan['plan_id'], plan['sha256'], detach=True)
    with pytest.raises(ControlError) as error:
        setup._validate_job_plan(plan, own_job_id=queued['job_id'])
    assert error.value.code == 'setup_plan_drift'


def test_outside_lock_read_cannot_enqueue_changed_ticket(phase_job):
    store, jobs, job, ready, _, _, setup = phase_job

    def observe(*_):
        with pytest.raises(ControlError):
            assert_owned(setup.settings.lock_file)
        return copy.deepcopy(ready)

    worker = SetupWorker(setup.settings, phase_store=store, phase_probe=SimpleNamespace(observe=observe))
    samples = worker._waiting_samples()
    assert job.job_id in samples
    with exclusive_lock(setup.settings.lock_file):
        samples[job.job_id][1]['stage'] = 'drift'
        assert worker._ready_phases(samples) == {}
        assert store.records(jobs.get(job.job_id))['user']['ticket'] is None


@pytest.mark.parametrize('prejoin', ['ntp'], indirect=True)
def test_recent_sealed_clock_failure_does_not_require_the_foreign_pc(prejoin):
    from alt_deploy_backup.setup_queue_review import QueueAdmissionReview
    from alt_deploy_backup.setup_phase_admission import PhaseAdmissionReview
    setup, jobs, old, *rest = prejoin
    identifier = '22222222-3333-4444-5555-666666666666'
    payload = copy.deepcopy(old.request['plan']['payload'])
    payload['machine'].update(uuid=identifier, hostname='alt-t2-pc2', ip='192.0.2.102')
    payload['ssh_binding']['host_public_sha256'] = '8'*64
    payload['request'].update(machine_uuid=identifier, final_hostname='alt-t2-pc2')
    plan = setup.plans.create(payload)
    new = jobs.submit(plan, operation='full_setup')
    def offline(*_):
        pytest.fail('must not contact the first PC')
    review = QueueAdmissionReview(setup.settings, observer=offline, clock=setup.clock)
    proof = review.foreign_history(old, new)
    assert proof
    assert len(proof['lease_ids']) == 2
    assert review.admit_candidate(new.job_id)['job_ids'] == {old.job_id}
    phase = PhaseAdmissionReview(setup.settings, observer=offline, clock=setup.clock)
    assert phase._closed(old, new)[1] == proof['history_sha256']
    assert jobs.get(old.job_id).state == 'unknown_requires_review'
    same = copy.deepcopy(new)
    same.request['plan']['payload']['machine']['ip'] = old.request['plan']['payload']['machine']['ip']
    with pytest.raises(ControlError):
        review.foreign_history(old, same)


def test_capacity_and_retention_are_advisory(tmp_path, monkeypatch):
    settings = SimpleNamespace(backup_root=tmp_path, rollout_marker=tmp_path/'rollout',
                               rollout_permit=tmp_path/'permit', restore_permit=tmp_path/'restore')
    repository = BackupRepository.__new__(BackupRepository)
    repository.settings = settings
    monkeypatch.setattr('alt_deploy_backup.repository.source_inventory',
                        lambda paths: [SimpleNamespace(kind='regular', size=100_000_000)])
    monkeypatch.setattr('shutil.disk_usage', lambda path: SimpleNamespace(free=150_000_000))
    capacity = repository._capacity([])
    assert not capacity['ready']
    assert capacity['shortfall_bytes'] == 50_000_000
    manager = BundleManager(repository)
    rows = [SimpleNamespace(backup_id='backup-2000010'+str(n)+'T000000Z-12345678', size_bytes=20,
                            valid=True, verified=True, rehearsed=n != 1, compatible=True) for n in range(1, 7)]
    monkeypatch.setattr(manager, 'list', lambda: rows)
    monkeypatch.setattr(manager, '_active_restore_reference', lambda name: name == rows[1].backup_id)
    assert manager.retention_plan()['candidates'] == [rows[2].backup_id]
    settings.rollout_marker.touch()
    assert not manager.retention_plan()['candidates']
    assert settings.rollout_marker.exists()
