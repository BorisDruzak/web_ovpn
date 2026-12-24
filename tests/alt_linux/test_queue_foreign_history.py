"""A separate PC can finish its workflow while an old PC is powered off."""
import copy
from datetime import timedelta

import pytest

from alt_deploy.errors import ControlError
from alt_deploy.setup_jobs import SetupJobRepository
from alt_deploy.setup_plans import SetupPlanStore, private_read, private_replace
from alt_deploy_backup.setup_compat import validate_ledger
from alt_deploy_backup.setup_phase_admission import PhaseAdmissionReview
from alt_deploy_backup.setup_queue_review import QueueAdmissionReview, covered_jobs
from test_component_catalog import project
from test_component_setup import component_service
from test_setup_maintenance_review import stopped
from test_setup_queue_review import freeze_old


def offline(_job):
    raise AssertionError('foreign workstation must not be contacted')


def separate(stopped, *, age=24, collision=None):
    settings, old, _, date = stopped
    date[0] += timedelta(hours=age)
    payload = copy.deepcopy(old.request['plan']['payload'])
    machine = payload['machine']
    machine.update(uuid='22222222-3333-4444-5555-666666666666', hostname='alt-t2-pc2')
    if collision != 'ip':
        machine['ip'] = '192.168.101.248'
    if collision != 'ssh':
        payload['ssh_binding']['host_public_sha256'] = '3'*64
    payload['request'].update(machine_uuid=machine['uuid'], final_hostname=machine['hostname'])
    computer = payload['computer']['objects'][0]
    computer['object_guid'] = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
    computer['object_sid'] = 'S-1-5-21-1-2-3-2002'
    def clock():
        return date[0]

    plan = SetupPlanStore(settings.state_root, clock=clock).create(payload)
    jobs = SetupJobRepository(settings, clock=clock)
    candidate = jobs.submit(plan, operation='full_setup')
    review = QueueAdmissionReview(settings, observer=offline, clock=clock)
    return review, candidate, jobs


def test_foreign_closed_system_and_followup_phase_need_no_old_ssh(stopped):
    settings, old, _, date = stopped
    review, target, jobs = separate(stopped)
    before = freeze_old(old, settings.state_root)
    result = review.admit_candidate(target.job_id)
    assert result['job_ids'] == {old.job_id}
    assert len(result['lease_ids']) == 2
    assert review.for_candidate(target.job_id) == result
    phase = PhaseAdmissionReview(settings, observer=offline, clock=lambda: date[0])
    leases, history, proof = phase._closed(old, target)
    assert set(leases) == result['lease_ids']
    assert history
    assert proof
    assert jobs.get(old.job_id).state == 'unknown_requires_review'
    assert before == freeze_old(old, settings.state_root)
    validate_ledger(settings.state_root)


@pytest.mark.parametrize('fault', ['recent', 'ip', 'ssh', 'history', 'expired'])
def test_foreign_review_rejects_unproven_separation_or_history(stopped, fault):
    settings, old, _, date = stopped
    review, target, jobs = separate(stopped, age=1 if fault == 'recent' else 24, collision=fault)
    if fault == 'history':
        path = old.job_dir/'execution.json'
        record = private_read(path)
        record.pop('finished_at')
        private_replace(path, record)
    if fault == 'expired':
        date[0] += timedelta(minutes=31)
    with pytest.raises(ControlError):
        review.admit_candidate(target.job_id)
    assert not jobs.get(target.job_id).status['claimed']
    assert not (review.reviews/(target.job_id+'.json')).exists()


def test_history_rechecked_before_foreign_dispatch(stopped):
    _, old, _, _ = stopped
    review, candidate, _ = separate(stopped)
    plan = review.plan(old.job_id, candidate.job_id)
    path = old.job_dir/'execution.json'
    path.write_bytes(path.read_bytes()+b' ')
    with pytest.raises(ControlError):
        review.confirm(plan['plan_id'], plan['sha256'])


def test_archived_scope_covers_every_lease_exactly_once():
    rows = [{'job_id': key, 'history_sha256': key*64, 'lease_ids': [key+'1',key+'2'],
             'computer': {'objects': []}} for key in ('a','b')]
    payload = {'job_id': 'a', 'history': {r['job_id']: r['history_sha256'] for r in rows},
               'evidence': {'closed_jobs': rows}, 'lease_ids': ['a1','a2','b1','b2']}
    assert covered_jobs(payload) == rows
    payload['lease_ids'].pop()
    with pytest.raises(ControlError):
        covered_jobs(payload)


def test_late_ad_identity_cannot_overlap_archived_failure(stopped, monkeypatch):
    _, old, _, _ = stopped
    review, target, _ = separate(stopped)
    monkeypatch.setattr('alt_deploy.setup_phases.effective_identity',
                        lambda *_: old.request['identities'])
    with pytest.raises(ControlError):
        review.foreign_history(old, target)
