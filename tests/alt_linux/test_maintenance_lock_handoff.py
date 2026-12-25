"""Real FLOCK handoffs preserve protected review's freshness and identity checks."""
from contextlib import contextmanager
import copy
from dataclasses import replace
from datetime import timedelta
import fcntl
import multiprocessing
import shutil
import sys
from threading import Timer
import time

import pytest

from alt_deploy.errors import ControlError
from alt_deploy.setup_plans import private_read, private_replace
from alt_deploy_backup import setup_maintenance_review as module
from alt_deploy_backup.cli import _dispatch
from alt_deploy_backup.errors import BackupError
from alt_deploy_backup.guard import GuardState
from support.backup_restore_sandbox import BackupSandbox
from test_component_catalog import project
from test_component_setup import component_service
from test_setup_maintenance_coverage import coverage, mixed
from test_setup_maintenance_review import stopped, service


@contextmanager
def held_lock(path):
    context = multiprocessing.get_context('fork')
    ready_recv, ready_send = context.Pipe(False)
    release_recv, release_send = context.Pipe(False)

    def hold():
        with path.open('r') as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            ready_send.send(True)
            release_recv.recv()

    child = context.Process(target=hold)
    child.start()
    try:
        assert ready_recv.poll(5) and ready_recv.recv()
        yield lambda: release_send.send(True)
    finally:
        try:
            release_send.send(True)
        except OSError:
            pass
        child.join(5)
        if child.is_alive():
            child.terminate()
            child.join(5)
        assert child.exitcode == 0


@contextmanager
def after_real_contention(action):
    previous = sys.getprofile()
    observed = []

    def profile(frame, event, function):
        if (event == 'c_exception' and function is fcntl.flock
                and frame.f_code.co_name == 'maintenance_lock' and not observed):
            observed.append(True)
            action()

    # The real kernel reports busy first. Only then do we release the holder;
    # no mock can grant admission or replace the native lock return value.
    sys.setprofile(profile)
    try:
        yield
    finally:
        sys.setprofile(previous)
    assert observed


@pytest.mark.parametrize('operation', ['plan', 'confirm', 'exclusions'])
def test_review_completes_after_brief_idle_lock_handoff(stopped, operation):
    settings, job, facts, date = stopped
    review = service(stopped)
    if operation != 'plan':
        plan = review.plan(job.job_id)
    if operation == 'exclusions':
        review.confirm(plan['plan_id'], plan['sha256'])
    with held_lock(settings.lock_file) as release, after_real_contention(release):
        if operation == 'plan':
            assert review.plan(job.job_id)['purpose'] == 'controller_maintenance_only'
        elif operation == 'confirm':
            assert review.confirm(plan['plan_id'], plan['sha256'])['review_sha256'] == plan['sha256']
        else:
            assert review.exclusions(plan['sha256'])['job_ids'] == {job.job_id}


def test_persistent_holder_times_out_without_observation(stopped, monkeypatch):
    settings, job, facts, date = stopped
    monkeypatch.setattr(module, '_ADMISSION_LOCK_WAIT_SECONDS', .15)
    observed = []
    review = module.MaintenanceReview(settings,
        observer=lambda job: observed.append(job) or copy.deepcopy(facts), clock=lambda: date[0])
    with held_lock(settings.lock_file):
        start = time.monotonic()
        with pytest.raises(ControlError):
            review.plan(job.job_id)
        elapsed = time.monotonic()-start
    assert .1 <= elapsed < 2
    assert observed == []


@pytest.mark.parametrize('replacement', ['file', 'symlink', 'unsafe_mode'])
def test_handoff_revalidates_named_lock_before_observation(stopped, tmp_path, replacement):
    settings, job, facts, date = stopped
    observed = []
    review = module.MaintenanceReview(settings,
        observer=lambda job: observed.append(job) or copy.deepcopy(facts), clock=lambda: date[0])
    outside = tmp_path/'outside'
    outside.write_bytes(b'untouched')

    with held_lock(settings.lock_file) as release:
        def change_then_release():
            if replacement == 'unsafe_mode':
                settings.lock_file.chmod(0o644)
            else:
                settings.lock_file.unlink()
                if replacement == 'file':
                    settings.lock_file.write_bytes(b'')
                    settings.lock_file.chmod(0o600)
                else:
                    settings.lock_file.symlink_to(outside)
            release()

        with after_real_contention(change_then_release), pytest.raises(ControlError):
            review.plan(job.job_id)
    assert observed == []
    assert outside.read_bytes() == b'untouched'


def test_confirmation_expired_during_wait_still_denies(stopped):
    settings, job, facts, date = stopped
    review = service(stopped)
    plan = review.plan(job.job_id)
    with held_lock(settings.lock_file) as release:
        def expire_then_release():
            date[0] += timedelta(minutes=30)
            release()

        with after_real_contention(expire_then_release), pytest.raises(ControlError):
            review.confirm(plan['plan_id'], plan['sha256'])


def test_receipt_history_changed_during_wait_still_denies(stopped):
    settings, job, facts, date = stopped
    review = service(stopped)
    plan = review.plan(job.job_id)
    review.confirm(plan['plan_id'], plan['sha256'])
    path = job.job_dir/'status.json'
    with held_lock(settings.lock_file) as release:
        def change_then_release():
            path.write_bytes(path.read_bytes()+b' ')
            release()

        with after_real_contention(change_then_release), pytest.raises(ControlError):
            review.exclusions(plan['sha256'])


@pytest.fixture
def authorized_rollout(mixed, tmp_path, monkeypatch):
    settings, _, _, _, date = mixed
    sandbox = BackupSandbox.create(tmp_path)
    sandbox.seed_complete_controller()
    root = sandbox.settings.controller_state_root
    shutil.copytree(settings.state_root, root, dirs_exist_ok=True)
    settings.state_root = root
    settings.jobs_dir = root/'jobs'
    settings.lock_file = sandbox.settings.lifecycle_lock
    review = coverage(mixed)
    plan = review.plan()
    receipt = review.confirm(plan['plan_id'], plan['sha256'])
    monkeypatch.setattr(module, 'MaintenanceReview', lambda settings: review)
    scoped = replace(sandbox.settings, maintenance_review=receipt['review_sha256'])
    backup_id = 'backup-20261013T120000Z-12345678'
    guard = GuardState(scoped)
    guard.begin_rollout(backup_id)
    guard.authorize_rollout(backup_id)
    return scoped, backup_id, date


def test_rollout_complete_survives_worker_holding_lock_beyond_five_seconds(authorized_rollout):
    scoped, backup_id, _ = authorized_rollout
    with held_lock(scoped.lifecycle_lock) as release:
        timer = Timer(6, release)
        try:
            with after_real_contention(timer.start):
                result = _dispatch('rollout-complete', backup_id, scoped)
        finally:
            timer.cancel()
            if timer.ident is not None:
                timer.join()
    assert result['result'] == 'rollout_completed'
    assert not scoped.rollout_marker.exists()
    assert not scoped.rollout_permit.exists()
    GuardState(scoped).assert_control_plane_allowed()


@pytest.mark.parametrize('fault', ['timeout', 'expired', 'changed_lock', 'running'])
def test_rollout_wait_never_bypasses_admission(authorized_rollout, monkeypatch, fault):
    scoped, backup_id, date = authorized_rollout
    monkeypatch.setattr(module, '_ADMISSION_LOCK_WAIT_SECONDS', .3)
    before = [path.read_bytes() for path in (scoped.rollout_marker, scoped.rollout_permit)]
    with held_lock(scoped.lifecycle_lock) as release:
        def intervene():
            if fault == 'timeout':
                return
            if fault == 'expired':
                date[0] += timedelta(hours=6)
            elif fault == 'running':
                path = next((scoped.controller_state_root/'legacy-setup-reservations').glob('*.json'))
                private_replace(path, dict(private_read(path), state='running'))
            else:
                scoped.lifecycle_lock.rename(scoped.lifecycle_lock.with_suffix('.previous'))
                scoped.lifecycle_lock.touch(mode=0o600)
            release()

        with after_real_contention(intervene), pytest.raises(BackupError) as error:
            _dispatch('rollout-complete', backup_id, scoped)
    assert error.value.code == 'backup_preflight_failed'
    assert [path.read_bytes() for path in (scoped.rollout_marker, scoped.rollout_permit)] == before


def test_queue_review_retains_short_wait(stopped):
    from alt_deploy_backup.setup_queue_review import QueueAdmissionReview
    settings = stopped[0]
    assert module._LOCK_WAIT_SECONDS == 5
    review = QueueAdmissionReview(settings)
    with held_lock(settings.lock_file):
        start = time.monotonic()
        with pytest.raises(ControlError):
            review.plan(stopped[1].job_id, 'job-20261013T120000Z-12345678')
        assert 4.9 <= time.monotonic() - start < 10
