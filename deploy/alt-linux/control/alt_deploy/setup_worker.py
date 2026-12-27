"""Serialized persistent worker: claims survive restart and are never replayed."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
import sys
from pathlib import Path
import time

from .ad_directory import fail
from .config import Settings
from .errors import ControlError
from .jobs import JobRepository, ACTIVE_STATES
from .locks import exclusive_lock
from .setup_jobs import SetupJobRepository, service_uid, valid_process, unresolved_legacy_reservations, record_queue_check

EXECUTING = {'preflight', 'running', 'verifying'}


@contextmanager
def measured(step, *, threshold=1.0):
    """Report slow fixed operations without machine, session or AD data."""
    start = time.perf_counter()
    try:
        yield
    finally:
        elapsed = time.perf_counter() - start
        if elapsed >= threshold:
            print(json.dumps({'metric': 'setup_seconds', 'step': step,
                              'seconds': round(elapsed, 3)}), file=sys.stderr, flush=True)


def process_identity(settings, *, pid=None):
    selected = os.getpid() if pid is None else pid
    if type(selected) is not int or selected < 1:
        raise fail('setup_process_identity_invalid', 'Worker PID is invalid')
    directory = Path('/proc')/str(selected)
    if directory.stat().st_uid != service_uid(settings):
        raise fail('setup_process_identity_invalid', 'Worker process is not owned by the Setup service')
    fields = (directory/'stat').read_text().rsplit(') ', 1)[1].split()
    if fields[0] in ('Z', 'X'):
        raise ProcessLookupError
    identity = {'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                'pid': selected, 'start_ticks': int(fields[19])}
    if not valid_process(identity):
        raise fail('setup_process_identity_invalid', 'Worker process identity is invalid')
    return identity


def process_alive(settings, identity):
    if not valid_process(identity):
        return None
    try:
        return process_identity(settings, pid=identity['pid']) == identity
    except (FileNotFoundError, ProcessLookupError):
        return False
    except (OSError, ValueError, IndexError, ControlError):
        return None


class SetupWorker:
    def __init__(self, settings, *, engine=None, process_probe=None, clock=None,phase_store=None,phase_probe=None):
        self.settings = settings
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.jobs = SetupJobRepository(settings, clock=self.clock)
        self.engine = engine
        self.process_probe = process_probe or (lambda identity: process_alive(settings, identity))
        from .setup_phases import WorkflowPhaseStore
        self.phases=phase_store or WorkflowPhaseStore(settings,clock=self.clock)
        self.phase_probe=phase_probe;self._retry_at={}

    def _sample(self, job, phase):
        if self.phase_probe is None:
            from .setup_phase_probe import WorkflowReadinessProbe
            self.phase_probe = WorkflowReadinessProbe(self.settings)
        with measured('readiness_' + phase):
            return self.phase_probe.observe(job, phase)

    def _waiting_samples(self):
        # Advisory reads only. Never cache across iterations, persist private
        # input, issue a claim or reuse these observations as admission.
        samples = {}
        for job in self.jobs.list():
            if job.state not in ('waiting_reboot', 'waiting_first_login') or 'workflow' not in job.status:
                continue
            phase = job.status['workflow']['current_phase']
            if phase not in ('user', 'final_dns') or time.monotonic() < self._retry_at.get(job.job_id, 0):
                continue
            rows = self.phases.records(job)
            if rows[phase]['ticket'] is None and rows['system']['result'] is not None:
                try:
                    value = self._sample(job, phase)
                except Exception as error:
                    value = error
                samples[job.job_id] = (job.request, job.status, rows['system']['result'], value)
        return samples

    def _observe_phase(self, job, phase, sample=None):
        if time.monotonic() < self._retry_at.get(job.job_id, 0):
            raise fail('setup_phase_waiting', 'The selected user phase is waiting for fresh readiness')
        from .setup_waiting import record, WAIT_CODES
        try:
            if isinstance(sample, Exception):
                raise sample
            value = self._sample(job, phase) if sample is None else sample
            record(self.settings, job, phase, None, clock=self.clock)
            return value
        except Exception as error:
            self._retry_at[job.job_id] = time.monotonic() + 30
            code = getattr(error, 'code', '')
            record(self.settings, job, phase, code if code in WAIT_CODES else 'workflow_readiness_unverified',
                   clock=self.clock)
            raise

    def _engine(self):
        if self.engine is None:
            from .setup_execution import SetupExecutionEngine
            self.engine=SetupExecutionEngine(self.settings,jobs=self.jobs)
        return self.engine

    def _reconcile_unlocked(self):
        changed = []
        for job in self.jobs.list():
            if 'workflow' in job.request['plan']['payload']:
                before=job.state
                self.phases.reconcile(job)
                job=self.jobs.get(job.job_id)
                if job.state!=before:
                    changed.append({'job_id':job.job_id,'state':job.state,'code':'workflow_phase_outcome_unverified'})
                # The initial worker identity stays historical. A consumed
                # later claim is reconciled above using its own authority.
                if 'workflow' in job.status:continue
            if job.status['claimed'] and job.state in EXECUTING:
                try:
                    alive = self.process_probe(job.status['process_identity'])
                except Exception:
                    alive = None
                if alive is not True:
                    self.jobs.transition(job.job_id, 'unknown_requires_review', stage={'id': 'worker_identity_unverified'})
                    changed.append({'job_id': job.job_id, 'state': 'unknown_requires_review',
                                    'code': 'worker_identity_unverified'})
        return {'status': 'ok', 'changed': changed}

    def reconcile(self):
        with exclusive_lock(self.settings.lock_file):
            return self._reconcile_unlocked()

    def _finish_pending(self, job):
        if time.monotonic() < self._retry_at.get(job.job_id, 0):
            return
        result = self._engine().finalize_workflow(job.job_id)
        if result['state'] == 'waiting_first_login':
            self._retry_at[job.job_id] = time.monotonic() + 30

    def _enqueue_if_current(self, job, sample):
        rows = self.phases.records(job)
        if rows['final_dns']['result'] is not None:
            self._finish_pending(job)
            return None
        phase = job.status['workflow']['current_phase']
        if rows[phase]['ticket'] is not None:
            return None
        if sample is not None and sample[:3] != (job.request, job.status, rows['system']['result']):
            return None
        try:
            ready = self._observe_phase(job, phase, sample[3] if sample else None)
        except Exception:
            return None
        return self.phases.enqueue(job, phase, ready)

    def _ready_phases(self, samples):
        enqueued = {}
        for job in self.jobs.list():
            if 'workflow' not in job.status:continue
            if job.state not in ('waiting_reboot','waiting_first_login','verifying'):continue
            ticket = self._enqueue_if_current(job, samples.get(job.job_id))
            if ticket is not None:
                phase = job.status['workflow']['current_phase']
                enqueued[(job.job_id, phase)] = ticket['readiness']
        return enqueued

    def _execute_phase(self,job_id,phase):
        job=self.jobs.get(job_id)
        try:
            with measured('admission_' + phase):
                self.phases.claim(job,phase,process_identity(self.settings))
            self._engine().execute_phase(job_id,phase)
            current=self.jobs.get(job_id)
            if current.state=='verifying':
                result=self._engine().finalize_workflow(job_id)
                if result['state']=='waiting_first_login':self._retry_at[job_id]=time.monotonic()+30
        except Exception:
            current=self.jobs.get(job_id)
            # Fresh pre-claim readiness/admission failures leave the same
            # immutable ticket queued. Any consumed claim cannot be replayed.
            row=self.phases.records(current)[phase]
            if row['claim'] is not None and row['result'] is None and current.state!='unknown_requires_review':
                self.jobs.transition(job_id,'unknown_requires_review',stage={'id':'workflow.phase_outcome_unverified'})
        current=self.jobs.get(job_id)
        return {'status':current.state,'job_id':job_id}

    def _blocker(self, jobs, queued):
        from .setup_retry import reviewed_history
        reviewed, runs = reviewed_history(self.settings)
        leases = [r for r in unresolved_legacy_reservations(self.settings)
                  if r['run_id'] not in runs]
        blocked = [job for job in jobs if job.state in EXECUTING | {'unknown_requires_review'} and job.job_id not in reviewed]
        if leases or blocked:
            exclusion = {'job_ids': set(), 'lease_ids': set()}
            if queued:
                from .setup_maintenance_review_bridge import queue_review_service
                try:
                    with measured('foreign_history'):
                        exclusion = queue_review_service(self.settings).admit_candidate(queued[0].job_id)
                except Exception:
                    record_queue_check(self.settings, queued[0], code='setup_queue_admission_unverified',
                                       checked_at=self.clock().isoformat())
                    return {'status': 'blocked', 'code': 'setup_queue_admission_unverified'}
            if any(r['reservation_id'] not in exclusion['lease_ids'] for r in leases):
                return {'status': 'blocked', 'code': 'legacy_execution_unresolved'}
            if any(job.job_id not in exclusion['job_ids'] for job in blocked):
                return {'status': 'blocked', 'code': 'setup_job_unresolved'}
            if queued:
                record_queue_check(self.settings, queued[0], code=None, checked_at=self.clock().isoformat())
        return None

    def run_once(self):
        with measured('waiting_probes'):
            samples = self._waiting_samples()
        with exclusive_lock(self.settings.lock_file), measured('lifecycle_lock'):
            self._reconcile_unlocked()
            from .setup_partial_local_state import assert_no_pending
            try: assert_no_pending(self.settings)
            except ControlError:
                return {'status': 'blocked', 'code': 'setup_partial_local_unresolved'}
            if any(job.state in ACTIVE_STATES for job in JobRepository(self.settings).list()
                   if job.status.get('kind') != 'setup'):
                return {'status': 'blocked', 'code': 'legacy_job_active'}
            enqueued = self._ready_phases(samples)
            jobs = self.jobs.list()
            from .setup_phases import eligible_candidates

            def selection(job, phase):
                return enqueued.get((job.job_id, phase)) or self._observe_phase(job, phase)

            with measured('fifo_selection'):
                candidates = eligible_candidates(self.settings, readiness=selection, first_only=True)
            if candidates and candidates[0][2] is not None:
                return self._execute_phase(candidates[0][1],candidates[0][2])
            queued=[self.jobs.get(candidates[0][1])] if candidates else []
            with measured('history_validation'):
                blocker = self._blocker(jobs, queued)
            if blocker:
                return blocker
            if not queued:
                return {'status': 'idle'}
            job = self.jobs.claim(queued[0].job_id, process_identity(self.settings))
            try:
                self._engine().execute(job.job_id)
            except Exception:
                current = self.jobs.get(job.job_id)
                if current.state in EXECUTING:
                    self.jobs.transition(job.job_id, 'unknown_requires_review', stage={'id': 'execution_outcome_unverified'})
            current = self.jobs.get(job.job_id)
            if current.state in EXECUTING:
                current = self.jobs.transition(job.job_id, 'unknown_requires_review', stage={'id': 'completion_evidence_missing'})
            return {'status': current.state, 'job_id': current.job_id}


def main(argv=None):
    parser = argparse.ArgumentParser(prog='alt-setup-worker')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--once', action='store_true')
    mode.add_argument('--reconcile', action='store_true')
    args = parser.parse_args(argv)
    worker = SetupWorker(Settings.from_env())
    while True:
        try:
            result = worker.reconcile() if args.reconcile else worker.run_once()
        except Exception:
            print(json.dumps({'status': 'blocked', 'code': 'setup_worker_state_unverified'}), flush=True)
            return 1
        if args.once or args.reconcile:
            print(json.dumps(result), flush=True)
            return 0
        # Do not fill journald with unchanged idle/blocked polling states.
        if result.get('job_id'):
            print(json.dumps(result), flush=True)
        time.sleep(2)
