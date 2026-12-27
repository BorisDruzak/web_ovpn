"""One candidate-specific queue permission; never maintenance or original recovery."""
from datetime import timedelta, datetime
import copy
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import stat
import uuid

from .setup_compat import control_module, setup_settings, history_fingerprint
from .setup_closed_failure import ClosedFailureEvidence
from .setup_maintenance_review import MaintenanceReview, maintenance_lock

SHA256_PATTERN = r'[0-9a-f]{64}'


def denied():
    return control_module('ad_directory').fail('setup_queue_review_invalid',
        'Queue review is missing, changed, busy, unsafe or expired; execution remains blocked')


def initial_candidate_status(job, settings):
    """Rebuild admission bytes without later, independently validated phases."""
    initial = copy.deepcopy(job.status)
    if 'workflow' in initial:
        phases = control_module('setup_phases')
        phases.validate_workflow_status(job.request, initial)
        phases.WorkflowPhaseStore(settings).records(job)
        # submit() never writes this field. It is attached only after the
        # immutable system result, and remains validated in current history.
        initial.pop('workflow')
    initial.update(state='queued', stage='created', claimed=False, process_identity=None,
                   updated_at=initial['created_at'], stage_history=initial['stage_history'][:1])
    return initial


class QueueAdmissionReview(MaintenanceReview):
    prefix = 'setup-queue-review-'
    operation = 'queued_other_machine_review_plan'
    purpose = 'queued_other_machine_only'
    plan_directory = 'setup-queue-review-plans'
    review_directory = 'setup-queue-reviews'

    def _sealed_pretransaction(self, old, closed):
        """A fully accounted halted preflight cannot have spawned a join."""
        from .setup_partial_observation import ENDPOINT, validate_prejoin_compatibility
        phase = closed['result']['phase']
        profile = closed['original'].get('profile', {})
        if phase != 'preflight' and not (phase == 'upgrade' and ENDPOINT in profile.get('components', [])):
            return False
        prefix = str((old.job_dir / 'events').relative_to(self.settings.state_root)) + '/'
        events = [self.io.decode_state_bytes(raw) for name, raw in sorted(closed['files'].items())
                  if name.startswith(prefix)]
        validate_prejoin_compatibility(closed['original'], closed['result'], events)
        return True

    def foreign_history(self, old, candidate):
        """Bind immutable foreign history to this candidate, never to a retry."""
        submitted = self.jobs.timestamp(candidate.request['plan']['created_at'])
        cutoff = submitted - timedelta(hours=6)
        updated = self.jobs.timestamp(old.status['updated_at'])
        sealed = False
        extra = {}
        if 'workflow' in old.status and old.status['workflow'].get('current_phase') != 'system':
            if (old.status['workflow'].get('current_phase') != 'final_dns'
                    or submitted - self.jobs.timestamp(old.status['updated_at']) <= timedelta(days=1)):
                return None
            closed, computer, extra = self._archived_dns(old)
        else:
            closed = ClosedFailureEvidence(self.settings, clock=self.clock).load(old.job_id)
            execution = self._read(old.job_dir/'execution.json')
            ended = self.jobs.timestamp(execution['finished_at'])
            if max(updated, ended) > submitted:
                return None
            if max(updated, ended) > cutoff or not closed['original']['computer']['objects']:
                sealed = self._sealed_pretransaction(old, closed)
                if max(updated, ended) > cutoff and not sealed:
                    return None
            computer = closed['original']['computer']
        original = closed['original']
        incoming = candidate.request['plan']['payload']
        self.distinct_candidate(candidate.request['identities'], old.request['identities'], computer)
        old_key, new_key = (p['ssh_binding']['host_public_sha256'] for p in (original, incoming))
        if (not all(re.fullmatch(SHA256_PATTERN, key) for key in (old_key, new_key))
                or old_key == new_key
                or ipaddress.ip_address(original['machine']['ip']) == ipaddress.ip_address(incoming['machine']['ip'])):
            raise denied()
        identity = control_module('setup_phases').effective_identity(self.settings, candidate)
        self.distinct_candidate(identity, old.request['identities'], computer)
        if identity.get('computer_guid') and not computer['objects'] and not sealed:
            # A failed first join can have created a computer after planning.
            directory = control_module('setup').SetupService(self.settings).directory
            computer = directory.computer(old.request['identities']['hostname'])
            if len(computer['objects']) != 1:
                raise denied()
            self.distinct_candidate(identity, old.request['identities'], computer)
        return {'job_id': old.job_id, 'history_sha256': closed['history_sha256'],
                'lease_ids': sorted(closed['lease_ids']), 'computer': computer, **extra}

    def _archived_dns(self, old):
        from .setup_workflow_closed import ClosedWorkflowEvidence
        from .setup_workflow_maintenance import WorkflowMaintenanceCoverage
        service = ClosedWorkflowEvidence(self.settings)
        closed = service.load(old.job_id)
        if closed['phase'] != 'final_dns' or closed['lease_ids']:
            raise denied()
        coverage = WorkflowMaintenanceCoverage(self.settings, clock=self.clock)
        mode, facts, proof, _ = coverage._phase_evidence(old, closed)
        if mode != 'phase_archived_dns':
            raise denied()
        self._validate_joined(closed['original'], facts)
        computer = facts['computer']
        if (any(computer['objects'][0].get(k) != v for k, v in closed['computer'].items())
                or service.load(old.job_id)['history_sha256'] != closed['history_sha256']):
            raise denied()
        return closed, computer, {'dns_review_sha256': proof['live_review_sha256']}

    def _check_other_work(self, repository, candidate, allowed):
        phases = control_module('setup_phases')
        for job in repository.jobs.list():
            if job.job_id in allowed or job.state not in self.jobs.ACTIVE_SETUP_STATES:
                continue
            if job.status.get('kind') != 'setup':
                raise denied()
            if (job.state == 'queued' and not job.status['claimed']
                    and job.status['admission_sequence'] > candidate.status['admission_sequence']):
                continue
            if not phases.idle_workflow(self.settings, repository.get(job.job_id)):
                raise denied()

    def _archived_snapshot(self, old_id, candidate, repository):
        retry = control_module('setup_retry')
        reviewed = retry.reviewed_jobs(self.settings)
        active = [j for j in repository.list() if j.job_id not in reviewed
                  and j.state == 'unknown_requires_review']
        records = []
        for job in sorted(active, key=lambda j: j.job_id):
            proof = self.foreign_history(job, candidate)
            if proof is None:
                return None
            records.append(proof)
        if not records or records[0]['job_id'] != old_id:
            raise denied()
        allowed = reviewed | {r['job_id'] for r in records} | {candidate.job_id}
        self._check_other_work(repository, candidate, allowed)
        reviewed_runs = retry.reviewed_legacy_runs(self.settings)
        leases = sorted(r['reservation_id'] for r in self.jobs.unresolved_legacy_reservations(self.settings)
                        if r['run_id'] not in reviewed_runs)
        if leases != sorted(item for r in records for item in r['lease_ids']):
            raise denied()
        # Also validate the ledger outside the per-failure capsules (claims, events, reviews).
        history_fingerprint(self.settings.state_root)
        return {'job_id': old_id, 'history': {r['job_id']: r['history_sha256'] for r in records},
                'lease_ids': leases, 'evidence': {'closed_jobs': records},
                'validator_sha256': hashlib.sha256(Path(__file__).with_name('setup_closed_failure.py').read_bytes()).hexdigest(),
                'purpose': self.purpose, 'execution_window_seconds': 21600}

    @staticmethod
    def distinct_candidate(identity, original, computer):
        if (identity['uuid'] == original['uuid'] or identity['hostname'] == original['hostname']
                or identity.get('computer_guid') is not None and any(
                    identity['computer_guid'].casefold() == obj['object_guid'].casefold()
                    for obj in computer.get('objects', []))):
            raise denied()

    def _candidate(self, job_id):
        repository = self.jobs.SetupJobRepository(self.settings)
        repository._check_admissions()
        job = repository.get(job_id)
        if job.state != 'queued' or job.status['claimed']: raise denied()
        queued = sorted((j for j in repository.list() if j.state == 'queued' and not j.status['claimed']),
                        key=lambda j: j.status['admission_sequence'])
        if not queued or queued[0].job_id != job_id: raise denied()
        from_phase=control_module('setup_phases')
        if any('workflow' in j.status and j.state=='queued' for j in repository.list()):
            eligible=from_phase.eligible_candidates(self.settings)
            if not eligible or eligible[0][1:]!=(job_id,None):raise denied()
        plan = job.request['plan']
        created, expires = (datetime.fromisoformat(plan[k]) for k in ('created_at', 'expires_at'))
        if not created <= self.clock() < expires: raise denied()
        runtime = control_module('setup_runtime')
        source = runtime.source_fingerprint(self.settings.ansible_project_dir,
            Path(control_module('setup').__file__).parent)
        if source != plan['payload'].get('source_sha256'): raise denied()
        return job, {'job_id': job_id, 'request_sha256': self.io.digest(job.request),
            'status_sha256': self.io.digest(job.status), 'plan_sha256': plan['sha256'],
            'identities': job.request['identities'], 'source_sha256': source}

    def _queue_snapshot(self, old_id, candidate_id):
        candidate, reference = self._candidate(candidate_id)
        repository = self.jobs.SetupJobRepository(self.settings)
        snapshot = self._archived_snapshot(old_id, candidate, repository)
        if snapshot is None:
            snapshot = self._snapshot(old_id, candidate_job_id=candidate_id)
        records = covered_jobs(snapshot)
        for record in records:
            old = repository.get(record['job_id'])
            self.distinct_candidate(candidate.request['identities'], old.request['identities'], record['computer'])
        phases=control_module('setup_phases')
        for idle in self.jobs.SetupJobRepository(self.settings).list():
            if idle.job_id == candidate_id or not phases.idle_workflow(self.settings,idle):continue
            identity=phases.effective_identity(self.settings,idle)
            for record in records:
                old = repository.get(record['job_id'])
                self.distinct_candidate(identity,old.request['identities'],record['computer'])
            self.distinct_candidate(identity,candidate.request['identities'],candidate.request['plan']['payload']['computer'])
        if self._candidate(candidate_id)[1] != reference: raise denied()
        return dict(snapshot, candidate=reference,
            queue_validator_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())

    def _plan_snapshot(self, payload):
        return self._queue_snapshot(payload['job_id'], payload['candidate']['job_id'])

    def plan(self, blocked_job_id, candidate_job_id):
        try:
            with maintenance_lock(self.settings):
                payload = self._queue_snapshot(blocked_job_id, candidate_job_id)
                now = self.clock().replace(microsecond=0)
                body = {'schema_version': 1, 'operation': self.operation, 'created_at': now.isoformat(),
                    'expires_at': (now+timedelta(minutes=30)).isoformat(),
                    'payload': payload, 'content_sha256': self.io.digest(payload)}
                sha = self.io.digest(body)
                value = dict(body, plan_id=self.prefix+sha, sha256=sha)
                path = self.plans/(value['plan_id']+'.json')
                try: self.io.private_create(path, value)
                except FileExistsError:
                    if self._read(path) != value: raise denied()
                return {**{k: value[k] for k in ('schema_version', 'plan_id', 'sha256', 'created_at', 'expires_at')},
                        'purpose': self.purpose, 'candidate_job_id': candidate_job_id}
        except Exception: raise denied() from None

    def confirm(self, plan_id, sha):
        try:
            with maintenance_lock(self.settings):
                plan, _, expires = self._protected_plan(plan_id, sha)
                candidate = plan['payload']['candidate']['job_id']
                path = self.reviews/(candidate+'.json')
                # Reject a different confirmation before publishing any record.
                existing = self._receipt(sha) if path.exists() or path.is_symlink() else None
                if self.clock() >= expires or self._plan_snapshot(plan['payload']) != plan['payload']: raise denied()
                if existing is not None: return existing
                now = self.clock().replace(microsecond=0)
                record = {'schema_version': 1, 'purpose': self.purpose, 'candidate_job_id': candidate,
                          'review_sha256': sha, 'confirmed_at': now.isoformat(),
                          'valid_until': (now+timedelta(hours=6)).isoformat()}
                self._publish(path, record)
                return record
        except Exception: raise denied() from None

    @staticmethod
    def _sync(directory):
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try: os.fsync(fd)
        finally: os.close(fd)

    def _publish(self, path, record):
        self.io.private_directory(self.reviews)
        pending = self.reviews/'.pending'
        self.io.private_directory(pending)
        self._sync(self.reviews.parent)
        self._sync(self.reviews)
        temporary = pending/(uuid.uuid4().hex+'.tmp')
        try:
            self.io.private_create(temporary, record)
            # The final candidate-keyed receipt appears complete or not at all.
            # link refuses to overwrite any existing confirmation.
            os.link(temporary, path, follow_symlinks=False)
            self._sync(self.reviews)
        finally:
            temporary.unlink(missing_ok=True)
            self._sync(pending)

    def _receipt(self, sha):
        plan, created, expires = self._protected_plan(self.prefix+sha, sha)
        candidate = plan['payload']['candidate']['job_id']
        record = self._read(self.reviews/(candidate+'.json'))
        if (set(record) != {'schema_version','purpose','candidate_job_id','review_sha256','confirmed_at','valid_until'}
                or type(record['schema_version']) is not int or record['schema_version'] != 1
                or record['purpose'] != self.purpose or record['candidate_job_id'] != candidate
                or record['review_sha256'] != sha): raise denied()
        confirmed, until = (datetime.fromisoformat(record[k]) for k in ('confirmed_at','valid_until'))
        if (confirmed.tzinfo is None or until.tzinfo is None or not created <= confirmed < expires
                or until-confirmed != timedelta(hours=6) or not confirmed <= self.clock() < until): raise denied()
        return record

    def for_candidate(self, candidate_job_id):
        try:
            with maintenance_lock(self.settings):
                # Resolve first: a caller cannot supply a filesystem path.
                self.jobs.SetupJobRepository(self.settings).get(candidate_job_id)
                receipt = self._read(self.reviews/(candidate_job_id+'.json'))
                sha = receipt['review_sha256']
                self._receipt(sha)
                plan, _, _ = self._protected_plan(self.prefix+sha, sha)
                payload = plan['payload']
                if (payload['candidate']['job_id'] != candidate_job_id
                        or self._plan_snapshot(payload) != payload): raise denied()
                return {'job_ids': {r['job_id'] for r in covered_jobs(payload)}, 'lease_ids': set(payload['lease_ids'])}
        except Exception: raise denied() from None

    def admit_candidate(self, candidate_job_id):
        """Worker-owned technical admission after the operator approved Setup.

        Only the unclaimed FIFO head can get a new receipt. Existing receipts
        remain immutable and must pass their original freshness checks.
        """
        try:
            with maintenance_lock(self.settings):
                self._candidate(candidate_job_id)
                path = self.reviews/(candidate_job_id+'.json')
                if not path.exists() and not path.is_symlink():
                    reviewed = control_module('setup_retry').reviewed_jobs(self.settings)
                    blocked = [job for job in self.jobs.SetupJobRepository(self.settings).list()
                               if job.state == 'unknown_requires_review' and job.job_id not in reviewed]
                    if not blocked: raise denied()
                    plan = self.plan(min(j.job_id for j in blocked), candidate_job_id)
                    self.confirm(plan['plan_id'], plan['sha256'])
                return self.for_candidate(candidate_job_id)
        except Exception: raise denied() from None


def _valid_closed_record(row, history):
    fields = {'job_id', 'computer', 'lease_ids', 'history_sha256'}
    if row['history_sha256'] != history[row['job_id']]:
        return False
    if 'dns_review_sha256' in row:
        return (set(row) == fields | {'dns_review_sha256'} and row['lease_ids'] == []
                and re.fullmatch(SHA256_PATTERN, row['dns_review_sha256']) is not None)
    return set(row) == fields and len(row['lease_ids']) == 2


def covered_jobs(payload):
    evidence = payload['evidence']
    if 'closed_jobs' not in evidence:
        if len(payload['lease_ids']) != 2:
            raise denied()
        return [{'job_id': payload['job_id'], 'computer': evidence['computer']}]
    rows = evidence['closed_jobs']
    if (set(evidence) != {'closed_jobs'} or not isinstance(rows, list) or not rows
            or rows[0]['job_id'] != payload['job_id']
            or [r['job_id'] for r in rows] != sorted(payload['history'])
            or not all(_valid_closed_record(r, payload['history']) for r in rows)
            or sorted(item for r in rows for item in r['lease_ids']) != payload['lease_ids']):
        raise denied()
    return rows


def validate_artifacts(root):
    """Retained records stay protected history after expiration and consumption."""
    io = control_module('setup_plans')
    uid = root.stat().st_uid
    repository = control_module('setup_jobs').SetupJobRepository(setup_settings(root))
    plans = {}
    def documents(name):
        directory = root/name
        if not directory.exists() and not directory.is_symlink(): return []
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700: raise denied()
        values = []
        for path in directory.iterdir():
            if name == QueueAdmissionReview.review_directory and path.name == '.pending':
                info = path.lstat()
                if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700: raise denied()
                for temporary in path.iterdir():
                    if not re.fullmatch('[0-9a-f]{32}\\.tmp', temporary.name): raise denied()
                    # A killed writer may leave partial bytes here. They are
                    # protected history, never a dispatch authorization.
                    io.private_read_bytes(temporary, owner_uid=uid)
                continue
            values.append((path, io.private_read(path, owner_uid=uid)))
        return values
    for path, value in documents(QueueAdmissionReview.plan_directory):
        sha = value.get('sha256')
        if (not isinstance(sha, str) or not re.fullmatch(SHA256_PATTERN, sha)
                or path.name != QueueAdmissionReview.prefix+sha+'.json'
                or set(value) != {'schema_version','operation','created_at','expires_at','payload','content_sha256','plan_id','sha256'}
                or type(value['schema_version']) is not int or value['schema_version'] != 1
                or value['operation'] != QueueAdmissionReview.operation or value['plan_id'] != path.stem
                or io.digest({k:v for k,v in value.items() if k not in ('plan_id','sha256')}) != sha
                or io.digest(value['payload']) != value['content_sha256']
                or value['payload'].get('purpose') != QueueAdmissionReview.purpose): raise denied()
        created, expires = (datetime.fromisoformat(value[k]) for k in ('created_at','expires_at'))
        if created.tzinfo is None or expires.tzinfo is None or expires-created != timedelta(minutes=30): raise denied()
        payload = value['payload']
        if (set(payload) != {'job_id','history','lease_ids','evidence','validator_sha256','purpose',
                             'execution_window_seconds','candidate','queue_validator_sha256'}
                or type(payload['execution_window_seconds']) is not int or payload['execution_window_seconds'] != 21600
                or not isinstance(payload['history'], dict) or not payload['history']
                or any(not isinstance(k,str) or Path(k).is_absolute() or '..' in Path(k).parts
                       or not isinstance(v,str) or not re.fullmatch(SHA256_PATTERN,v) for k,v in payload['history'].items())
                or not isinstance(payload['lease_ids'],list) or len(set(payload['lease_ids'])) != len(payload['lease_ids'])
                or any(not isinstance(x,str) or not re.fullmatch('[0-9a-f]{32}',x) for x in payload['lease_ids'])
                or any(not isinstance(payload[k],str) or not re.fullmatch(SHA256_PATTERN,payload[k])
                       for k in ('validator_sha256','queue_validator_sha256'))): raise denied()
        reference = payload['candidate']
        if (not isinstance(reference,dict) or set(reference) != {'job_id','request_sha256','status_sha256',
                                                              'plan_sha256','identities','source_sha256'}): raise denied()
        candidate = repository.get(reference['job_id'])
        initial = initial_candidate_status(candidate, setup_settings(root))
        if reference != {'job_id':candidate.job_id,'request_sha256':io.digest(candidate.request),
            'status_sha256':io.digest(initial),'plan_sha256':candidate.status['plan_sha256'],
            'identities':candidate.request['identities'],
            'source_sha256':candidate.request['plan']['payload'].get('source_sha256')}: raise denied()
        for record in covered_jobs(payload):
            old = repository.get(record['job_id'])
            if 'dns_review_sha256' in record and old.status.get('workflow', {}).get('current_phase') != 'final_dns':
                raise denied()
            QueueAdmissionReview.distinct_candidate(reference['identities'], old.request['identities'], record['computer'])
        plans[sha] = value
    for path, value in documents(QueueAdmissionReview.review_directory):
        sha = value.get('review_sha256')
        if (sha not in plans or path.name != plans[sha]['payload']['candidate']['job_id']+'.json'
                or set(value) != {'schema_version','purpose','candidate_job_id','review_sha256','confirmed_at','valid_until'}
                or type(value['schema_version']) is not int or value['schema_version'] != 1
                or value['candidate_job_id'] != plans[sha]['payload']['candidate']['job_id']
                or value['purpose'] != QueueAdmissionReview.purpose): raise denied()
        confirmed, until = (datetime.fromisoformat(value[k]) for k in ('confirmed_at','valid_until'))
        if (confirmed.tzinfo is None or until.tzinfo is None or until-confirmed != timedelta(hours=6)
                or not datetime.fromisoformat(plans[sha]['created_at']) <= confirmed < datetime.fromisoformat(plans[sha]['expires_at'])): raise denied()
    # The prepublication two-record prototype was never deployed.
    if (root/'setup-queue-admissions').exists() or (root/'setup-queue-admissions').is_symlink(): raise denied()
