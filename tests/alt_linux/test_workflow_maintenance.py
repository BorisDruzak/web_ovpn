"""Fresh controller-only coverage includes late phases without replay authority."""
import copy
from datetime import timedelta

import pytest

from alt_deploy.errors import ControlError
from alt_deploy.setup_plans import private_read
from alt_deploy_backup.setup_compat import history_fingerprint
from test_workflow_closed_evidence import closed_workflow
from test_setup_phases import phase_job
from test_full_workflow_binding import full_setup
from test_component_catalog import project


@pytest.fixture
def workflow_maintenance(closed_workflow):
    from alt_deploy_backup.setup_workflow_maintenance import WorkflowMaintenanceCoverage
    store,jobs,job,setup,run,claim=closed_workflow
    original=job.request['plan']['payload'];ready=claim['readiness']
    facts={'machine':original['machine'],'user':original['user'],'ou_identity':original['ou_identity'],
        'computer':run['computer'],'observed':dict(original['observed'],uuid=job.machine_uuid,
            hostname=original['machine']['hostname'],domain='sosnadmin.local',trust=True,sssd=True,user_lookup=True,local_duplicate=False,
            computer_identity=dict(run['computer']['objects'][0],sam_account_name=original['machine']['hostname']+'$')),
        'ssh_binding':original['ssh_binding'],
        'package_manager':{k:True for k in ('processes_absent','remote_execution_absent','locks_clear','database_readable','dependencies_healthy')},
        'boot_id':ready['observation']['boot_id'],'user_runtime':{'login':original['user']['login'],
            'uid':ready['scope']['uid'],'gid':ready['scope']['gid'],'home_exists':True,'home_safe':True}}
    quiet={'schema_version':1,'machine_uuid':job.machine_uuid,'hostname':original['machine']['hostname'],
           'boot_id':facts['boot_id'],'quiet':True}
    date=[setup.clock()]
    review=WorkflowMaintenanceCoverage(setup.settings,clock=lambda:date[0],observer=lambda j:copy.deepcopy(facts),
        quiet=lambda j:copy.deepcopy(quiet))
    return review,store,jobs,job,setup,facts,quiet,date


def test_late_phase_maintenance_preserves_unknown_and_completed_domain_history(workflow_maintenance):
    review,store,jobs,job,setup,facts,quiet,date=workflow_maintenance
    before={k:v for k,v in history_fingerprint(setup.settings.state_root).items() if not k.startswith('setup-maintenance-')}
    plan=review.plan();assert plan['schema_version']==3
    receipt=review.confirm(plan['plan_id'],plan['sha256'])
    assert receipt['purpose']=='controller_maintenance_only'
    assert review.exclusions(plan['sha256'])=={'job_ids':{job.job_id},'lease_ids':set()}
    after={k:v for k,v in history_fingerprint(setup.settings.state_root).items() if not k.startswith('setup-maintenance-')}
    assert before==after and jobs.get(job.job_id).state=='unknown_requires_review'
    assert store.records(job)['user']['result']['result']['status']=='outcome_unverified'


@pytest.mark.parametrize('fault',['live_target','changed_computer','changed_history','expired'])
def test_maintenance_requires_fresh_identity_quiet_processes_and_original_ttl(workflow_maintenance,fault):
    review,store,jobs,job,setup,facts,quiet,date=workflow_maintenance
    plan=review.plan()
    if fault=='live_target':quiet['quiet']=False
    elif fault=='changed_computer':facts['computer']['objects'][0]['object_guid']='99999999-2222-3333-4444-555555555555'
    elif fault=='expired':date[0]+=timedelta(minutes=31)
    else:
        path=job.job_dir/'execution.json';path.write_bytes(path.read_bytes()+b' ')
    with pytest.raises(ControlError):review.confirm(plan['plan_id'],plan['sha256'])


def test_existing_native_entrypoint_dispatches_schema_three_without_extending_its_ttl(workflow_maintenance,monkeypatch):
    from alt_deploy_backup.setup_maintenance_review import MaintenanceReview
    from alt_deploy_backup.setup_workflow_closed import ClosedWorkflowEvidence
    from alt_deploy_backup.setup_compat import validate_ledger
    review,store,jobs,job,setup,facts,quiet,date=workflow_maintenance
    plan=review.plan()
    monkeypatch.setattr('alt_deploy_backup.setup_maintenance_coverage.native_observe',lambda *a,**k:copy.deepcopy(facts))
    monkeypatch.setattr(ClosedWorkflowEvidence,'quiet',lambda self,j:copy.deepcopy(quiet))
    native=MaintenanceReview(setup.settings,clock=lambda:date[0])
    receipt=native.confirm(plan['plan_id'],plan['sha256'])
    assert receipt['schema_version']==3
    assert native.exclusions(plan['sha256'])=={'job_ids':{job.job_id},'lease_ids':set()}
    validate_ledger(setup.settings.state_root)
    date[0]+=timedelta(hours=7)
    with pytest.raises(ControlError):native.exclusions(plan['sha256'])


def test_retained_v2_validator_names_survive_additive_native_code_shipping():
    from alt_deploy_backup.setup_compat import MAINTENANCE_V2_MODULES,MAINTENANCE_MODULES,valid_validator_catalog
    old={key:'1'*64 for key in MAINTENANCE_V2_MODULES}
    assert valid_validator_catalog(old)
    assert valid_validator_catalog({key:'2'*64 for key in MAINTENANCE_MODULES})
    assert not valid_validator_catalog(dict(old,untrusted_python_module='3'*64))
    old.pop(next(iter(old)))
    assert not valid_validator_catalog(old)


def test_offline_history_is_bound_to_one_live_late_phase(workflow_maintenance,monkeypatch):
    from types import SimpleNamespace
    from alt_deploy_backup.setup_queue_review import QueueAdmissionReview
    from alt_deploy_backup.setup_workflow_maintenance import validate_payload
    review,_,_,job,_,_,quiet,_=workflow_maintenance
    repo,closed,leases=review._discover()
    old=SimpleNamespace(job_id='job-20240101T000000Z-12345678')
    historical=dict(job_id=old.job_id,kind='closed_full_failure',failed_run_id='setup-run-'+'a'*32,
        configuration_run_id='b'*32,history_sha256='a'*64,lease_ids=['1'*32,'2'*32],manifest={})
    original=repo.get
    monkeypatch.setattr(repo,'get',lambda key:old if key==old.job_id else original(key))
    monkeypatch.setattr(review,'_discover',lambda:(repo,[historical,*closed],historical['lease_ids']+leases))
    def archived(self,previous,candidate):
        assert previous==old
        assert candidate.job_id==job.job_id
        return dict(job_id=old.job_id,history_sha256=historical['history_sha256'],
                    lease_ids=historical['lease_ids'],computer={'objects':[]})
    monkeypatch.setattr(QueueAdmissionReview,'foreign_history',archived)
    observed=[]
    observe=review.observer
    def live(current):
        observed.append(current.job_id)
        return observe(current)
    monkeypatch.setattr(review,'observer',live)
    payload=review._snapshot_all()
    assert observed==[job.job_id]
    assert [r['mode'] for r in payload['covered']]==['foreign_history','phase_joined']
    for key in ('anchor_job_id','history_sha256','lease_ids','job_id'):
        invalid=copy.deepcopy(payload)
        invalid['covered'][0]['evidence'][key]=None
        with pytest.raises(ControlError):
            validate_payload(invalid)
    quiet['quiet']=False
    with pytest.raises(ControlError):
        review._snapshot_all()


def test_late_phase_maintenance_plan_accepts_large_retained_history(workflow_maintenance, monkeypatch):
    from alt_deploy.setup_plans import digest
    import alt_deploy_backup.setup_maintenance_coverage as module
    history = {f'jobs/retained-job/events/{index:08d}.json': digest({'index': index})
               for index in range(5000)}
    monkeypatch.setattr(module, 'history_fingerprint', lambda _: dict(history))
    review = workflow_maintenance[0]
    plan = review.plan()
    assert (review.plans/(plan['plan_id']+'.json')).stat().st_size <= review.io.MAX_STATE_BYTES
    review.confirm(plan['plan_id'], plan['sha256'])
    history[next(iter(history))] = 'e'*64
    with pytest.raises(ControlError): review.exclusions(plan['sha256'])


@pytest.mark.parametrize('fault',['none','history','identity','unconfirmed','live_child','young','user'])
def test_archived_dns_requires_bound_live_confirmation(workflow_maintenance,monkeypatch,fault):
    from alt_deploy_backup import setup_workflow_maintenance as module
    from alt_deploy_backup.setup_workflow_closed import ClosedWorkflowEvidence
    review,_,_,job,_,facts,quiet,date=workflow_maintenance
    repo,rows,leases=review._discover()
    row=rows[0]
    row['phase']='user' if fault=='user' else 'final_dns'
    date[0]=review.jobs.timestamp(job.status['updated_at'])+timedelta(seconds=1)
    monkeypatch.setattr(review,'_discover',lambda:(repo,rows,leases))
    plan=review.plan()
    if fault!='unconfirmed':
        review.confirm(plan['plan_id'],plan['sha256'])
    date[0]+=timedelta(hours=12 if fault=='young' else 25)
    if fault in ('young','user'):
        assert review._snapshot_all()['covered'][0]['mode']=='phase_joined'
        return
    review.observer=review.quiet=lambda *_:pytest.fail('contacted historical target')
    if fault=='history':
        row['history_sha256']='a'*64
    current={k:copy.deepcopy(facts[k]) for k in ('machine','computer','ou_identity','user')}
    if fault=='identity':
        current['user']['state']='disabled'
    def identity(settings,job,*,identity_only):
        assert identity_only
        return current
    def children(self,job,*,require_dns):
        assert require_dns
        if fault=='live_child':
            raise module.denied()
    monkeypatch.setattr(module,'native_observe',identity)
    monkeypatch.setattr(ClosedWorkflowEvidence,'children_quiet',children)
    if fault!='none':
        with pytest.raises(ControlError):
            review.plan()
        return
    new=review.plan()
    item=review._protected_plan(new['plan_id'],new['sha256'])[0]['payload']['covered'][0]
    assert item['mode']=='phase_archived_dns'
    assert item['process_evidence']['live_review_sha256']==plan['sha256']
    review.confirm(new['plan_id'],new['sha256'])
    assert review.exclusions(new['sha256'])['job_ids']=={job.job_id}
    with pytest.raises(ControlError):
        review.exclusions(plan['sha256'])


@pytest.mark.parametrize('closed_workflow', ['final_dns'], indirect=True)
@pytest.mark.parametrize('fault', ['none', 'missing', 'ssh', 'ip', 'identity', 'process', 'young'])
def test_queue_and_followup_revalidate_separate_archived_dns(workflow_maintenance, monkeypatch, fault):
    from alt_deploy.setup_plans import SetupPlanStore
    from alt_deploy_backup import setup_workflow_maintenance as module
    from alt_deploy_backup.setup_phase_admission import PhaseAdmissionReview
    from alt_deploy_backup.setup_queue_review import QueueAdmissionReview, validate_artifacts
    from alt_deploy_backup.setup_workflow_closed import ClosedWorkflowEvidence
    review, _, jobs, old, setup, facts, _, date = workflow_maintenance
    date[0] = review.jobs.timestamp(old.status['updated_at']) + timedelta(seconds=1)
    plan = review.plan()
    if fault != 'missing':
        review.confirm(plan['plan_id'], plan['sha256'])
    date[0] += timedelta(hours=12 if fault == 'young' else 25)
    payload = copy.deepcopy(old.request['plan']['payload'])
    payload['machine'].update(uuid='22222222-3333-4444-5555-666666666666', hostname='alt-t2-pc2')
    if fault != 'ip':
        payload['machine']['ip'] = '192.168.101.248'
    if fault != 'ssh':
        payload['ssh_binding']['host_public_sha256'] = '3'*64
    payload['request'].update(machine_uuid=payload['machine']['uuid'], final_hostname='alt-t2-pc2')
    payload['computer'] = {'hostname': 'alt-t2-pc2', 'exists': False, 'objects': []}
    candidate = SetupPlanStore(setup.settings.state_root, clock=review.clock).create(payload)
    jobs = review.jobs.SetupJobRepository(setup.settings, clock=review.clock)
    target = jobs.submit(candidate, operation='full_setup')
    current = {k:copy.deepcopy(facts[k]) for k in ('machine','computer','ou_identity','user')}
    if fault == 'identity':
        current['user']['state'] = 'disabled'

    def observe(settings, job, *, identity_only):
        assert identity_only
        return current

    def children(self, job, *, require_dns):
        assert require_dns
        if fault == 'process':
            raise module.denied()

    monkeypatch.setattr(module, 'native_observe', observe)
    monkeypatch.setattr(ClosedWorkflowEvidence, 'children_quiet', children)
    queue = QueueAdmissionReview(setup.settings, clock=review.clock,
                                 observer=lambda *_:pytest.fail('contacted historical target'))
    if fault == 'young':
        assert queue.foreign_history(old, target) is None
        return
    if fault != 'none':
        with pytest.raises(ControlError):
            queue.admit_candidate(target.job_id)
        return
    assert queue.admit_candidate(target.job_id) == {'job_ids': {old.job_id}, 'lease_ids': set()}
    validate_artifacts(setup.settings.state_root)
    phase = PhaseAdmissionReview(setup.settings, clock=review.clock, observer=queue.observer)
    assert phase._closed(old, target)[0] == []
    current['user']['state'] = 'disabled'
    with pytest.raises(ControlError):
        phase._closed(old, target)
    assert jobs.get(old.job_id).state == 'unknown_requires_review'
