"""Read-only admission evidence for a first join with no directory object."""
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex

from .setup_compat import control_module

DOMAIN_READY = 'domain.ready'
SYSTEM_AUTH = '/usr/sbin/system-auth'
ALT_11_AUTH = 'b73314aae70209d4ba9b89cc22c382143cc5f55a13fc7ce66ec3b93c1d203c18'
NATIVE_HASHES = {
    SYSTEM_AUTH: '0dbec9740439e08770c97f08d4a39535787d499538ac8b1b497f0e14627d7d9e',
    '/usr/sbin/control': '261d22ad03856fa8b6a041725e861dc80f7984be40163563393ce442687a9cd5',
    '/etc/control.d/facilities/system-auth': 'd3bf62ddaab8cf5d94f2341c4c4788b60a1cf81795dc81cbc51e81f6d5a87ef0',
    '/etc/control.d/functions': '662e9d26db9443d7cff29cebf6681ccfb74f6b387ccea9d62195f6ed939f96ae'}
LOCAL_TEMPLATES = {
    'system-auth-local': '962fabef9682f0ba7db5abe7bcc65c280f51514dfb3d8bea54bda3aa1478f7fd',
    'system-auth-use_first_pass-local': '233278bab33b730db765d6788ca3dfce2e3b327b00ca16f8366dc029ad65fcd0',
    'system-policy-local': '642826be8597811a1d6e2c7d6a77601676941df757eb9f8abe1cf13a99dede63'}
SYSV_HOOKS = {'sssd': '2eddd28fdd945c0db4ab0fe6c75d8f615e6c9bc64ad27824f74180a2f27abb85',
              'winbind': '8e1865d2b68392d0ce6f03b639e64be12485ea7e56acc7b813f9ddaf093eda64'}


def denied():
    return control_module('ad_directory').fail('setup_partial_state_unverified',
        'Partial local state, original identity or complete directory absence cannot be verified')


# Fixed callback paths for the read-only setup prologue and the first seven
# manual_preflight checks. A different task layout requires a fresh review.
SETUP_PROLOGUE = (
    'a02001b53aede56b', '54d81fdc3d993b10', '24a6b873509c4852', '58976148c48d1fe2',
    '16cefc22981d0056', 'af6f466d5b33a557', '552c14cffa19fe45', '93b3e6cd5495544c',
    '41d72c274552992c', 'df66124dc5280df7', 'aaceca57db640949', 'a73179392c553cc5',
    '57fcd8538dc16a43', 'd9d462849fe37dc0', '07d4f110a11168f0', 'f351d25e6dfabed3',
    '6d1613c15d62c524', 'c9c597a2ae402e6e')
BEFORE_NTP = ('ee9a5de75fdb29ed', 'a41ed09f9eb69947', '45f978a50d7dc07f', '81107a185149e118',
              'bca14023c843ed3b', '24ba0f78906fcb13', '0534827ee603aaba')
NTP_CHECK = 'task-64d891e3b687f77f'  # manual_preflight/tasks/main.yml:48


ENDPOINT = 'software.endpoint_agent'
# Reviewed complete preset. Each block specifies component, stage and role file.
# The left column decodes already sealed v1 journals. v2 uses the static label
# and relative source file only. Never infer a missing step from a later one.
CHECKPOINTS = """
@ domain.ready apply playbooks/03-configure-domain-workstation.yml
a02001b53aede56b Gathering Facts
@ domain.ready apply playbooks/tasks/configure_critical_phase.yml
54d81fdc3d993b10 Initialize structured configure result
24a6b873509c4852 Set configure phase to preflight
58976148c48d1fe2 Run component catalog preflight
@ domain.ready apply playbooks/tasks/configure_component_preflight.yml
16cefc22981d0056 Load the published component and artifact registry
af6f466d5b33a557 Derive the selected profile or single component from the validated registry
552c14cffa19fe45 Select published software keys and their approved roles
93b3e6cd5495544c Assert supported remote access profile
41d72c274552992c Require all selected artifact contracts to equal the published registry
df66124dc5280df7 Assert selected software catalog entries are enabled and complete
aaceca57db640949 Require CryptoPro license presence without exposing its value
a73179392c553cc5 Inspect selected package artifacts on the controller
57fcd8538dc16a43 Assert selected package artifacts are regular and checksum-valid
d9d462849fe37dc0 Read all selected controller RPM identities
07d4f110a11168f0 Assert all selected controller RPM identities before any component mutation
f351d25e6dfabed3 Record successful component catalog preflight
@ domain.ready apply playbooks/tasks/configure_critical_phase.yml
6d1613c15d62c524 Require the original managed system phase for the complete preset
c9c597a2ae402e6e Check Endpoint publication and campaign before the first change
@ software.endpoint_agent apply roles/software_endpoint_agent/tasks/preflight.yml
31736891f9303755 Check admission for this IP and the newest public kit
d1924f5e1821c3df Pin the approved publication for the system phase
3d54bedc5fcc2dc7 Require a clean installation before changing the workstation
@ domain.ready apply playbooks/tasks/configure_critical_phase.yml
e4e773badebaa8a8 Run manual preflight
@ domain.ready preflight roles/manual_preflight/tasks/main.yml
ee9a5de75fdb29ed Read ALT operating system metadata
a41ed09f9eb69947 Validate ALT Linux Workstation K 11.x release
45f978a50d7dc07f Read target UUID
81107a185149e118 Validate target UUID
bca14023c843ed3b Verify ansible passwordless sudo
24ba0f78906fcb13 Verify default route
0534827ee603aaba Validate default route
64d891e3b687f77f Verify time synchronization
c25a28d2f34e635c Validate time synchronization
1dfb70b2dcd4084a Verify AD LDAP SRV record
c8a162a87c32d1c1 Verify AD Kerberos SRV record
556606212fb73c82 Validate AD DNS
@ domain.ready apply playbooks/tasks/configure_critical_phase.yml
b4f48af1039ab293 Set configure phase to identity
e3a7aaaad3f07dc0 Run workstation identity
@ domain.ready identity roles/workstation_identity/tasks/main.yml
00ab41d08b13ed8a Validate requested hostname mode
bf6ce54e2180a464 Read current static hostname
5669092e8fec1857 Define accepted static hostname values for the approved workstation
cf2058addebf02ce Verify approved static hostname without changing it
a8109ec04dcdc3c4 Apply explicitly confirmed static hostname
4990801a83bc77b1 Read resulting static hostname
2b76c7b899a9b8fe Verify resulting static hostname
@ domain.ready apply playbooks/tasks/configure_critical_phase.yml
a15534373e9f2166 Prepare direct authenticated VNC policy before upgrade or join
@ remote.vnc_policy apply roles/remote_access_policy/tasks/main.yml
1f4525d85e80307d Require the internally claimed complete-workstation system phase
ba8e9a11007f053e Inspect fixed policy helper parent directories
0594d967cab7958c Require protected policy helper parent directories
0f2098bb0c98fa9e Create only the absent fixed policy helper directory
ef14961167aa5c64 Inspect the fixed policy helper before installation
559e958d4d9feb21 Reject an unowned policy helper collision
71ecb7020e1e3a82 Install the fixed private direct VNC policy helper
924dd0cf1fd67055 Apply only the exact freshly observed and claimed direct policy
e1618d57a48ebb69 Require verified direct policy preparation
@ domain.ready apply playbooks/tasks/configure_critical_phase.yml
e0d5467380849472 Set configure phase to upgrade
5b1793aed999172e Run prejoin upgrade
@ domain.ready upgrade roles/prejoin_upgrade/tasks/main.yml
99f06399b4e9f3aa Initialize deferred upgrade reboot decision
9a7ea4e3c749677b Read current ALT authentication scheme before upgrade
689b226768433273 Detect whether the workstation is already domain joined
136da758e88606fc Inspect APT source files before first join
1516e49297f07c47 Require regular root-owned APT source files
e59133cfaabe1f9d Select the approved p11 package mirror before first join
@ domain.ready download roles/prejoin_upgrade/tasks/main.yml
a9c7914abc8afd95 Refresh ALT package metadata before first domain join
@ domain.ready upgrade roles/prejoin_upgrade/tasks/main.yml
3be8f8abf2e42bb2 Check future Group Policy client compatibility before changing packages
@ domain.ready transaction roles/prejoin_upgrade/tasks/main.yml
813eaa9a9aee21e0 Perform the full ALT upgrade before first domain join
@ domain.ready upgrade roles/prejoin_upgrade/tasks/main.yml
88d4d0ecab1315b9 Request a deferred reboot after the full pre-join ALT upgrade
@ domain.ready apply playbooks/tasks/configure_critical_phase.yml
af78fb8ebee07653 Install KRFB only for the later genuine user phase
@ remote.krfb apply roles/remote_access_krfb/tasks/system.yml
1de691b6b72361e4 Require verified direct policy before installing the later user server
@ remote.krfb transaction roles/remote_access_krfb/tasks/system.yml
ec0f57ade099ab91 Install the fixed KRFB package without user autostart or launch
@ domain.ready apply playbooks/tasks/configure_critical_phase.yml
5b2ca56c6f2aae5c Run workstation base
@ system.base transaction roles/workstation_base/tasks/main.yml
aae3400924cce37c Install ALT domain prerequisites
@ system.base apply roles/workstation_base/tasks/main.yml
00d7bfa161895c3d Define supported Plasma desktop sessions
7ed94694ab0ccec5 Validate requested Plasma desktop session
0f93f3c6fd7afbda Check that requested Plasma session is installed
10ef925fea0ce453 Require requested Plasma session
8e4449ac8a641249 Create LightDM local configuration directory
39a261dcd3244443 Remove legacy forced Plasma X11 session configuration
1f8f9cc19bb5eda5 Select managed Plasma session in LightDM
@ domain.ready apply playbooks/tasks/configure_critical_phase.yml
bc50a8587eae3bf9 Set configure phase to network prerequisites
1af8fce9971ecbbc Run group policy prerequisites
@ domain.ready transaction roles/alt_group_policy_prerequisites/tasks/main.yml
e76e1874456286b3 Install the ALT Group Policy client before domain join
@ domain.ready network roles/alt_group_policy_prerequisites/tasks/main.yml
d465ce48bb435a43 Repair the installed GPO client before domain join
@ domain.ready network roles/alt_group_policy_compat/tasks/main.yml
b05f8296698112dd Check or repair the inspected gpupdate client baseline
5735ab09588eb5b5 Require verified gpupdate client compatibility
@ domain.ready apply playbooks/tasks/configure_critical_phase.yml
9343fea39eca7ad6 Build failed configure result
8851bfea633f7d7c Persist failed configure result
@ domain.ready apply playbooks/tasks/write_configure_result.yml
0df1c31dec416be0 Write structured configure result on controller
@ domain.ready apply playbooks/tasks/configure_critical_phase.yml
9812e887102e8882 Fail critical workstation configuration
""".strip()
FAILURE_GATES = {'preflight': '64d891e3b687f77f', 'upgrade': '3be8f8abf2e42bb2',
                 'network': '5735ab09588eb5b5'}
MUTABLE_TASKS = frozenset({
    '0f2098bb0c98fa9e', '71ecb7020e1e3a82', '924dd0cf1fd67055', 'e59133cfaabe1f9d',
    'ec0f57ade099ab91', 'aae3400924cce37c', '8e4449ac8a641249', '39a261dcd3244443',
    '1f8f9cc19bb5eda5', 'e76e1874456286b3', 'b05f8296698112dd',
})


def _checkpoints():
    for line in CHECKPOINTS.splitlines():
        if line.startswith('@ '):
            _, component, stage, source = line.split()
        else:
            legacy, label = line.split(' ', 1)
            yield legacy, component, stage, source, label


def _outcomes(key, legacy, phase):
    if legacy in (FAILURE_GATES[phase], '9812e887102e8882'):
        code = 'component_preflight_failed' if key[2] == 'preflight' else 'task_failed'
        return {(*key, 'task_failed', False, code)}
    if legacy == 'a8109ec04dcdc3c4':  # verify-only hostname, never rename
        return {(*key, 'task_skipped', False, 'skipped')}
    changed = legacy in ('813eaa9a9aee21e0', '0df1c31dec416be0')
    allowed = {(*key, 'task_ok', changed, 'ok')}
    if legacy in MUTABLE_TASKS:
        allowed.add((*key, 'task_ok', True, 'ok'))
    if legacy == '0f2098bb0c98fa9e':
        allowed.add((*key, 'task_skipped', False, 'skipped'))
    return allowed


def _endpoint_sequence(phase, semantic):
    checkpoint = control_module('setup_events').checkpoint_id if semantic else None
    tasks = list(_checkpoints())
    last = next(i for i, row in enumerate(tasks) if row[0] == FAILURE_GATES[phase])
    seen = set()
    for legacy, component, stage, source, label in tasks[:last+1] + tasks[-4:]:
        if component not in seen:
            seen.add(component)
            yield {(component, 'component', 'apply', 'component_start', False, 'started')}
        task = checkpoint(source, label) if semantic else 'task-' + legacy
        key = component, task, stage
        yield {(*key, 'task_start', False, 'started')}
        yield _outcomes(key, legacy, phase)


def _validate_endpoint(profile, result, events):
    phase = result['phase']
    if (profile.get('id') != 'workstation-full-v1' or profile.get('version') != 1
            or result.get('reboot_required') is not (phase == 'network')
            or len(events) < 2):
        raise denied()
    semantic = events[1]['task_id'] != 'task-' + SETUP_PROLOGUE[0]
    expected = list(_endpoint_sequence(phase, semantic))
    if len(events) != len(expected):
        raise denied()
    for row, allowed in zip(events, expected):
        value = tuple(row[k] for k in ('component_id', 'task_id', 'stage', 'type', 'changed', 'code'))
        if (type(row['changed']) is not bool or type(row['component_version']) is not int
                or row['component_version'] != 1 or value not in allowed):
            raise denied()


def _validate_ntp_failure(result, events, finalizers):
    expected = [('component', 'apply', 'component_start', False, 'started')]
    for stage, group in (('apply', SETUP_PROLOGUE), ('preflight', BEFORE_NTP)):
        for task in group:
            expected.extend([('task-'+task, stage, 'task_start', False, 'started'),
                             ('task-'+task, stage, 'task_ok', False, 'ok')])
    expected.extend([(NTP_CHECK, 'preflight', 'task_start', False, 'started'),
                     (NTP_CHECK, 'preflight', 'task_failed', False, 'component_preflight_failed')])
    for task in finalizers:
        expected.append((task, 'apply', 'task_start', False, 'started'))
        if task == finalizers[-1]:
            expected.append((task, 'apply', 'task_failed', False, 'task_failed'))
        else:
            expected.append((task, 'apply', 'task_ok', task == finalizers[-2], 'ok'))
    expected = [(DOMAIN_READY, *row) for row in expected]
    actual = [(e['component_id'], e['task_id'], e['stage'], e['type'], e['changed'], e['code']) for e in events]
    if (actual != expected or result.get('reboot_required') is not False
            or any(e['component_version'] != 1 for e in events)):
        raise denied()


def _permitted_origin(original, phase):
    if original.get('recovery_resolution') or original.get('partial_local_resolution'):
        return False
    binding = original.get('existing_assignment')
    proof = original.get('prejoin_retry')
    if binding is None:
        return proof is None
    # ClosedFailureEvidence independently reopens the entire NTP predecessor,
    # original review and its two leases before any live admission.
    return (phase == 'upgrade' and isinstance(proof, dict) and binding.get('revision') == 1
            and binding.get('result') == 'failed' and binding.get('run_id') == proof['failed_run_id']
            and proof.get('binding_sha256') == control_module('setup_plans').digest(binding)
            and 'result' in proof.get('evidence_sha256', {}) and bool(original.get('predecessor_job')))


def validate_prejoin_compatibility(original, result, events):
    """Recognize only the complete failed compatibility gate before first join.

    Task IDs bind the inspected deployed role/assert and its result-only rescue
    suffix. An unexpected task path, failure, missing event or join denies this
    narrow continuation; this classifier never probes or mutates a target.
    """
    early = result.get('phase') == 'upgrade'
    assertion = 'task-3be8f8abf2e42bb2' if early else 'task-5735ab09588eb5b5'
    phase = result.get('phase')
    finalizers = ('task-3bff097f8cfb64be', 'task-55f514a300181b34',
                  'task-0df1c31dec416be0', 'task-aa008671aca81205')
    if (original.get('engine_schema_version') != 2 or not _permitted_origin(original, phase)
            or original['computer'].get('exists') is not False or original['computer'].get('objects') != []
            or original['observed'].get('domain') != '' or original['observed'].get('trust') is not False
            or original['observed'].get('sssd') is not False or original['observed'].get('computer_identity') is not None
            or result.get('status') != 'failed' or phase not in ('preflight', 'upgrade', 'network')
            or (early and result.get('reboot_required') is not False)
            or result.get('recovered') is not False or result.get('retryable') is not False
            or result.get('components') != {} or result.get('verification',{}).get('group_policy') is not False
            or result.get('error',{}).get('code') != 'configure_critical_phase_failed'
            or not events or [e.get('sequence') for e in events] != list(range(1,len(events)+1))): raise denied()
    profile = original.get('profile', {})
    if ENDPOINT in profile.get('components', []):
        return _validate_endpoint(profile, result, events)
    if phase == 'preflight':
        return _validate_ntp_failure(result, events, finalizers)
    tasks = [e for e in events if e['type'].startswith('task_')]
    if (any(e['stage']=='domain_join' or e['component_id'] not in
            (DOMAIN_READY,'system.base','remote.vnc_policy','remote.krfb') for e in events)
            or any(e['type']=='task_unreachable' for e in tasks)
            or (early and any(e['stage']=='transaction' for e in tasks))
            or not any(e['type']=='task_ok' and e['stage']==('download' if early else 'transaction')
                       for e in tasks)): raise denied()
    failures = [e for e in tasks if e['type']=='task_failed']
    if (len(failures)!=2 or failures[0]['task_id']!=assertion or failures[0]['stage']!=phase
            or failures[0]['component_id']!=DOMAIN_READY or failures[0]['changed'] is not False): raise denied()
    suffix = [(assertion,'task_start',phase,False), (assertion,'task_failed',phase,False)]
    for task in finalizers:
        suffix += [(task,'task_start','apply',False),
                   (task,'task_failed' if task==finalizers[-1] else 'task_ok','apply',task==finalizers[-2])]
    tail = events[failures[0]['sequence']-2:]
    if ([(e['task_id'],e['type'],e['stage'],e['changed']) for e in tail] != suffix
            or any(e['component_id']!=DOMAIN_READY for e in tail)): raise denied()


class PrejoinCompatibilityHistory:
    """Trusted bridge for archival classification and separate fresh admission."""
    def __init__(self,settings,*,observer=None):
        self.settings=settings;self.observer=observer

    def validate(self,original,result,events):
        validate_prejoin_compatibility(original,result,events)

    def live(self,failed_run_id):
        if not isinstance(failed_run_id,str) or not re.fullmatch('setup-run-[0-9a-f]{32}',failed_run_id): raise denied()
        io=control_module('setup_plans');jobs=control_module('setup_jobs')
        run=io.private_read(self.settings.state_root/'setup-runs'/(failed_run_id+'.json'),owner_uid=jobs.service_uid(self.settings))
        candidates=[job for job in jobs.SetupJobRepository(self.settings).list()
                    if job.request['operation']=='full_setup' and job.status['plan_id']==run['plan_id']]
        if len(candidates)!=1: raise denied()
        from .setup_closed_failure import ClosedFailureEvidence
        closed=ClosedFailureEvidence(self.settings).load(candidates[0].job_id)
        if closed['failed_run_id']!=failed_run_id: raise denied()
        observer=self.observer or PartialLocalObserver(self.settings)
        return observer.observe(closed,mode='prejoin_local')


def directory_collisions(directory, hostname):
    ad = control_module('ad_directory')
    if not ad.HOST_RE.fullmatch(hostname): raise denied()
    short = ad.escape_filter(hostname)
    fqdn = ad.escape_filter(hostname+'.'+ad.DOMAIN)
    clauses = ['(sAMAccountName='+short+'$)', '(dNSHostName='+fqdn+')']
    clauses += ['(servicePrincipalName='+service+'/'+name+')'
                for service in ('HOST', 'RestrictedKrbHost') for name in (short, fqdn)]
    # LDAPTransport rejects nonzero/partial/budget responses; parse_ldif rejects
    # referrals and malformed records. Any returned object is a collision.
    entries = directory._query('(|'+''.join(clauses)+')', ('dn',))
    if any(set(entry) != {'dn'} or len(entry['dn']) != 1 for entry in entries): raise denied()
    for entry in entries: ad.text(entry, 'dn')
    return {'complete': True, 'matches': len(entries)}


def target_observe(settings, machine, request):
    probe = Path(__file__).with_name('partial_local_probe.py')
    from .fs import read_regular_bytes
    source = read_regular_bytes(probe, max_bytes=65536).decode('utf-8')
    address = str(ipaddress.ip_address(machine.ip))
    command = ['/usr/bin/ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
        '-o', 'ProxyCommand=none', '-o', 'IdentitiesOnly=yes', '-o', 'ConnectTimeout=10',
        '-o', 'UserKnownHostsFile='+str(settings.known_hosts_file), '-i', str(settings.private_key_file),
        'ansible@'+address, 'sudo -n /usr/bin/python3 -I -B -c '+shlex.quote(source)]
    rc, output, _ = control_module('ad_transport').bounded_run(command, environment=dict(os.environ),
        input_text=json.dumps(request), timeout=180)
    if rc: raise denied()
    return json.loads(output)


def _clean_install(native, mode, preflight):
    if not preflight or mode != 'prejoin_local' or native['services']['sssd']['load_state'] != 'not-found':
        return False
    # Before the upgrade, an ALT K 11.2 image can lack SSSD entirely.
    absent = ('/etc/pam.d/system-auth-sss', '/etc/pam.d/system-auth-use_first_pass-sss',
              '/etc/sssd/sssd.conf', '/etc/rc.d/init.d/sssd')
    service = native['services']['sssd']
    if (service != {'load_state':'not-found', 'active_state':'inactive', 'unit_file_state':'',
                    'drop_ins':[], 'fragment':None, 'package_absent':True}
            or service['package_absent'] is not True
            or any(native['files'].get(p) != {'present': False} for p in absent)):
        raise denied()
    for suffix in ('service', 'socket', 'timer'):
        records = [v for k, v in native['files'].items() if k.endswith('/sssd.'+suffix)]
        if records != [{'present': False}]:
            raise denied()
    return True


def validate_native(native, original, boot_id, mode, *, preflight=False):
    domain = control_module('ad_directory').DOMAIN
    expected_domain = domain if mode == 'partial_ad' else ''
    scheme = 'ad' if mode == 'partial_ad' else 'local'
    if (native.get('schema_version') != 1 or native.get('uuid') != original['machine']['uuid']
            or native.get('hostname') != original['machine']['hostname'] or native.get('boot_id') != boot_id
            or native.get('auth_scheme') != scheme or native.get('domain') != expected_domain
            or native.get('clock_synchronized') is not True or native.get('goa') != {'installed': False}
            or not re.fullmatch('[0-9a-f]{64}', native.get('local_accounts_sha256', ''))): raise denied()
    clean = _clean_install(native, mode, preflight)
    tools = {**NATIVE_HASHES, SYSTEM_AUTH: ALT_11_AUTH} if clean else NATIVE_HASHES
    for path, sha in tools.items():
        record = native.get('tools', {}).get(path, {})
        if (record.get('present') is not True or record.get('kind') != 'file' or record.get('sha256') != sha
                or record.get('uid') != 0 or record.get('gid') != 0 or record.get('mode') != 0o755): raise denied()
    files = native['files']
    if files.get('/etc/krb5.keytab') != {'present': False}: raise denied()
    for name, sha in LOCAL_TEMPLATES.items():
        record = files.get('/etc/pam.d/'+name, {})
        if (record.get('present') is not True or record.get('kind') != 'file' or record.get('sha256') != sha
                or record.get('uid') != 0 or record.get('gid') != 0 or record.get('mode') != 0o644): raise denied()
    links = {'system-auth': 'system-auth-sss', 'system-auth-use_first_pass': 'system-auth-use_first_pass-sss',
             'system-policy': 'system-policy-remote'} if mode == 'partial_ad' else {
             'system-auth': 'system-auth-local', 'system-auth-use_first_pass': 'system-auth-use_first_pass-local',
             'system-policy': 'system-policy-local'}
    for name, target in links.items():
        record = files.get('/etc/pam.d/'+name, {})
        if (record.get('present') is not True or record.get('kind') != 'symlink'
                or record.get('uid') != 0 or record.get('target') != target): raise denied()
    admin = native.get('local_admin', {})
    if (admin.get('login') != 'ansible' or admin.get('sudo') is not True
            or any(type(admin.get(k)) is not int or admin[k] <= 0 for k in ('uid', 'gid'))): raise denied()
    if set(native.get('services', {})) != {'sssd', 'winbind'}: raise denied()
    for name, service in native['services'].items():
        if clean and name == 'sssd':
            continue
        if (service.get('load_state') != 'loaded' or service.get('active_state') != 'inactive'
                or service.get('unit_file_state') != 'disabled' or service.get('drop_ins') != []): raise denied()
        hook = files.get('/etc/rc.d/init.d/'+name, {'present': False})
        if hook.get('present') and (hook.get('kind') != 'file' or hook.get('uid') != 0 or hook.get('gid') != 0
                or hook.get('mode') != 0o755 or hook.get('sha256') != SYSV_HOOKS[name]): raise denied()
        # Only the packaged compatibility hook with an already disabled,
        # inactive native service is supported; sockets/timers remain excluded.
        if any(record.get('present') for path, record in files.items()
               if path.endswith(('/'+name+'.socket', '/'+name+'.timer'))): raise denied()


def validate_evidence(closed, fresh, *, mode):
    original = closed['original']
    if mode=='prejoin_local':
        validate_prejoin_compatibility(original,closed['result'],[
            json.loads(raw) for path,raw in sorted(closed['files'].items()) if '/events/' in path])
    elif closed['result']['phase']!='domain_join': raise denied()
    if (fresh['machine'] != original['machine'] or fresh['ssh_binding'] != original['ssh_binding']
            or fresh['ou_identity'] != original['ou_identity'] or fresh['user'].get('state') != 'enabled'
            or any(fresh['user'].get(k) != original['user'].get(k) for k in ('object_guid', 'object_sid', 'upn', 'login'))
            or original['observed']['domain'] != '' or original['observed']['trust'] is not False
            or original['computer']['objects'] != []
            or fresh['computer'].get('exists') is not False or fresh['computer'].get('objects') != []
            or not control_module('component_verification').package_health_ready(fresh)
            or not control_module('setup_jobs').UUID.fullmatch(fresh['boot_id'])): raise denied()
    observed, partial = fresh['observed'], fresh['partial_local']
    if (partial['mode'] != mode or partial['directory_uri'] != original['prerequisites']['directory_uri']
            or observed.get('uuid') != original['machine']['uuid'] or observed.get('hostname') != original['machine']['hostname']
            or observed.get('domain') != (control_module('ad_directory').DOMAIN if mode == 'partial_ad' else '')
            or observed.get('trust') is not False or observed.get('local_duplicate') is not False
            or observed.get('computer_identity') is not None
            or partial['quiet'] != dict(uuid=original['machine']['uuid'], hostname=original['machine']['hostname'],
                                       credentials_absent=True, processes_absent=True)
            or any(partial['quiet'].get(k) is not True for k in ('credentials_absent', 'processes_absent'))
            or partial['collisions'] != {'complete': True, 'matches': 0}
            or partial['collisions']['complete'] is not True or type(partial['collisions']['matches']) is not int): raise denied()
    runtime = fresh['user_runtime']
    unresolved = (runtime.get('uid') is None and runtime.get('gid') is None
                  and runtime.get('home_exists') is False and runtime.get('home_safe') is False)
    if (set(runtime) != {'login', 'uid', 'gid', 'home_exists', 'home_safe'} or runtime['login'] != original['user']['login']
            or not unresolved and (any(type(runtime[k]) is not int or runtime[k] <= 0 for k in ('uid', 'gid'))
                                   or type(runtime['home_exists']) is not bool or runtime['home_safe'] is not True)): raise denied()
    validate_native(partial['native'], original, fresh['boot_id'], mode,
                    preflight=closed['result']['phase'] in ('preflight','upgrade'))
    return fresh


class PartialLocalObserver:
    def __init__(self, settings, *, setup=None, target_probe=None, quiet_probe=None, package_probe=None,
                 collision_query=None, directory_uri=None):
        self.settings = settings
        self.setup = setup or control_module('setup').SetupService(settings)
        runtime = control_module('setup_runtime').SetupRuntime(settings)
        self.target_probe = target_probe or (lambda machine, request: target_observe(settings, machine, request))
        self.quiet_probe = quiet_probe or runtime.probe_prejoin
        self.package_probe = package_probe or control_module('component_probe').ComponentProbe(settings)
        self.collision_query = collision_query or (lambda hostname: directory_collisions(self.setup.directory, hostname))
        self.directory_uri = directory_uri or control_module('ad_transport').DirectoryConfig.load().uri

    def observe(self, closed, *, mode):
        try:
            return self._observe(closed, mode)
        except Exception:
            raise denied() from None

    def _observe(self, closed, mode):
        if mode not in ('partial_ad', 'local', 'prejoin_local'): raise denied()
        original = closed['original']
        if (original['observed']['domain'] != '' or original['observed']['trust'] is not False
                or original['computer']['exists'] is not False or original['computer']['objects'] != []
                or self.directory_uri != original['prerequisites']['directory_uri']): raise denied()
        # Complete event validation occurred in ClosedFailureEvidence; require
        # that the recorded failure really reached the protected join stage.
        events = [json.loads(raw) for path, raw in sorted(closed['files'].items()) if '/events/' in path]
        if mode=='prejoin_local': validate_prejoin_compatibility(original,closed['result'],events)
        elif (closed['result']['phase']!='domain_join' or not any(event.get('component_id') == DOMAIN_READY
                and event.get('stage') == 'domain_join' for event in events)): raise denied()
        machine = self.setup.machines.resolve(original['machine']['uuid'])
        identity = {'uuid': machine.uuid, 'hostname': machine.hostname, 'ip': machine.ip,
                    'registration_sha256': control_module('setup_plans').digest(machine.raw)}
        if machine.registration_state != 'ready' or identity != original['machine']: raise denied()
        user = self.setup.directory.user(original['user']['login'])
        if user.get('state') != 'enabled' or any(user.get(k) != original['user'].get(k)
                for k in ('object_guid', 'object_sid', 'upn', 'login')): raise denied()
        ous = [entry for entry in self.setup.directory.ous() if entry['dn'].casefold() == original['computer_ou'].casefold()]
        if original['computer_ou'] not in self.setup.approved_ous or ous != [original['ou_identity']]: raise denied()
        binding = control_module('component_probe').ssh_binding(self.settings, machine)
        if binding != original['ssh_binding']: raise denied()
        collisions = self.collision_query(machine.hostname)
        if collisions != {'complete': True, 'matches': 0} or type(collisions['matches']) is not int: raise denied()
        computer = self.setup.directory.computer(machine.hostname)
        observed = self.setup.probe(machine, user)
        if (computer.get('exists') is not False or computer.get('objects') != []
                or observed.get('uuid') != machine.uuid or observed.get('hostname') != machine.hostname
                or observed.get('domain') != (control_module('ad_directory').DOMAIN if mode == 'partial_ad' else '')
                or observed.get('trust') is not False or observed.get('local_duplicate') is not False
                or observed.get('computer_identity') is not None): raise denied()
        quiet = self.quiet_probe(machine, closed['configuration_run_id'])
        if quiet != {'uuid': machine.uuid, 'hostname': machine.hostname,
                      'credentials_absent': True, 'processes_absent': True}: raise denied()
        facts = self.package_probe.observe(machine, user, original['components'],
            profile_id=original['profile']['id'], allow_unresolved=True)
        verification = control_module('component_verification')
        if (not verification.valid_evidence(facts, allow_unresolved=True) or not verification.package_health_ready(facts)
                or facts['machine']['uuid'] != machine.uuid or facts['machine']['hostname'] != machine.hostname
                or facts['machine']['os_id'] != 'alt-kworkstation-11' or facts['user']['login'] != user['login']
                or (facts['user']['uid'] is not None and facts['user']['home_safe'] is not True)): raise denied()
        preflight = closed['result']['phase'] in ('preflight','upgrade')
        request = {'schema_version': 2 if preflight else 1, 'uuid': machine.uuid, 'hostname': machine.hostname,
                   'domain': control_module('ad_directory').DOMAIN, 'workgroup': original['request']['workgroup']}
        native = self.target_probe(machine, request)
        validate_native(native, original, facts['machine']['boot_id'], mode, preflight=preflight)
        fresh = {'machine': identity, 'user': user, 'ou_identity': ous[0], 'computer': computer,
            'observed': observed, 'ssh_binding': binding, 'package_manager': facts['package_manager'],
            'boot_id': facts['machine']['boot_id'], 'user_runtime': facts['user'],
            'partial_local': {'mode': mode, 'quiet': quiet, 'native': native, 'collisions': collisions,
                              'directory_uri': self.directory_uri}}
        return validate_evidence(closed, fresh, mode=mode)
