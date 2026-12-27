from __future__ import annotations

import json
import os
import re
import subprocess
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from .config import Settings
from .errors import ControlError
from .jsonio import atomic_write_json, read_json
from .vault import VaultHealthChecker

if TYPE_CHECKING:
    from .registry import MachineRepository


REQUEST_FIELDS = frozenset(
    {
        "machine_uuid",
        "final_hostname",
        "hostname_mode",
        "profile",
        "domain",
        "realm",
        "workgroup",
        "computer_ou",
        "domain_test_user",
    }
)
PROFILE_FIELDS = frozenset(
    {"software_profile", "remote_access_profile", "assigned_domain_user"}
)
SOFTWARE_PROFILES = frozenset({"base", "core-apps"})
REMOTE_ACCESS_PROFILES = frozenset({"none", "krfb"})
KRFB_NETWORK_CONFIRMATION_VARIABLE = (
    "ALT_DEPLOY_KRFB_TCP_5900_RESTRICTED_CONFIRMED"
)
KRFB_ANSIBLE_CONFIRMATION_VARIABLE = (
    "alt_deploy_krfb_tcp_5900_restricted_confirmed"
)
CONFIGURE_RESULT_FIELDS = frozenset(
    {
        "schema_version",
        "machine_uuid",
        "hostname",
        "profile",
        "status",
        "phase",
        "retryable",
        "recovered",
        "reboot_required",
        "error",
        "components",
        "verification",
    }
)
LEGACY_CONFIGURE_RESULT_FIELDS = frozenset(
    {
        "machine_uuid",
        "hostname",
        "profile",
        "domain",
        "already_joined",
        "reboot_required",
        "verification",
    }
)
CONFIGURE_RESULT_STATUSES = frozenset({"successful", "degraded", "failed"})
CONFIGURE_RESULT_PHASES = frozenset(
    {
        "preflight",
        "identity",
        "upgrade",
        "network",
        "domain_join",
        "domain_core_verify",
        "components",
        "finalize",
    }
)
CONFIGURE_ERROR_FIELDS = frozenset({"code", "class", "safe_message"})

# Match AD lookup and standalone recovery collectors; keep the NetBIOS limit.
HOSTNAME_RE = re.compile(r"^(?=.{1,15}$)(lin|alt|win|deb)-[a-z]+[0-9]?-(pc[1-9][0-9]*)$")
HOSTNAME_MODES = frozenset({"verify", "change_confirmed"})
UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
    r"[0-9a-f]{4}-[0-9a-f]{12}$"
)
DOMAIN_USER_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
DOMAIN_USER_UPN_RE = re.compile(
    r"^[a-z0-9][a-z0-9._-]{0,62}@sosnadmin\.local$"
)
CONFIGURE_ERROR_CODE_RE = re.compile(r"^[a-z][a-z0-9_]{1,79}$")
CONFIGURE_ERROR_CLASS_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,127}$")
CONFIGURE_ERROR_SAFE_MESSAGE_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9 .,;:()/_-]{0,239}$"
)


def _invalid_request(message: str) -> ControlError:
    return ControlError(
        code="configure_request_invalid",
        message=message,
        exit_code=4,
    )


def _hostname_invalid(message: str) -> ControlError:
    return ControlError(code="hostname_invalid", message=message, exit_code=4)


def _required_string(payload: Mapping[str, object], field: str) -> str:
    value = payload[field]
    if not isinstance(value, str):
        raise _invalid_request(f"Configure request field {field} must be text")

    normalized = value.strip()
    if not normalized:
        raise _invalid_request(f"Configure request field {field} is required")

    return normalized


def _krfb_network_restriction_confirmed() -> bool:
    return os.environ.get(KRFB_NETWORK_CONFIRMATION_VARIABLE, "false") == "true"


def historical_setup_request(payload, *, expected_uuid):
    """Parse a SHA-validated historical profile; never use it as a current role map."""
    catalog = None
    if payload.get('engine_schema_version') == 2:
        from types import SimpleNamespace
        from .component_catalog import ID_RE
        profile = payload.get('profile', {})
        if (not isinstance(profile.get('id'), str) or not ID_RE.fullmatch(profile['id'])
                or type(profile.get('version')) is not int or profile['version'] < 1
                or profile['id'] != payload['request'].get('software_profile')
                or not re.fullmatch('[0-9a-f]{64}', str(payload.get('catalog_sha256', '')))):
            raise _invalid_request('Historical catalog profile is invalid')
        catalog = SimpleNamespace(profiles=lambda: [profile])
    return ConfigureRequest.from_mapping(payload['request'], expected_uuid=expected_uuid, catalog=catalog)


def _read_configure_result(
    payload: object,
    request: "ConfigureRequest",
) -> dict[str, object]:
    if not isinstance(payload, Mapping):
        raise ValueError("Configure result must be a mapping")

    result = dict(payload)
    fields = set(result)
    if fields == LEGACY_CONFIGURE_RESULT_FIELDS:
        if (
            result["machine_uuid"] != request.machine_uuid
            or result["hostname"] != request.final_hostname
            or result["profile"] != request.profile
            or result["domain"] != request.domain
            or type(result["already_joined"]) is not bool
            or type(result["reboot_required"]) is not bool
            or not isinstance(result["verification"], Mapping)
        ):
            raise ValueError("Legacy configure result is invalid")
        return result

    if fields != CONFIGURE_RESULT_FIELDS:
        raise ValueError("Configure result fields are invalid")
    if (
        type(result["schema_version"]) is not int
        or result["schema_version"] != 1
        or result["machine_uuid"] != request.machine_uuid
        or result["hostname"] != request.final_hostname
        or result["profile"] != request.profile
        or not isinstance(result["status"], str)
        or result["status"] not in CONFIGURE_RESULT_STATUSES
        or not isinstance(result["phase"], str)
        or result["phase"] not in CONFIGURE_RESULT_PHASES
        or any(
            type(result[field]) is not bool
            for field in ("retryable", "recovered", "reboot_required")
        )
        or not isinstance(result["components"], Mapping)
        or not isinstance(result["verification"], Mapping)
    ):
        raise ValueError("Configure result is invalid")

    error = result["error"]
    if result["status"] != "failed":
        if error is not None:
            raise ValueError("Configure result error is invalid")
    elif (
        not isinstance(error, Mapping)
        or set(error) != CONFIGURE_ERROR_FIELDS
        or not isinstance(error["code"], str)
        or not CONFIGURE_ERROR_CODE_RE.fullmatch(error["code"])
        or not isinstance(error["class"], str)
        or not CONFIGURE_ERROR_CLASS_RE.fullmatch(error["class"])
        or not isinstance(error["safe_message"], str)
        or not CONFIGURE_ERROR_SAFE_MESSAGE_RE.fullmatch(error["safe_message"])
    ):
        raise ValueError("Configure result error is invalid")

    return result


@dataclass(frozen=True)
class ConfigureRequest:
    machine_uuid: str
    final_hostname: str
    hostname_mode: str
    profile: str
    domain: str
    realm: str
    workgroup: str
    computer_ou: str
    domain_test_user: str
    software_profile: str = "base"
    remote_access_profile: str = "none"
    assigned_domain_user: str | None = None

    @classmethod
    def from_mapping(
        cls,
        payload: Mapping[str, object],
        *,
        expected_uuid: str,
        catalog=None,
    ) -> "ConfigureRequest":
        payload_keys = set(payload)
        if payload_keys not in (REQUEST_FIELDS, REQUEST_FIELDS | PROFILE_FIELDS):
            raise _invalid_request("Configure request fields are not allowed")

        expected = expected_uuid.strip().lower()
        machine_uuid = _required_string(payload, "machine_uuid").lower()
        if not UUID_RE.fullmatch(machine_uuid) or machine_uuid != expected:
            raise _invalid_request("Configure request UUID is invalid")

        final_hostname = _required_string(payload, "final_hostname").lower()
        if not HOSTNAME_RE.fullmatch(final_hostname):
            raise _hostname_invalid("Configure hostname is invalid")

        hostname_mode = _required_string(payload, "hostname_mode").lower()
        if hostname_mode not in HOSTNAME_MODES:
            raise _invalid_request("Configure hostname mode is unsupported")

        profile = _required_string(payload, "profile").lower()
        domain = _required_string(payload, "domain").lower()
        realm = _required_string(payload, "realm").upper()
        workgroup = _required_string(payload, "workgroup").upper()
        computer_ou = _required_string(payload, "computer_ou")
        domain_test_user = _required_string(payload, "domain_test_user").lower()
        if payload_keys == REQUEST_FIELDS:
            software_profile = "base"
            remote_access_profile = "none"
            assigned_domain_user = None
        else:
            software_profile = _required_string(payload, "software_profile").lower()
            remote_access_profile = _required_string(
                payload, "remote_access_profile"
            ).lower()
            if (
                software_profile not in (SOFTWARE_PROFILES if catalog is None else
                                         {p['id'] for p in catalog.profiles()})
                or remote_access_profile not in REMOTE_ACCESS_PROFILES
            ):
                raise _invalid_request("Configure profile is unsupported")
            if software_profile=='workstation-full-v1' and remote_access_profile!='krfb':
                raise _invalid_request('The complete workstation profile requires its managed KRFB stage')
            assigned_value = payload["assigned_domain_user"]
            if assigned_value is None:
                assigned_domain_user = None
            elif isinstance(assigned_value, str):
                assigned_domain_user = assigned_value.strip().lower()
                if not assigned_domain_user:
                    raise _invalid_request("Configure assigned domain user is required")
                if not (
                    DOMAIN_USER_RE.fullmatch(assigned_domain_user)
                    or DOMAIN_USER_UPN_RE.fullmatch(assigned_domain_user)
                ):
                    raise _invalid_request("Configure assigned domain user is invalid")
            else:
                raise _invalid_request("Configure assigned domain user must be text or null")

            if (
                (software_profile != "base" or remote_access_profile == "krfb")
                and assigned_domain_user is None
            ):
                raise _invalid_request("Configure assigned domain user is required")

        if (
            profile != "standard-domain"
            or domain != "sosnadmin.local"
            or realm != "SOSNADMIN.LOCAL"
            or workgroup != "SOSNADM"
        ):
            raise _invalid_request("Configure domain values are unsupported")

        if (
            not computer_ou.startswith("OU=")
            or not computer_ou.endswith("DC=sosnadmin,DC=local")
        ):
            raise _invalid_request("Configure computer OU is invalid")

        if not (
            DOMAIN_USER_RE.fullmatch(domain_test_user)
            or DOMAIN_USER_UPN_RE.fullmatch(domain_test_user)
        ):
            raise _invalid_request("Configure domain test user is invalid")

        return cls(
            machine_uuid=machine_uuid,
            final_hostname=final_hostname,
            hostname_mode=hostname_mode,
            profile=profile,
            domain=domain,
            realm=realm,
            workgroup=workgroup,
            computer_ou=computer_ou,
            domain_test_user=domain_test_user,
            software_profile=software_profile,
            remote_access_profile=remote_access_profile,
            assigned_domain_user=assigned_domain_user,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "machine_uuid": self.machine_uuid,
            "final_hostname": self.final_hostname,
            "hostname_mode": self.hostname_mode,
            "profile": self.profile,
            "domain": self.domain,
            "realm": self.realm,
            "workgroup": self.workgroup,
            "computer_ou": self.computer_ou,
            "domain_test_user": self.domain_test_user,
            "software_profile": self.software_profile,
            "remote_access_profile": self.remote_access_profile,
            "assigned_domain_user": self.assigned_domain_user,
        }

    def actions(self) -> list[str]:
        actions = list(CONFIGURE_ACTIONS)
        component_actions: list[str] = []
        if self.software_profile == "core-apps":
            component_actions.append("install_core_apps")
        elif self.software_profile != 'base':
            component_actions.append('install_published_software_profile')
        if self.remote_access_profile == "krfb":
            component_actions.append("configure_krfb")
        actions[-1:-1] = component_actions
        return actions

    def deferred_actions(self) -> list[str]:
        return []


CONFIGURE_ACTIONS = [
    "manual_preflight",
    "verify_or_change_hostname",
    "configure_domain_dns",
    "join_or_verify_domain",
    "verify_domain_workstation",
]


class ConfigurePlanner:
    def __init__(
        self,
        settings: Settings,
        *,
        machines: "MachineRepository | None" = None,
    ) -> None:
        self.settings = settings
        if machines is None:
            from .registry import MachineRepository

            machines = MachineRepository(settings)
        self.machines = machines

    def preview(
        self,
        machine_uuid: str,
        request: ConfigureRequest,
    ) -> dict[str, object]:
        machine = self.machines.get(machine_uuid)
        if not machine.ip:
            raise ControlError(
                code="machine_missing_ip",
                message="Registered machine has no IP address",
                exit_code=5,
                details={"machine_uuid": machine.uuid},
            )

        return {
            "status": "ok",
            "machine_uuid": machine.uuid,
            "target_ip": machine.ip,
            "playbook": "03-configure-domain-workstation.yml",
            "request": request.to_dict(),
            "actions": request.actions(),
            "deferred_actions": request.deferred_actions(),
        }

    @property
    def configure_playbook(self) -> Path:
        return self.settings.ansible_project_dir / "playbooks" / "03-configure-domain-workstation.yml"

    def start(self, machine_uuid: str, request: ConfigureRequest, *,
              _lock_held: bool = False, setup_run_id: str | None = None,
              setup_directory_uri: str | None = None,
              setup_fresh_install: bool = False, setup_ad_join_admission=None, setup_workflow=None) -> dict[str, object]:
        if request.software_profile=='workstation-full-v1':
            from .setup_jobs import current_setup_job
            managed=current_setup_job(self.settings)
            if (managed is None or managed.state!='running' or managed.status.get('claimed') is not True
                    or managed.request['operation']!='full_setup' or setup_workflow is None
                    or managed.request['plan']['payload'].get('workflow')!=setup_workflow):
                raise ControlError('full_workflow_context_required','The complete workflow requires its original claimed native job',4)
        elif setup_workflow is not None:
            raise ControlError('full_workflow_context_required','A legacy configure request cannot select managed workflow mode',4)
        from contextlib import nullcontext
        from .locking import exclusive_lock
        from .setup_assignments import DomainAssignmentStore
        context = nullcontext() if _lock_held else exclusive_lock(self.settings.lock_file)
        with context:
            from .setup_partial_local_state import assert_no_pending
            assert_no_pending(self.settings)
            binding = DomainAssignmentStore(self.settings.state_root).get(machine_uuid)
            if (type(setup_fresh_install) is not bool or
                    (setup_fresh_install and (binding is None or not _lock_held or
                     setup_run_id != binding.get('run_id') or binding.get('result') != 'running'))):
                raise ControlError('setup_assignment_managed', 'Fresh setup budget requires its reserved managed run', 4)
            if binding is not None:
                if (not _lock_held or setup_run_id != binding.get('run_id')
                        or binding.get('result') != 'running'):
                    raise ControlError('setup_assignment_managed', 'Machine has a managed domain assignment; use setup plan/apply', 4)
                expected_user = binding['login'] + '@sosnadmin.local'
                if (request.domain_test_user != expected_user or request.assigned_domain_user != expected_user
                        or request.computer_ou != binding['computer_ou']
                        or request.software_profile != binding['software_profile']
                        or request.remote_access_profile != binding['remote_access_profile']):
                    raise ControlError('assignment_conflict', 'Configure request differs from reserved domain binding', 4)
            admission_options = {}
            if setup_workflow is not None:
                admission_options['setup_workflow']=setup_workflow
            if setup_ad_join_admission is not None:
                from .ad_join_preflight import validate_evidence
                if binding is None or not _lock_held or setup_run_id is None or not setup_fresh_install:
                    raise ControlError('ad_join_principal_unproven', 'AD admission requires the active native Setup context', 4)
                admission_options['setup_ad_join_admission'] = validate_evidence(setup_ad_join_admission)
            if setup_directory_uri is not None:
                from .ad_transport import DirectoryConfig
                if (binding is None or setup_run_id is None
                        or DirectoryConfig.load().uri != setup_directory_uri):
                    raise ControlError('setup_plan_drift', 'Confirmed controller directory endpoint changed', 4)
                options = {'setup_fresh_install': True} if setup_fresh_install else {}
                return self._start_unlocked(machine_uuid, request, setup_directory_uri=setup_directory_uri, **options, **admission_options)
            if setup_fresh_install:
                return self._start_unlocked(machine_uuid, request, setup_fresh_install=True, **admission_options)
            return self._start_unlocked(machine_uuid, request, **admission_options)

    def _start_unlocked(self, machine_uuid: str, request: ConfigureRequest, *,
                        setup_directory_uri: str | None = None,
                        setup_fresh_install: bool = False, setup_ad_join_admission=None, setup_workflow=None) -> dict[str, object]:
        workflow_context=None
        if request.software_profile=='workstation-full-v1':
            from .full_workflow import native_system_context
            workflow_context=native_system_context(self.settings,request,setup_workflow)
        elif setup_workflow is not None:
            raise ControlError('full_workflow_context_required','A legacy request cannot execute managed workflow roles',4)
        machine = self.machines.get(machine_uuid)
        if not machine.ip:
            raise ControlError(code="machine_missing_ip", message="Registered machine has no IP address", exit_code=5)

        required = {
            "ansible_playbook": self.settings.ansible_playbook_path,
            "private_key": self.settings.private_key_file,
            "known_hosts": self.settings.known_hosts_file,
            "configure_playbook": self.configure_playbook,
        }
        missing = [name for name, path in required.items() if not path.is_file()]
        if missing:
            raise ControlError(code="configure_not_configured", message="Domain configure is not fully configured", exit_code=5, details={"missing": missing})

        vault_checker = VaultHealthChecker(self.settings)
        vault_checker.check_ad_join()
        krfb_network_restriction_confirmed = False
        if request.remote_access_profile == "krfb":
            vault_checker.check_krfb()
            krfb_network_restriction_confirmed = (
                _krfb_network_restriction_confirmed()
            )
            if workflow_context is None and not krfb_network_restriction_confirmed:
                raise ControlError(
                    code="remote_access_network_restriction_unconfirmed",
                    message="Restricted TCP 5900 access is not confirmed",
                    exit_code=7,
                )

        run_id = uuid.uuid4().hex
        from .setup_jobs import legacy_setup_execution
        with legacy_setup_execution(self.settings, machine.uuid, request.final_hostname, operation='configure', run_id=run_id):
            run_dir = self.settings.state_root / "configure-runs" / run_id
            run_dir.mkdir(parents=True, exist_ok=False)
            os.chmod(run_dir.parent, 0o700)
            os.chmod(run_dir, 0o700)
            request_path = run_dir / "request.json"
            result_path = run_dir / "result.json"
            log_path = run_dir / "ansible.log"
            atomic_write_json(request_path, request.to_dict())

            strict_ssh_arguments = (
                f"-o UserKnownHostsFile={self.settings.known_hosts_file} "
                "-o StrictHostKeyChecking=yes -o ProxyCommand=none "
                "-o IdentitiesOnly=yes -o ConnectTimeout=10"
            )
            command = [
                str(self.settings.ansible_playbook_path), "-i", f"{machine.ip},", "-u", "ansible",
                f"--private-key={self.settings.private_key_file}",
                f"--ssh-common-args={strict_ssh_arguments}",
                "-e", "ansible_python_interpreter=/usr/bin/python3",
                "-e", f"@{request_path}",
                "-e", f"configure_result_file={result_path}",
            ]
            if workflow_context is not None:
                from .krfb_runtime import observe_vnc_policy,DIRECT_POLICY
                policy_evidence=observe_vnc_policy(self.settings,machine,DIRECT_POLICY)
                from .setup_jobs import current_setup_job
                original=current_setup_job(self.settings).request['plan']['payload']
                if (policy_evidence['ssh_binding']!=original['ssh_binding']
                        or policy_evidence['observation']['source_sha256']!=workflow_context['source_sha256']):
                    raise ControlError('full_workflow_context_required','Fresh direct VNC identity differs from the original plan',4)
                workflow_variables=run_dir/'workflow-vars.json'
                atomic_write_json(workflow_variables,{'alt_setup_workflow_context':workflow_context,
                    'alt_setup_workflow':setup_workflow,'alt_setup_vnc_policy_evidence':policy_evidence})
                os.chmod(workflow_variables,0o600)
                command.extend(['-e','@'+str(workflow_variables)])
            from .setup_plans import digest
            diagnostic_binding = {'schema_version': 1, 'configuration_run_id': run_id,
                'invocation_id': uuid.uuid4().hex, 'identity_sha256': digest(request.to_dict())}
            command.extend(['-e', json.dumps({'first_join_diagnostic_binding': diagnostic_binding}, separators=(',', ':'))])
            if setup_ad_join_admission is not None:
                scope = {key: setup_ad_join_admission[key] for key in
                         ('join_principal_guid', 'join_principal_sid', 'ou_guid', 'dc')}
                command.extend(['-e', json.dumps({'first_join_ad_scope': scope}, separators=(',', ':'))])
            if krfb_network_restriction_confirmed and workflow_context is None:
                command.extend(
                    [
                        "-e",
                        json.dumps(
                            {KRFB_ANSIBLE_CONFIRMATION_VARIABLE: True},
                            separators=(",", ":"),
                        ),
                    ]
                )
            if setup_directory_uri is not None:
                command.extend(['-e', json.dumps({'ad_ldap_uri': setup_directory_uri}, separators=(',', ':'))])
            command.append(str(self.configure_playbook))
            environment = os.environ.copy()
            environment['ALT_SETUP_FIRST_JOIN_BINDING'] = json.dumps(diagnostic_binding, sort_keys=True)
            environment.pop(KRFB_NETWORK_CONFIRMATION_VARIABLE, None)
            environment["ANSIBLE_CONFIG"] = str(
                self.settings.ansible_project_dir / "ansible.cfg"
            )
            from .setup_jobs import current_setup_job
            managed_job = current_setup_job(self.settings)
            environment.pop('ALT_SETUP_ENDPOINT_MANIFEST', None)
            if managed_job is not None:
                if workflow_context is not None:
                    manifest = managed_job.request['plan']['payload']['prerequisites'].get('endpoint_manifest_sha256')
                    if not isinstance(manifest, str) or not re.fullmatch('[a-f0-9]{64}', manifest):
                        raise ControlError('endpoint_publication_unverified', 'Missing approved Endpoint publication', 4)
                    environment['ALT_SETUP_ENDPOINT_MANIFEST'] = manifest
                domain_component = next(c for c in managed_job.request['plan']['payload']['components']
                                        if c['id'] == 'domain.ready')
                environment.update(ANSIBLE_STDOUT_CALLBACK='alt_setup_events',
                    ANSIBLE_CALLBACK_PLUGINS=str(self.settings.ansible_project_dir/'callback_plugins'),
                    ANSIBLE_CALLBACKS_ENABLED='', ALT_DEPLOY_STATE_ROOT=str(self.settings.state_root),
                    ALT_DEPLOY_SERVICE_USER=self.settings.service_user, ALT_SETUP_JOB_ID=managed_job.job_id,
                    ALT_SETUP_COMPONENT_ID='domain.ready', ALT_SETUP_COMPONENT_VERSION=str(domain_component['version']),
                    ALT_SETUP_FULL_SETUP='true', PYTHONPATH=str(Path(__file__).resolve().parent.parent))
            try:
                with log_path.open("w", encoding="utf-8") as log_stream:
                    os.chmod(log_path, 0o600)
                    completed = subprocess.run(command, shell=False, text=True, stdout=log_stream, stderr=subprocess.STDOUT,
                        timeout=setup_workflow['phases'][0]['budget_seconds'] if workflow_context is not None else 21600 if setup_fresh_install else 5400,
                        check=False, cwd=self.settings.ansible_project_dir, env=environment)
            except subprocess.TimeoutExpired as exc:
                if setup_fresh_install:
                    phase = 'configuration'
                    if managed_job:
                        from .setup_events import SetupEventStore
                        journal = SetupEventStore(self.settings)._read(managed_job)
                        tasks = [e for e in journal if e['type'].startswith('task_')]
                        if tasks and tasks[-1]['component_id'] == 'domain.ready' and tasks[-1]['stage'] in ('download', 'transaction', 'upgrade'):
                            phase = 'upgrade'
                        elif tasks and tasks[-1]['stage'] == 'domain_join':
                            phase = 'domain_join'
                    elif log_path.stat().st_size <= 8 * 1024 * 1024:
                        content = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', log_path.read_text(encoding='utf-8', errors='replace'))
                        labels = [line for line in content.splitlines()
                                  if line.startswith('TASK [')]
                        if labels and labels[-1].startswith('TASK [prejoin_upgrade :'):
                            phase = 'upgrade'
                        elif labels and labels[-1].startswith('TASK [domain_join :'):
                            phase = 'domain_join'
                    raise ControlError(
                        code='setup_upgrade_timeout' if phase == 'upgrade' else 'setup_configuration_timeout',
                        message='Ansible setup timed out during package upgrade' if phase == 'upgrade' else 'Ansible setup timed out',
                        exit_code=7, details={'run_id': run_id, 'phase': phase},
                    ) from exc
                raise ControlError(
                    code="domain_join_timeout",
                    message="Ansible domain configure timed out",
                    exit_code=7,
                    details={"run_id": run_id},
                ) from exc

            if completed.returncode != 0:
                error_code = "domain_join_failed"
                marker_codes = (
                    "hostname_mismatch",
                    "domain_computer_conflict",
                )
                log_content = '' if managed_job else log_path.read_text(encoding="utf-8", errors="replace")
                for marker_code in marker_codes:
                    if f"ALT_PREFLIGHT_FAILURE:{marker_code}" in log_content:
                        error_code = marker_code
                        break
                raise ControlError(code=error_code, message="Ansible domain configure failed", exit_code=7, details={"run_id": run_id})
            try:
                result = _read_configure_result(read_json(result_path), request)
                if workflow_context is not None:
                    from .full_workflow import validate_system_result
                    validate_system_result(result,setup_workflow)
            except (OSError, ValueError) as exc:
                raise ControlError(code="domain_verification_failed", message="Domain configure did not produce a valid result", exit_code=7, details={"run_id": run_id}) from exc
            result["run_id"] = run_id
            if managed_job is not None:
                from .setup_events import SetupEventStore
                events = SetupEventStore(self.settings)._read(managed_job)
                if not events or events[-1]['type'] != 'component_completed':
                    raise ControlError('setup_component_result_invalid', 'Full Setup completion journal is incomplete',
                                       7, {'run_id': run_id})
            return result
