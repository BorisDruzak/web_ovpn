# ALT Setup operator guide

For everyday web operation, use the Russian [workstation auto-installation guide](WORKSTATIONS_WEB_GUIDE.md). This document covers native CLI commands and controller maintenance.

The existing panel also exposes `/workstations` as a separate **Рабочие места**
section with employee search/explicit selection, protected plan confirmation,
sequential queue and full paged job events. It uses the same native Setup
contracts below. Read the [web/directory runbook](runbooks/workstations.md) and
[MCP guide](runbooks/workstations-mcp.md) for restricted integration credentials,
source freshness, explicit links and original-receipt lookup after a lost reply.
Employee creation is disabled; UNKNOWN and human login/reboot stages remain
explicit. Code publication is separate from installed directory acceptance.

Use installed `workstationctl` through the existing controller sudo policy.
Examples use `sudo -u altserver`. Replace uppercase placeholders with returned
IDs. Global `--json` precedes `setup`. Direct Ansible commands are unnecessary.

## Inspect, plan and submit

```bash
sudo -u altserver workstationctl --json setup components list
sudo -u altserver workstationctl --json setup components show software.onlyoffice
sudo -u altserver workstationctl --json setup profiles list
sudo -u altserver workstationctl --json setup profiles show office-standard-v1
sudo -u altserver workstationctl --json setup component verify --machine UUID --component software.onlyoffice
sudo -u altserver workstationctl --json setup component plan --machine UUID --component software.onlyoffice
```

The machine must be registered and bound to the selected existing AD employee.
Machine/AD/OU/SSH identity, supported OS and dependencies must verify. Planning
is read-only on the target. Inspect action, selected versions/profile and all
prerequisites. `noop` means compliant; `blocked`/`unknown` require investigation.
Plans expire after 30 minutes. Confirm only the exact returned SHA.

```bash
sudo -u altserver workstationctl --json setup component apply PLAN_ID --confirm-sha256 SHA256
sudo -u altserver workstationctl --json setup jobs status JOB_ID
sudo -u altserver workstationctl --json setup jobs events JOB_ID --after 0 --limit 100
sudo -u altserver workstationctl --json setup jobs list --machine UUID --offset 0 --limit 100
```

Submission returns quickly; CLI/SSH disconnection leaves the systemd worker
running. Save job/plan IDs and SHA. Safe events identify stage/component/errors;
sensitive logs remain in protected controller stores. Never edit or delete
claims, reservations, status or review links to get past a gate.

APT probes require root-owned cache metadata without group/other write access.
An unsafe cache leaves package health unknown; arrange approved maintenance
before making a fresh plan. Probes never change cache permissions or contents.
Approved p11 sources support `classic`, and x86_64 also supports the standard
`classic gostcrypto` form. Other source components remain unapproved.

The approved browser RPM can create an enabled vendor source at
`/etc/apt/sources.list.d/yandex-browser.list`. It is outside the pinned-artifact
and approved p11 source policy, so later mutation plans correctly become
`blocked` even when the installed browser verifies. Under authorized workstation
maintenance, inspect and retain the original file, disable only the confirmed
RPM-generated source entry, then create a fresh component plan. Do not broaden
the probe allowlist, delete package locks or reuse the blocked plan. The browser
role does not automatically normalize this RPM side effect.

## Full Setup

```bash
sudo -u altserver workstationctl --json setup plan --machine UUID --user EXISTING_LOGIN --computer-ou APPROVED_OU --software-profile core-apps
sudo -u altserver workstationctl --json setup apply PLAN_ID --confirm-sha256 SHA256 --detach
```

`--detach` provides asynchronous full Setup. Without it, compatible full apply
waits for the durable worker and returns the legacy run result. `setup status
RUN_ID` reads original evidence. Full Setup/recovery retains protected domain,
Vault and OU gates. KRFB still needs the existing explicit restricted-access
confirmation; profile selection does not authorize network configuration changes.

## Outcomes and continuation

| State | Action |
| --- | --- |
| queued/preflight/running/verifying | Read events and let the worker finish. |
| waiting_reboot | Arrange an authorized actual reboot, then verify continuation. |
| waiting_first_login | Selected employee performs a real domain login, then verify continuation. |
| successful | Technical checks pass; inspect per-component functional acceptance. |
| degraded | Inspect missing/drifted/blocked components and make the needed component plan. |
| failed | Correct the named preflight problem, then make a fresh plan. |
| unknown_requires_review | Establish actual target/process/package state; never replay the old plan. |

```bash
sudo -u altserver workstationctl --json setup jobs verify-continuation JOB_ID
sudo -u altserver workstationctl --json setup verify --machine UUID
sudo -u altserver workstationctl --json setup component verify --machine UUID --component software.onlyoffice
```

Continuation only observes facts. A changed actual boot ID proves reboot;
first-login checks require the real selected-user home. It never reboots, logs
in, creates a home or applies roles. Missing user-file work after login needs
a new idempotent component plan.

## Interruption and retry

A plan cannot execute twice. Worker restart reconciles process identity without
rerunning Ansible. Controller timeout does not prove remote package transactions
stopped. Inspect stage, installed package facts and fresh package/remote-process
health. Do not delete package locks or reset AD accounts.

For a permitted idempotent component, after resolving actual health:

```bash
sudo -u altserver workstationctl --json setup component plan --machine UUID --component software.onlyoffice --after-job UNKNOWN_JOB_ID
sudo -u altserver workstationctl --json setup component apply NEW_PLAN_ID --confirm-sha256 NEW_SHA256
```

This handles the same interrupted component, or a selected component of an
UNKNOWN full job with intact completed protected Setup. Domain join, guarded
KRFB and unresolved protected Setup cannot use ordinary component retry. Full
prejoin/recovery successors require original reviewed gates. The old UNKNOWN
remains immutable and the new job records its review relationship.

A structured compatibility-assertion failure before the first join has a narrow
`prejoin_retry` continuation. It requires the initial V2 plan, the complete exact
compatibility-failure/rescue event sequence, an unsuccessful `network` result and
no join event. The proof seals the result, log and every safe event. Fresh native
local PAM/service state, strict SSH identity, AD collision/absence, clock,
administrator, credential/process absence and package health are checked at
planning, submission and worker preflight. A changed result, another failed task,
any join event or unsafe current state denies continuation. The old UNKNOWN,
claims and reservations remain retained; only a fresh one-use successor executes.

An NTP failure in the initial preflight can also use this continuation. It
requires the exact read-only prologue, manual time check failure and rescue
sequence. Correct time synchronization on the registered PC first. The native
observer rechecks clock, local authentication, package health and directory
absence before a new plan, submission and worker admission. A maintenance
review with one such live preflight can cover older unrelated closed failures
by their complete local history under the same six-hour and identity checks as
queue admission. Every lease and job remains covered. No old job is retried.

If that successor stops at the package compatibility check before any upgrade
transaction, a new plan can follow only this ordered pair of failures. The
controller revalidates the original clock failure, its sealed files, review,
identity and both reservation pairs. A third failure has no automatic continuation.

Controller source repair for this closed prejoin failure uses complete-set
`maintenance-plan --all-closed` with schema-2 `prejoin_local` coverage after the
matching backup validators are installed. That receipt permits controller
backup/deployment only. It does not authorize a target retry. Mixed coverage with
post-login workflow UNKNOWNs is not supported by this prejoin scope.

`setup_controller_maintenance` means backup/restore blocks admission; retry after
maintenance. Invalid/partial admission evidence requires review, not claim
deletion. Restore rejects older archives with differing retained execution
history; use a current matching backup.

## Controller maintenance after a closed UNKNOWN

A stopped full Setup can require a source correction while its UNKNOWN and two
nested legacy reservations block normal maintenance. Limited maintenance review
permits backup/guarded controller deployment only. It does not authorize target
execution, join, recovery, reboot or login. Ordinary readiness stays blocked.

```bash
sudo -u altserver workstationctl --json setup jobs maintenance-plan JOB_ID
# Inspect the protected plan and separately approve its exact SHA.
sudo -u altserver workstationctl --json setup jobs maintenance-confirm PLAN_ID --confirm-sha256 SHA256
```

Plans expire after 30 minutes; confirmation creates an immutable six-hour
maintenance receipt. Duplicate confirmation cannot extend it. Each explicit
admission freshly checks registered machine, AD employee/OU/computer, strict SSH,
boot identity, positive SSS UID/GID, safe user home path, five package-health
predicates and original history under the lifecycle lock. A home may be absent
before first login. The finished job's idle worker daemon may remain alive.
Unrelated work, unsafe state, drift, busy execution or expiry denies admission.

Controller maintenance plans, confirmations and receipt checks wait up to
180 seconds per lifecycle lock acquisition. An idle worker may be scanning
the entire history when the installer requests `rehearse-status` or
`rollout-complete`. The current request waits for the lock and then checks
the file identity, permissions and fresh admission evidence. The installer
does not repeat a mutation or extend a receipt. Queue reviews retain their
five-second limit. A timeout, active work, history drift or expired permission
still blocks admission. Never remove the lock or rewrite retained jobs.

Install the matching private and shared validators together before creating
a maintenance plan. A validator update changes the hashes bound to complete
coverage. Create and confirm a fresh plan after updating the backup tool.

Maintenance recognizes the same validated native `--after-job` predecessor links
as ordinary backup admission. An interrupted component remains UNKNOWN in history
after a permitted successor finishes; that reviewed predecessor alone does not
block a fresh maintenance review. A queued/running/UNKNOWN successor, a missing or
changed review link, or another unreviewed UNKNOWN still blocks. The receipt
continues to exclude only the explicitly inspected closed full job and its two
correlated legacy reservations; it grants no target replay permission.

The published native backup tool must contain the validator before scoped
backup. Install it through its normal procedure within separately approved
controller deployment preparation. Source CLI uses the trusted sibling backup
package. Installed CLI uses `/opt/alt-deploy-maintenance`: root-owned readable
validator code and its schema/import dependencies only. Backup executables,
bundles, private data and keys retain restricted modes. Root checks shared and
private validator code equality before running the read-only observer as the
service user. Restored code is never a receipt validator.

```bash
sudo alt-deploy-backup create --maintenance-review SHA256
sudo alt-deploy-backup verify BACKUP_ID --maintenance-review SHA256
sudo alt-deploy-backup rehearse BACKUP_ID --maintenance-review SHA256
# After separate approval of exact source and matching rollback backup:
sudo ./deploy/alt-linux/install-control-plane.sh --rollback-backup-id BACKUP_ID --maintenance-review SHA256
sudo -u altserver workstationctl --json controller readiness --maintenance-review SHA256
```

Scoped readiness is labelled `controller_maintenance_only`; all other guards
remain mandatory. Restore/recover also require this explicit scope and exact
retained history. Older archives cannot erase UNKNOWN, claims, reservations or
maintenance metadata. Ordinary target admission never consumes this exception.
A failed protected Setup still needs its existing separately authorized
continuation/recovery contract.

## A different queued machine after a closed UNKNOWN

The persistent worker now performs candidate-specific technical admission
automatically after the operator confirms the actual Setup plan in the web UI
or CLI. No separate SSH queue-review confirmation is needed for each new job.
It creates an immutable receipt through the same native positive closure checks,
then revalidates it under the lifecycle lock immediately before the single claim.
Only the oldest unclaimed queued job is eligible; later queued jobs remain in
FIFO order. A closed UNKNOWN is never requeued, reclassified or executed again.

If normal dispatch is blocked by a closed failed full Setup on another machine,
read its protected status and the candidate's status first. The candidate must be
unclaimed `queued`, have an unexpired source-bound Setup plan, and differ in UUID,
hostname and existing AD computer GUID. Other active or unexplained work must be
resolved through its own existing contract; the review cannot exclude it.
Historical component UNKNOWNs already linked through a valid native idempotent
review are recognized as reviewed; unreviewed UNKNOWNs remain blockers.

The following native review commands remain available for inspection and
compatibility; they are not required for ordinary new web submissions:

```bash
sudo -u altserver workstationctl --json setup jobs queue-review-plan UNKNOWN_JOB --candidate QUEUED_JOB
sudo -u altserver workstationctl --json setup jobs queue-review-confirm REVIEW_PLAN --confirm-sha256 REVIEW_SHA
sudo -u altserver workstationctl --json setup jobs status QUEUED_JOB
```

Review the exact plan before confirmation. Planning and confirming do not install
roles; confirmation allows the persistent worker to claim that exact candidate
after another fresh closure check. The worker retains its lifecycle lock and FIFO
ordering. Its ordinary source/SSH/AD/registration/SHA/TTL preflight still runs.

Busy, uncertain, conflicting, expired or unsafe evidence still blocks before
claim. The queued job exposes `setup_queue_admission_unverified` and explains
that execution has not started. Do not resubmit it: the worker checks the same
unclaimed job again after the condition clears. Its protected
`admission-check.json` is diagnostic only, never an execution permission, and
is retained and validated in backup history. Existing candidate receipts cannot
be overwritten or have their TTL extended automatically.

The review plan expires in 30 minutes; the confirmed receipt lasts at most six
hours and never extends the candidate Setup plan's own 30-minute TTL. A changed,
expired, already claimed or cancelled candidate cannot consume it. The original
UNKNOWN, claims, reservations and assignment remain unchanged. Maintenance-only
review cannot authorize this execution, and queue review cannot authorize backup
or deployment. A real domain login is still required for user-home components.

Confirmation publishes one immutable candidate-keyed receipt atomically. Exact
duplicate confirmation returns that receipt without extending its lifetime;
confirming a different review for the same candidate is rejected before writing.
An interrupted unpublished write grants no authority and can be retried with the
same plan while its TTL and fresh checks remain valid. Protected partial staging
bytes are retained as history and cannot authorize dispatch.

Cancel an unstarted queued job, including an expired plan, using its admitted SHA:

```bash
sudo -u altserver workstationctl --json setup jobs cancel QUEUED_JOB --confirm-plan-sha256 ADMITTED_PLAN_SHA
```

The result is `failed`, stage/error `operator_cancelled_before_execution`, with
`target_changes_started: false`. Repeating that exact cancellation returns the
same receipt. Running, waiting and UNKNOWN jobs are rejected. The used plan claim
and history remain; create a fresh plan for a later attempt. If cancellation was
interrupted after claim, inspect the retained ambiguous evidence instead of retrying.

## Functional acceptance

Perform the real document/token/signature or desktop workflow first. Installation
alone leaves `functional_verification_required`. Create a fresh compliant noop
plan and explicitly attest the completed workflow:

```bash
sudo -u altserver workstationctl --json setup component plan --machine UUID --component software.directum
sudo -u altserver workstationctl --json setup component accept PLAN_ID --confirm-sha256 SHA256 --confirm-functional
sudo -u altserver workstationctl --json setup component verify --machine UUID --component software.directum
```

Only explicit attestation produces `accepted`. Changed identity/source/component
facts invalidate its relevance. The receipt neither installs software nor rewrites
job history. Without a real user check, retain functional acceptance pending.
