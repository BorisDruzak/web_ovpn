# Deployment Runbook

This project is deployed as a FastAPI service on the OpenVPN host. The current production host is `openvpm@192.168.100.30`, reachable from the operator workstation as:

```bash
ssh ui-vpn-deploy
```

## Repository Layout

- `app/` - FastAPI web UI, API routes, templates, static assets, auth, audit and sync helpers.
- `deploy/vpnctl` - privileged OpenVPN control CLI. The web service calls it with `--json`.
- `deploy/install-openvpn-web.sh` - installer used to copy the app to `/opt/openvpn-web`, install systemd units and configure env files.
- `mcp/openvpn_mcp_server.py` - local stdio MCP server that calls the HTTP API.
- `tests/` - smoke, API, MCP and `vpnctl` regression tests.

## First-Time GitHub Publish

The repository can be published over SSH:

```bash
git remote add origin git@github.com:BorisDruzak/web_ovpn.git
git branch -M main
git add .
git commit -m "Initial OpenVPN web manager"
git push -u origin main
```

Before committing, verify that `.gitignore` excludes local virtual environments, caches, generated `.ovpn` files, tokens, passwords and private key material.

## Local Verification

From the project root:

```bash
python -m pytest -q
```

On the Windows Codex workstation the bundled Python runtime can be used if system Python is not configured:

```powershell
& 'C:\Users\admin-2\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe' -m pytest -q
```

## Deploy To OpenVPN Host

Package and copy the local source tree:

```powershell
tar --exclude='.git' --exclude='.pytest_cache' --exclude='__pycache__' -czf "$env:TEMP\openvpn-web-src.tgz" -C "C:\Users\admin-2\Documents\ui_vpn" .
scp "$env:TEMP\openvpn-web-src.tgz" ui-vpn-deploy:/tmp/openvpn-web-src.tgz
```

Install on the host:

```bash
ssh ui-vpn-deploy "rm -rf /tmp/openvpn-web-src && mkdir -p /tmp/openvpn-web-src && tar -xzf /tmp/openvpn-web-src.tgz -C /tmp/openvpn-web-src && cd /tmp/openvpn-web-src && SUDO_PASSWORD='<sudo-password>' bash deploy/install-openvpn-web.sh"
```

Do not commit or publish the sudo password. For interactive deployment, enter it only in the shell command or through the operator's secret store.

### VPN network-path visibility boundary

The installer copies the empty `deploy/network-paths.json.sample` and
`deploy/server-roles.json.sample` files to `/etc/openvpn-web/network-paths.json`
and `/etc/openvpn-web/server-roles.json` only when each operational file is
absent. The role registry is the web panel's authoritative, role-only list of
registered Server Health targets; snapshot failures affect health evidence but
do not remove those registrations. An operator must populate the allow-listed
role names and supply any local path topology through the approved
configuration process. The installer never replaces an existing file,
including a dangling symlink.

Copying these sample assets does not enable Netctl timers, create RouterOS
source configuration, collect data, or change any network device. The generic
installer later installs and enables `netctl-collect.timer`,
`netctl-reconcile.timer`, and `netctl-retention.timer`. On a host that already
has enabled Netctl sources, the normal timer schedule can collect read-only
data after installation. Obtain the required deployment and maintenance
approval before running the installer on such a host.

On a clean host, the generic installer creates only `/var/lib/netctl`, owned by
`netctl`, plus `/etc/netctl` and an empty `/etc/netctl/sources.d`, owned by
`root:netctl`. It does not create or replace RouterOS source files, secrets,
keys, or topology. On a Linux host with a running systemd manager, the three
Netctl timers are enabled only after the installed units pass the
Linux/systemd verifier. In a non-systemd staging environment the verifier may
exit 77 and the installer records that verification was skipped; that path is
not a production unit verification. No collection can succeed until an
approved operator provisions source YAML, credentials, and keys. Existing
directories must have the expected canonical ownership and mode; existing
operational files are left untouched.

## Remote Verification

After deployment:

```bash
ssh ui-vpn-deploy "cd /opt/openvpn-web && .venv/bin/python -m pytest -q"
ssh ui-vpn-deploy "systemctl is-active openvpn-web && systemctl is-active openvpn-server@server"
```

On a deployment host with a running systemd manager, the installer verifies
the loaded Netctl unit behavior before enabling all three timers. If the
installer reports that verification was skipped (exit 77), treat the units as
unverified and run `/usr/local/sbin/verify-netctl-systemd` on a host with a
running systemd manager before relying on the timers. Confirm their active and
enabled states after deployment:

```bash
ssh ui-vpn-deploy "systemctl is-active netctl-collect.timer netctl-reconcile.timer netctl-retention.timer && systemctl is-enabled netctl-collect.timer netctl-reconcile.timer netctl-retention.timer"
```

Useful live checks:

```bash
ssh ui-vpn-deploy "journalctl -u openvpn-web -n 100 --no-pager"
ssh ui-vpn-deploy "printf '%s\n' '<sudo-password>' | sudo -S /usr/local/sbin/vpnctl --json status"
ssh ui-vpn-deploy "printf '%s\n' '<sudo-password>' | sudo -S /usr/local/sbin/vpnctl --json logs -n 50"
ssh ui-vpn-deploy "printf '%s\n' '<sudo-password>' | sudo -S /usr/local/sbin/netctl --json sources list"
ssh ui-vpn-deploy "printf '%s\n' '<sudo-password>' | sudo -S /usr/local/sbin/netctl --json dashboard"
```

## Server Observer Isolated Runtime Handoff

The server observer holds read access to the dedicated SSH private key, so it
must never execute the generic, web-owned `/opt/openvpn-web` code or virtual
environment. Its wrapper, systemd units, and standard-library-only Python
modules are installed in a separate root-owned runtime by scoped scripts. The
generic `install-openvpn-web.sh` installer deliberately does not create,
replace, enable, stop, or restart any server-observer asset.

Before the first scoped installation, provision these runtime-only files with
their exact metadata:

- `/etc/openvpn-web/server-observer.json`: `root:openvpn-web`, mode `0640`;
- `/etc/openvpn-web/server-observer.key`: `openvpm:openvpm`, mode `0600`;
- `/etc/openvpn-web/server-observer.known_hosts`: `openvpm:openvpm`, mode `0600`.

The scoped scripts validate those files but do not back up or modify the observer private key,
known-hosts data, runtime topology, OpenVPN, Network
Observer, `netctl`, or the generic web service.

Create a fail-closed backup of exactly the observer wrapper, isolated runtime,
systemd units, timer state, and redacted snapshot directory:

```bash
cd /tmp/openvpn-web-src
SUDO_PASSWORD='<sudo-password>' bash deploy/backup-server-observer.sh
```

Record the printed `/root/openvpn-web-server-observer-backup-<timestamp>` path,
then install only the observer scope:

```bash
cd /tmp/openvpn-web-src
SUDO_PASSWORD='<sudo-password>' bash deploy/install-server-observer.sh
sudo systemctl start server-observer.service
sudo journalctl -u server-observer.service -n 50 --no-pager
```

When the backup detects the legacy web-owned execution boundary, it deliberately
leaves that timer stopped during the handoff. A backup of an already isolated
runtime restores its prior active state after the consistent copy completes.

The installer stops the timer and waits for an in-flight oneshot collector to
finish before atomically replacing the isolated runtime. It validates the
system interpreter and every runtime entry as root-owned and non-writable by
group or other, then re-enables the timer only after the complete handoff.

To roll back, use only the exact backup path printed by the backup command:

```bash
cd /tmp/openvpn-web-src
BACKUP_ROOT=/root/openvpn-web-server-observer-backup-YYYYmmddHHMMSS \
  SUDO_PASSWORD='<sudo-password>' bash deploy/rollback-server-observer.sh
```

Rollback validates the complete manifest and every source before stopping the
timer or replacing any live path. It restores the previous assets plus the
timer's enabled and active states only when the backup already used the isolated
boundary. A backup of the legacy web-owned execution boundary remains available
for inspection, but rollback removes its executable units and leaves collection
disabled instead of reactivating code that can be changed by the web account. A
failed install or rollback leaves remote collection stopped rather than starting
an incomplete runtime.

## SSH Server Draft Checks

The Test servers page verifies an existing SSH target from the gateway; it does
not enroll the target as a Network Observer collector. The observer private key
remains gateway-only and is never downloaded, displayed, copied, or stored with
the draft.

For each target:

1. Download or copy the displayed observer public key from `/network/server-drafts`.
2. Install that public key in the target account's `~/.ssh/authorized_keys`.
3. Create a server draft with the target name, host, SSH user, and port; the worker scans the target host key.
4. Compare the displayed host-key fingerprint with a trusted, out-of-band source, then confirm the fingerprint in the page.
5. Wait for the worker to complete the pinned SSH check, then read its fixed SSH result in the draft list.

Drafts only request these scan, confirmation, and pinned-check actions. They do
not add collector targets, change the target's host key, or expose host keys or
private storage beyond the fixed check result.

The durable per-generation attempt marker is the pinned SSH check's at-most-once
attempt boundary. Once the worker has written and synced that marker, recovery
never invokes SSH again for that generation. A crash after this point, including
before process launch, has an unknown remote outcome and is reported only as the
safe `transport` category; this intentionally avoids duplicate SSH without a
remote acknowledgement. Only the absence of a durable marker leaves a request
retryable. The worker does not infer retryability from a crash being “before
SSH”, because an abrupt failure cannot reliably establish that process-launch
boundary.

## SSH Server Draft Worker Handoff and Rollback

This is a deliberately narrow handoff for the SSH server-draft worker. It must
not be used to change Network Observer collection or OpenVPN. In particular,
do **not** restart OpenVPN, and do **not** create, edit, remove, test, or
otherwise modify any collector configuration, `/etc/netctl`, or
`netctl-collect` unit.

Run it only on an existing OpenVPN web deployment that already has the
`openvpn-web` and `openvpm` accounts plus the regular
`/etc/openvpn-web/server-observer.key` file. The scoped installer verifies
those prerequisites and refuses to create or modify them.

Before running the installer, make a timestamped backup containing **only**
the scoped installer-mutated assets: the draft-worker wrapper, root-owned
isolated worker runtime, both draft-worker systemd units, the path-unit
enablement symlink, the derived observer public key, the draft state directory, and the metadata of its
`/var/lib/openvpn-web` parent. The parent is archived without recursion. GNU
`cp` and `tar` preserve ownership, mode, timestamps, ACLs, xattrs, and SELinux
context. The manifest distinguishes an existing prior asset from an asset
absent before a first deployment. The backup rejects a pre-existing failed
path or service state before it stops the path trigger, so `systemctl stop`
cannot clear a failure before it is reported. It then waits for any
already-running or queued oneshot worker to finish before copying any asset:
the service must be `inactive` and have no pending systemd job. A service that
fails while quiescing is also rejected. During the copy it temporarily locks
the validated draft parent. An EXIT trap restores both the parent's captured
metadata and the path unit's prior active state on success and failure; path
enablement is never changed by the backup.

```bash
(
set -euo pipefail

BACKUP_ROOT="/root/openvpn-web-server-drafts-backup-$(date -u +%Y%m%d%H%M%S)"
backup_name="$(basename -- "$BACKUP_ROOT")"
if ! [[ "$backup_name" =~ ^openvpn-web-server-drafts-backup-[0-9]{14}$ ]] \
  || ! [[ "$BACKUP_ROOT" == "/root/$backup_name" ]]; then
  echo 'refusing an invalid draft-worker backup root name' >&2
  exit 2
fi

# mkdir without -p is the atomic reservation. A repeated or concurrent run
# with the same timestamp fails instead of reusing or appending to a backup.
sudo mkdir --mode=0700 -- "$BACKUP_ROOT"
if sudo test -L "$BACKUP_ROOT" || ! sudo test -d "$BACKUP_ROOT"; then
  echo 'draft-worker backup root is not a real directory' >&2
  exit 2
fi
resolved_backup_root="$(sudo readlink -e -- "$BACKUP_ROOT")"
backup_root_metadata="$(sudo stat -c '%u:%g:%a' -- "$BACKUP_ROOT")"
if ! [[ "$resolved_backup_root" == "/root/$backup_name" ]] \
  || ! [[ "$backup_root_metadata" == "0:0:700" ]]; then
  echo 'draft-worker backup root failed canonical ownership validation' >&2
  exit 2
fi
BACKUP_ROOT="$resolved_backup_root"
DRAFT_PARENT=/var/lib/openvpn-web
DRAFT_ROOT="$DRAFT_PARENT/server-drafts"
for namespace_component in /var /var/lib; do
  if sudo test -L "$namespace_component" || ! sudo test -d "$namespace_component" \
    || ! [[ "$(sudo readlink -e -- "$namespace_component")" == "$namespace_component" ]] \
    || ! [[ "$(sudo stat -c '%U:%G:%a' -- "$namespace_component")" == root:root:755 ]]; then
    echo "draft-worker namespace component is unsafe: $namespace_component" >&2
    exit 2
  fi
done
if sudo test -L "$DRAFT_PARENT" || ! sudo test -d "$DRAFT_PARENT"; then
  echo 'draft-worker parent is not a real directory' >&2
  exit 2
fi
resolved_draft_parent="$(sudo readlink -e -- "$DRAFT_PARENT")"
draft_parent_metadata="$(sudo stat -c '%U:%G:%a' -- "$DRAFT_PARENT")"
if ! [[ "$resolved_draft_parent" == "$DRAFT_PARENT" ]]; then
  echo 'draft-worker parent is outside its canonical path' >&2
  exit 2
fi
case "$draft_parent_metadata" in
  openvpn-web:openvpn-web:755|root:openvpn-web:1770) ;;
  *)
    echo 'draft-worker parent has unconstrained ownership or mode' >&2
    exit 2
    ;;
esac

# BEGIN draft-worker backup quiescence
draft_worker_path_was_active=inactive
draft_parent_restore_needed=false
parent_metadata_archive=''
systemd_unit_property() {
  local unit="$1" property="$2" value
  if ! value="$(sudo systemctl show --property="$property" --value "$unit")" \
    || [[ -z "$value" ]]; then
    echo "cannot determine $property for $unit" >&2
    exit 2
  fi
  printf '%s' "$value"
}
restore_draft_worker_path_after_backup() {
  if [[ "$draft_worker_path_was_active" == active ]]; then
    sudo systemctl start server-draft-worker.path
  fi
}
finish_draft_worker_backup() {
  local backup_rc=$? restore_rc=0
  trap - EXIT
  if [[ "$draft_parent_restore_needed" == true ]]; then
    sudo tar --extract --file="$parent_metadata_archive" \
      --acls --xattrs --selinux --numeric-owner --same-owner --same-permissions --no-recursion \
      --directory=/ var/lib/openvpn-web/ || restore_rc=$?
  fi
  restore_draft_worker_path_after_backup || restore_rc=$?
  if (( restore_rc != 0 )); then
    echo 'failed to restore the pre-backup draft-worker state' >&2
    if (( backup_rc == 0 )); then
      backup_rc="$restore_rc"
    fi
  fi
  exit "$backup_rc"
}
trap finish_draft_worker_backup EXIT

draft_worker_path_load_state="$(systemd_unit_property server-draft-worker.path LoadState)"
case "$draft_worker_path_load_state" in
  loaded)
    draft_worker_path_active_state="$(systemd_unit_property server-draft-worker.path ActiveState)"
    case "$draft_worker_path_active_state" in
      active) draft_worker_path_was_active=active ;;
      inactive) ;;
      failed)
        echo 'draft-worker path is already failed; no backup was taken' >&2
        exit 2
        ;;
      *)
        echo "draft-worker path has an unexpected active state: $draft_worker_path_active_state" >&2
        exit 2
        ;;
    esac
    ;;
  not-found) ;;
  *)
    echo "draft-worker path has an unexpected load state: $draft_worker_path_load_state" >&2
    exit 2
    ;;
esac

# Reject a pre-existing service failure before stopping the path trigger. The
# stop operation can normalize a failed path unit, which would otherwise hide
# the failed lifecycle state from this backup.
draft_worker_service_load_state="$(systemd_unit_property server-draft-worker.service LoadState)"
case "$draft_worker_service_load_state" in
  loaded)
    draft_worker_service_active_state="$(systemd_unit_property server-draft-worker.service ActiveState)"
    case "$draft_worker_service_active_state" in
      failed)
        echo 'draft-worker service is already failed; no backup was taken' >&2
        exit 2
        ;;
      inactive|active|activating|deactivating|reloading) ;;
      *)
        echo "draft worker has an unexpected active state: $draft_worker_service_active_state" >&2
        exit 2
        ;;
    esac
    ;;
  not-found) ;;
  *)
    echo "draft worker has an unexpected load state: $draft_worker_service_load_state" >&2
    exit 2
    ;;
esac

if [[ "$draft_worker_path_load_state" == loaded ]]; then
  sudo systemctl stop server-draft-worker.path
fi
# Stopping the path prevents a new activation. Let an invocation that already
# started or was queued before the stop finish normally instead of terminating
# it during a state write. A snapshot is safe only after systemd reports both
# the terminal inactive state and no pending service job.
draft_worker_quiesced=false
for _ in {1..180}; do
  draft_worker_service_load_state="$(systemd_unit_property server-draft-worker.service LoadState)"
  case "$draft_worker_service_load_state" in
    not-found)
      draft_worker_quiesced=true
      break
      ;;
    loaded)
      draft_worker_service_active_state="$(systemd_unit_property server-draft-worker.service ActiveState)"
      case "$draft_worker_service_active_state" in
        inactive)
          draft_worker_service_job="$(systemd_unit_property server-draft-worker.service Job)"
          if [[ "$draft_worker_service_job" == 0 ]]; then
            draft_worker_quiesced=true
            break
          fi
          ;;
        failed)
          echo 'draft worker service failed while quiescing; no backup was taken' >&2
          exit 2
          ;;
        active|activating|deactivating|reloading) ;;
        *)
          echo "draft worker has an unexpected active state: $draft_worker_service_active_state" >&2
          exit 2
          ;;
      esac
      ;;
    *)
      echo "draft worker has an unexpected load state: $draft_worker_service_load_state" >&2
      exit 2
      ;;
  esac
  sleep 1
done
if [[ "$draft_worker_quiesced" != true ]]; then
  echo 'draft worker did not quiesce within 180 seconds; no backup was taken' >&2
  exit 2
fi
# END draft-worker backup quiescence

rollback_manifest="$BACKUP_ROOT/rollback.assets"
sudo install -m 0600 /dev/null "$rollback_manifest"

parent_metadata_archive="$BACKUP_ROOT/openvpn-web-parent.tar"
sudo tar --create --file="$parent_metadata_archive" \
  --acls --xattrs --selinux --numeric-owner --no-recursion \
  --directory=/ var/lib/openvpn-web/
if ! [[ "$(sudo tar --list --file="$parent_metadata_archive")" == "var/lib/openvpn-web/" ]]; then
  echo 'draft-worker parent metadata archive is incomplete or unsafe' >&2
  exit 2
fi

# The parent entry cannot be replaced because /var/lib was validated as
# root-owned. Lock it while the draft source is inspected and copied, and use
# the EXIT trap to restore the exact pre-backup metadata before restarting the
# path unit.
lock_draft_parent_for_backup() {
  draft_parent_restore_needed=true
  sudo chown root:openvpn-web "$DRAFT_PARENT"
  sudo chmod 1750 "$DRAFT_PARENT"
  if sudo test -L "$DRAFT_PARENT" || ! sudo test -d "$DRAFT_PARENT" \
    || ! [[ "$(sudo readlink -e -- "$DRAFT_PARENT")" == "$DRAFT_PARENT" ]] \
    || ! [[ "$(sudo stat -c '%U:%G:%a' -- "$DRAFT_PARENT")" == root:openvpn-web:1750 ]]; then
    echo 'draft-worker parent lock did not hold during backup' >&2
    exit 2
  fi
}

reject_nested_symlinks() {
  local root="$1" symlink_path
  if ! symlink_path="$(sudo find -P "$root" -type l -print -quit)"; then
    echo "cannot inspect draft tree for nested symlinks: $root" >&2
    exit 2
  fi
  if [[ -n "$symlink_path" ]]; then
    echo "refusing nested symlink in draft tree: $symlink_path" >&2
    exit 2
  fi
}

lock_draft_parent_for_backup

# Each manifest line records whether the prior asset was present or absent.
# "absent" is the expected, distinct first-deployment state; symlinked or
# unexpected source types are never backed up. The one expected symlink is
# the exact systemd wants link which records the prior enablement state.
backup_asset() {
  local asset_name="$1" asset_type="$2" source_path="$3"
  if [[ "$asset_type" != -L ]] && sudo test -L "$source_path"; then
    echo "refusing symlinked draft-worker asset: $source_path" >&2
    exit 2
  elif sudo test "$asset_type" "$source_path"; then
    sudo cp --archive --preserve=all -- "$source_path" "$BACKUP_ROOT/$asset_name"
    printf '%s=present\n' "$asset_name" | sudo tee -a "$rollback_manifest" >/dev/null
  elif sudo test -e "$source_path" || sudo test -L "$source_path"; then
    echo "refusing unexpected draft-worker asset type: $source_path" >&2
    exit 2
  else
    printf '%s=absent\n' "$asset_name" | sudo tee -a "$rollback_manifest" >/dev/null
  fi
}

DRAFT_PATH_WANTS=/etc/systemd/system/multi-user.target.wants/server-draft-worker.path
if sudo test -L "$DRAFT_PATH_WANTS" \
  && ! [[ "$(sudo readlink -- "$DRAFT_PATH_WANTS")" == "../server-draft-worker.path" ]]; then
  echo 'refusing an unexpected draft-worker path enablement symlink' >&2
  exit 2
fi

backup_asset server-draft-worker -f /usr/local/sbin/server-draft-worker
backup_asset server-draft-worker.service -f /etc/systemd/system/server-draft-worker.service
backup_asset server-draft-worker.path -f /etc/systemd/system/server-draft-worker.path
backup_asset server-draft-worker.path.wants -L /etc/systemd/system/multi-user.target.wants/server-draft-worker.path
backup_asset server-observer.pub -f /etc/openvpn-web/server-observer.pub
if sudo test -d /usr/local/lib/openvpn-web-server-draft-worker; then
  reject_nested_symlinks /usr/local/lib/openvpn-web-server-draft-worker
fi
backup_asset server-draft-worker-runtime -d /usr/local/lib/openvpn-web-server-draft-worker
if sudo test -d "$DRAFT_ROOT"; then
  reject_nested_symlinks "$DRAFT_ROOT"
fi
backup_asset server-drafts -d /var/lib/openvpn-web/server-drafts
if sudo test -d "$BACKUP_ROOT/server-drafts"; then
  reject_nested_symlinks "$BACKUP_ROOT/server-drafts"
fi
printf 'openvpn-web-parent-metadata=present\n' | sudo tee -a "$rollback_manifest" >/dev/null
printf 'server-draft-worker.path.active=%s\n' "$draft_worker_path_was_active" \
  | sudo tee -a "$rollback_manifest" >/dev/null
sudo test -s "$rollback_manifest"
printf 'Draft-worker rollback backup: %s\n' "$BACKUP_ROOT"
)
```

Copy the reviewed source bundle to the host as described in [Deploy To OpenVPN
Host](#deploy-to-openvpn-host), then invoke only the dedicated draft-worker
installer from the extracted source directory:

```bash
cd /tmp/openvpn-web-src
SUDO_PASSWORD='<sudo-password>' bash deploy/install-server-draft-worker.sh
```

That installer installs only `/usr/local/sbin/server-draft-worker`, the
root-owned `/usr/local/lib/openvpn-web-server-draft-worker` bootstrap/module
runtime, the two `server-draft-worker` unit files, the three `server-drafts`
directories, and the derived observer public key. The runtime executes through
root-owned `/usr/bin/python3 -I`; it never imports code, an interpreter, or
dependencies from the generic web-writable `/opt/openvpn-web` bundle. It also changes `/var/lib/openvpn-web` from
the legacy `openvpn-web:openvpn-web 0755` state to `root:openvpn-web 1770`, and
establishes `server-drafts` as `root:openvpn-web 0750`. Group write keeps the
web application's SQLite directory usable; the sticky parent prevents the web
account from replacing the root-owned draft root. The installer validates every
existing draft-path component and canonical path before this mutation and
rejects existing symlinks or any unconstrained parent metadata. During both a
legacy migration and a hardened retry it temporarily removes web write access,
revalidates the namespace, and chooses either an exclusive root creation or an
already-root-owned entry; it never follows a check-then-chown path while the
parent is web-writable. It reloads
systemd and enables only
`server-draft-worker.path`; it does not alter the application bundle, collector
configuration or timers, OpenVPN, or any unrelated service. Do not enable or
start `server-draft-worker.service` directly. The path unit starts the worker
when public queue work becomes visible. Each invocation uses a bounded drain
cycle; if durable requests or crash-recovery claims remain, exit status 75 and
`Restart=on-failure` rearm the same singleton service without relying on a new
filesystem event. The worker exits successfully once the queue is drained.
Verify that boundary and the public-key access required by the web application:

If the installer exits after locking the namespace, it deliberately leaves the
parent non-web-writable instead of reopening a partially hardened path. Use the
validated rollback below to restore the captured parent metadata; do not repair
ownership or modes ad hoc.

```bash
sudo systemctl is-enabled server-draft-worker.path
sudo systemctl is-active server-draft-worker.path
sudo systemctl status server-draft-worker.path --no-pager
sudo stat -c '%U:%G %a %n' /etc/openvpn-web/server-observer.pub
sudo -u openvpn-web test -r /etc/openvpn-web/server-observer.pub
```

The public key must be readable through the `openvpn-web` group (the installer
sets it to `root:openvpn-web` with mode `0644`). Do not run a target SSH test
as part of this deployment rehearsal. A target interaction begins only after
an operator has intentionally created a draft in `/network/server-drafts` and
completed the documented fingerprint-confirmation workflow.

### Rollback

If this handoff must be rolled back, first set `BACKUP_ROOT` to the exact path
printed by the backup command above. The validation below rejects a guessed,
unrelated, or symlinked backup root and verifies every restore source before
stopping services, replacing units, or deleting draft state:

```bash
(
set -euo pipefail

BACKUP_ROOT='/root/openvpn-web-server-drafts-backup-20260720120000'
backup_name="$(basename -- "$BACKUP_ROOT")"
if ! [[ "$backup_name" =~ ^openvpn-web-server-drafts-backup-[0-9]{14}$ ]] \
  || ! [[ "$BACKUP_ROOT" == "/root/$backup_name" ]]; then
  echo 'refusing an unvalidated draft-worker backup root' >&2
  exit 2
fi
# Reject the supplied directory itself before readlink can hide that symlink.
if sudo test -L "$BACKUP_ROOT"; then
  echo 'refusing a symlinked draft-worker backup root' >&2
  exit 2
fi
resolved_backup_root="$(sudo readlink -e -- "$BACKUP_ROOT")"
if ! [[ "$resolved_backup_root" == "/root/$backup_name" ]]; then
  echo 'refusing a resolved backup root outside the draft-worker backup namespace' >&2
  exit 2
fi
BACKUP_ROOT="$resolved_backup_root"
rollback_manifest="$BACKUP_ROOT/rollback.assets"
if ! sudo test -d "$BACKUP_ROOT" || sudo test -L "$BACKUP_ROOT" || \
  ! sudo test -f "$rollback_manifest" || sudo test -L "$rollback_manifest"; then
  echo 'draft-worker rollback backup root or manifest is incomplete or unsafe' >&2
  exit 2
fi
backup_root_metadata="$(sudo stat -c '%u:%g:%a' -- "$BACKUP_ROOT")"
manifest_metadata="$(sudo stat -c '%u:%g:%a' -- "$rollback_manifest")"
if ! [[ "$backup_root_metadata" == "0:0:700" ]] \
  || ! [[ "$manifest_metadata" == "0:0:600" ]]; then
  echo 'draft-worker rollback backup ownership or mode is unsafe' >&2
  exit 2
fi

# A present source must be a non-symlinked regular file/directory. If the
# prior asset was absent, the manifest must not smuggle a restore source into
# the backup. This preserves the first-deployment state during rollback.
asset_state() {
  local asset_name="$1" asset_type="$2" source_path="$3"
  local present_count absent_count
  present_count="$(sudo grep -Fxc "$asset_name=present" "$rollback_manifest" || true)"
  absent_count="$(sudo grep -Fxc "$asset_name=absent" "$rollback_manifest" || true)"
  if [[ "$present_count" == 1 && "$absent_count" == 0 ]]; then
    if ! sudo test "$asset_type" "$source_path" \
      || { [[ "$asset_type" != -L ]] && sudo test -L "$source_path"; }; then
      echo "draft-worker rollback source is unsafe: $asset_name" >&2
      exit 2
    fi
    printf 'present'
  elif [[ "$present_count" == 0 && "$absent_count" == 1 ]]; then
    if sudo test -e "$source_path" || sudo test -L "$source_path"; then
      echo "draft-worker rollback has an unexpected source for absent asset: $asset_name" >&2
      exit 2
    fi
    printf 'absent'
  else
    echo "draft-worker rollback manifest lacks a valid state for: $asset_name" >&2
    exit 2
  fi
}

reject_nested_symlinks() {
  local root="$1" symlink_path
  if ! symlink_path="$(sudo find -P "$root" -type l -print -quit)"; then
    echo "cannot inspect draft tree for nested symlinks: $root" >&2
    exit 2
  fi
  if [[ -n "$symlink_path" ]]; then
    echo "refusing nested symlink in draft tree: $symlink_path" >&2
    exit 2
  fi
}

worker_wrapper_state="$(asset_state server-draft-worker -f "$BACKUP_ROOT/server-draft-worker")"
worker_service_state="$(asset_state server-draft-worker.service -f "$BACKUP_ROOT/server-draft-worker.service")"
worker_path_state="$(asset_state server-draft-worker.path -f "$BACKUP_ROOT/server-draft-worker.path")"
worker_path_wants_state="$(asset_state server-draft-worker.path.wants -L "$BACKUP_ROOT/server-draft-worker.path.wants")"
observer_public_key_state="$(asset_state server-observer.pub -f "$BACKUP_ROOT/server-observer.pub")"
worker_runtime_state="$(asset_state server-draft-worker-runtime -d "$BACKUP_ROOT/server-draft-worker-runtime")"
draft_state="$(asset_state server-drafts -d "$BACKUP_ROOT/server-drafts")"
if [[ "$worker_runtime_state" == present ]]; then
  reject_nested_symlinks "$BACKUP_ROOT/server-draft-worker-runtime"
fi
if [[ "$draft_state" == present ]]; then
  reject_nested_symlinks "$BACKUP_ROOT/server-drafts"
fi

if [[ "$worker_path_wants_state" == present ]] \
  && ! [[ "$(sudo readlink -- "$BACKUP_ROOT/server-draft-worker.path.wants")" == "../server-draft-worker.path" ]]; then
  echo 'refusing an unexpected draft-worker path enablement symlink' >&2
  exit 2
fi
parent_metadata_archive="$BACKUP_ROOT/openvpn-web-parent.tar"
if ! sudo test -f "$parent_metadata_archive" || sudo test -L "$parent_metadata_archive" \
  || ! sudo grep -Fxq 'openvpn-web-parent-metadata=present' "$rollback_manifest" \
  || ! [[ "$(sudo tar --list --file="$parent_metadata_archive")" == "var/lib/openvpn-web/" ]]; then
  echo 'draft-worker parent metadata archive is incomplete or unsafe' >&2
  exit 2
fi
if sudo grep -Fxq 'server-draft-worker.path.active=active' "$rollback_manifest" \
  && ! sudo grep -Fxq 'server-draft-worker.path.active=inactive' "$rollback_manifest"; then
  worker_path_active_state=active
elif sudo grep -Fxq 'server-draft-worker.path.active=inactive' "$rollback_manifest" \
  && ! sudo grep -Fxq 'server-draft-worker.path.active=active' "$rollback_manifest"; then
  worker_path_active_state=inactive
else
  echo 'draft-worker rollback manifest lacks one prior path active state' >&2
  exit 2
fi

# The deployed parent is normally group-writable so the web SQLite file remains
# usable. Lock it before any target revalidation, removal, or archive copy. The
# metadata-only archive validated above restores the captured pre-handoff state
# after the draft root is safely restored.
DRAFT_PARENT=/var/lib/openvpn-web
lock_draft_parent_for_restore() {
  local path resolved metadata
  for path in /var /var/lib; do
    if sudo test -L "$path" || ! sudo test -d "$path"; then
      echo "unsafe rollback namespace component: $path" >&2
      exit 2
    fi
    resolved="$(sudo readlink -e -- "$path")"
    metadata="$(sudo stat -c '%U:%G:%a' -- "$path")"
    if [[ "$resolved" != "$path" ]] || [[ "$metadata" != root:root:755 ]]; then
      echo "unexpected rollback namespace metadata: $path" >&2
      exit 2
    fi
  done
  if sudo test -L "$DRAFT_PARENT" || ! sudo test -d "$DRAFT_PARENT"; then
    echo 'draft-worker rollback parent is not a real directory' >&2
    exit 2
  fi
  resolved="$(sudo readlink -e -- "$DRAFT_PARENT")"
  metadata="$(sudo stat -c '%U:%G:%a' -- "$DRAFT_PARENT")"
  if [[ "$resolved" != "$DRAFT_PARENT" ]]; then
    echo 'draft-worker rollback parent is outside its canonical path' >&2
    exit 2
  fi
  case "$metadata" in
    openvpn-web:openvpn-web:755|root:openvpn-web:1770|root:openvpn-web:1750) ;;
    *)
      echo 'draft-worker rollback parent has unconstrained ownership or mode' >&2
      exit 2
      ;;
  esac

  # /var/lib is root-owned and was just validated, so the parent entry cannot
  # be replaced. Keep chmod immediately adjacent to chown: after these two
  # commands neither the web owner nor openvpn-web group can mutate children.
  sudo chown root:openvpn-web "$DRAFT_PARENT"
  sudo chmod 1750 "$DRAFT_PARENT"

  for path in /var /var/lib; do
    if sudo test -L "$path" || ! sudo test -d "$path" \
      || [[ "$(sudo readlink -e -- "$path")" != "$path" ]] \
      || [[ "$(sudo stat -c '%U:%G:%a' -- "$path")" != root:root:755 ]]; then
      echo "rollback namespace changed while locking: $path" >&2
      exit 2
    fi
  done
  if sudo test -L "$DRAFT_PARENT" || ! sudo test -d "$DRAFT_PARENT" \
    || [[ "$(sudo readlink -e -- "$DRAFT_PARENT")" != "$DRAFT_PARENT" ]]; then
    echo 'draft-worker rollback parent changed while locking' >&2
    exit 2
  fi
  metadata="$(sudo stat -c '%U:%G:%a' -- "$DRAFT_PARENT")"
  if [[ "$metadata" != root:openvpn-web:1750 ]]; then
    echo 'draft-worker rollback parent lock did not hold' >&2
    exit 2
  fi
}

validate_locked_live_draft_root() {
  local draft_root=/var/lib/openvpn-web/server-drafts resolved metadata
  if sudo test -L "$draft_root"; then
    echo 'refusing a symlinked live draft root during rollback' >&2
    exit 2
  elif sudo test -e "$draft_root"; then
    if ! sudo test -d "$draft_root"; then
      echo 'live draft root has an unexpected type during rollback' >&2
      exit 2
    fi
    resolved="$(sudo readlink -e -- "$draft_root")"
    metadata="$(sudo stat -c '%U:%G:%a' -- "$draft_root")"
    if [[ "$resolved" != "$draft_root" ]] \
      || [[ "$metadata" != root:openvpn-web:750 ]]; then
      echo 'live draft root is outside the locked rollback contract' >&2
      exit 2
    fi
  fi
}

lock_draft_parent_for_restore

# From this point every failure stops the procedure before later mutations.
# BEGIN draft-worker rollback unit quiescence
systemd_unit_load_state() {
  local unit="$1" load_state
  if ! load_state="$(sudo systemctl show --property=LoadState --value "$unit")" \
    || [[ -z "$load_state" ]]; then
    echo "cannot determine LoadState for $unit during rollback" >&2
    exit 2
  fi
  printf '%s' "$load_state"
}

draft_worker_path_load_state="$(systemd_unit_load_state server-draft-worker.path)"
case "$draft_worker_path_load_state" in
  loaded)
    sudo systemctl stop server-draft-worker.path
    sudo systemctl disable server-draft-worker.path
    ;;
  not-found) ;;
  *)
    echo "draft-worker path has an unexpected rollback load state: $draft_worker_path_load_state" >&2
    exit 2
    ;;
esac

draft_worker_service_load_state="$(systemd_unit_load_state server-draft-worker.service)"
case "$draft_worker_service_load_state" in
  loaded) sudo systemctl stop server-draft-worker.service ;;
  not-found) ;;
  *)
    echo "draft worker has an unexpected rollback load state: $draft_worker_service_load_state" >&2
    exit 2
    ;;
esac
# END draft-worker rollback unit quiescence
validate_locked_live_draft_root
if sudo test -d "$DRAFT_PARENT/server-drafts"; then
  reject_nested_symlinks "$DRAFT_PARENT/server-drafts"
fi

restore_asset() {
  local state="$1" asset_type="$2" source_path="$3" target_path="$4"
  [[ "$asset_type" == -f || "$asset_type" == -L ]]
  sudo rm -f -- "$target_path"
  if [[ "$state" == present ]]; then
    sudo cp --archive --preserve=all -- "$source_path" "$target_path"
  fi
}

restore_asset "$worker_wrapper_state" -f "$BACKUP_ROOT/server-draft-worker" /usr/local/sbin/server-draft-worker
restore_asset "$worker_service_state" -f "$BACKUP_ROOT/server-draft-worker.service" /etc/systemd/system/server-draft-worker.service
restore_asset "$worker_path_state" -f "$BACKUP_ROOT/server-draft-worker.path" /etc/systemd/system/server-draft-worker.path
restore_asset "$observer_public_key_state" -f "$BACKUP_ROOT/server-observer.pub" /etc/openvpn-web/server-observer.pub
for runtime_namespace_component in /usr /usr/local /usr/local/lib; do
  if sudo test -L "$runtime_namespace_component" \
    || ! sudo test -d "$runtime_namespace_component" \
    || [[ "$(sudo readlink -e -- "$runtime_namespace_component")" != "$runtime_namespace_component" ]] \
    || [[ "$(sudo stat -c '%U:%G:%a' -- "$runtime_namespace_component")" != root:root:755 ]]; then
    echo "unsafe draft-worker runtime namespace: $runtime_namespace_component" >&2
    exit 2
  fi
done
if sudo test -L /usr/local/lib/openvpn-web-server-draft-worker; then
  echo 'refusing a symlinked live draft-worker runtime during rollback' >&2
  exit 2
elif sudo test -e /usr/local/lib/openvpn-web-server-draft-worker \
  && ! sudo test -d /usr/local/lib/openvpn-web-server-draft-worker; then
  echo 'live draft-worker runtime has an unexpected type during rollback' >&2
  exit 2
fi
sudo rm -rf -- /usr/local/lib/openvpn-web-server-draft-worker
if [[ "$worker_runtime_state" == present ]]; then
  sudo cp --archive --preserve=all -- "$BACKUP_ROOT/server-draft-worker-runtime" /usr/local/lib/openvpn-web-server-draft-worker
fi
sudo rm -rf -- /var/lib/openvpn-web/server-drafts
if [[ "$draft_state" == present ]]; then
  sudo cp --archive --preserve=all -- "$BACKUP_ROOT/server-drafts" /var/lib/openvpn-web/server-drafts
fi
restore_asset "$worker_path_wants_state" -L "$BACKUP_ROOT/server-draft-worker.path.wants" /etc/systemd/system/multi-user.target.wants/server-draft-worker.path
# Restore parent metadata last, after draft-root removal/copy changed its mtime.
sudo tar --extract --file="$parent_metadata_archive" \
  --acls --xattrs --selinux --numeric-owner --same-owner --same-permissions --no-recursion \
  --directory=/ var/lib/openvpn-web/
sudo systemctl daemon-reload
if [[ "$worker_path_active_state" == active ]]; then
  sudo systemctl start server-draft-worker.path
fi
)
```

Do not disable or restart OpenVPN, and do not change collector configuration or
collector timers during rollback. This rollback intentionally leaves all
non-draft services and assets untouched. It validates the complete backup set
before locking `/var/lib/openvpn-web` to `root:openvpn-web 1750`; only then does
it stop the draft units, revalidate the live root, remove it, and copy the
archive into a destination the web group cannot replace. A successful rollback
restores the captured parent metadata last. If rollback fails after the lock,
leave the parent locked and resume the same validated procedure rather than
reopening a partially restored namespace by hand.

## Network Observer Setup

The installer creates:

- `/usr/local/sbin/netctl`
- `netctl-collect.service`
- `netctl-collect.timer`
- `netctl-reconcile.service`
- `netctl-reconcile.timer`
- `netctl-retention.service`
- `netctl-retention.timer`
- Linux service user `netctl`; any separately approved collection runs as this user, not root.

The generic installer does not generate RouterOS source YAML, secrets, or a
collector database. On a host with a running systemd manager, it verifies the
loaded Netctl services and then enables the three Netctl timers; an exit-77
non-systemd verification skip must be remediated before production use.
Provision operational source files manually only after the required deployment
approval; it preserves any existing `/etc/netctl` configuration.

Before the first real collection, configure a read-only RouterOS API user and put its password into `/etc/netctl/secrets.env`:

```bash
ssh ui-vpn-deploy "printf '%s\n' '<sudo-password>' | sudo -S install -m 0640 -o root -g netctl /dev/null /etc/netctl/secrets.env"
ssh ui-vpn-deploy "printf '%s\n' '<sudo-password>' | sudo -S sh -c 'printf %s\\n \"NETCTL_SECRET_MIKROTIK_MAIN_PASSWORD='\"'\"'STRONG_PASSWORD'\"'\"'\" > /etc/netctl/secrets.env'"
```

For the remote m-arhiv hEX, `netctl` uses SSH because that router is RouterOS 6 and may not expose API to the OpenVPN host. An approved operator must provision `/etc/netctl/sources.d/mikrotik-hex.yaml`; the required private key is `/var/lib/netctl/.ssh/m_arhiv_hex_rsa`, owned by `netctl` with mode `0600`.

Recommended RouterOS configuration:

```routeros
/user group add name=netobserver policy=read,api,test,!local,!telnet,!ssh,!ftp,!reboot,!write,!policy,!winbox,!password,!web,!sniff,!sensitive,!romon
/user add name=netobserver group=netobserver password="STRONG_PASSWORD"
/ip service set api-ssl disabled=no address=192.168.100.30/32 port=8729
/ip service set api disabled=yes
```

Temporary non-TLS API fallback:

```routeros
/ip service set api disabled=no address=192.168.100.30/32 port=8728
```

Remote hEX SSH requirements:

```routeros
/ip service set ssh address=192.168.99.176/32,192.168.100.30/32
/user ssh-keys import user=asmr_admin public-key-file=netctl-openvpn-to-m-arhiv.pub
```

Verify:

```bash
ssh ui-vpn-deploy "printf '%s\n' '<sudo-password>' | sudo -S /usr/local/sbin/netctl --json sources test mikrotik-main"
ssh ui-vpn-deploy "printf '%s\n' '<sudo-password>' | sudo -S /usr/local/sbin/netctl --json sources test mikrotik-hex"
ssh ui-vpn-deploy "printf '%s\n' '<sudo-password>' | sudo -S /usr/local/sbin/netctl --json ipsec status"
ssh ui-vpn-deploy "printf '%s\n' '<sudo-password>' | sudo -S /usr/local/sbin/netctl --json collect mikrotik-main"
ssh ui-vpn-deploy "printf '%s\n' '<sudo-password>' | sudo -S /usr/local/sbin/netctl --json hosts list"
```

The web pages are:

- `/network/dashboard`
- `/network/hosts`
- `/network/sources`
- `/network/interfaces`
- `/network/routes`
- `/network/ipsec`
- `/network/backups`
- `/network/collect`

OpenVPN addressing and site-to-site checks:

```bash
ssh ui-vpn-deploy "printf '%s\n' '<sudo-password>' | sudo -S /usr/local/sbin/vpnctl --json server-config inspect"
ssh ui-vpn-deploy "printf '%s\n' '<sudo-password>' | sudo -S /usr/local/sbin/vpnctl --json validate-network-plan"
ssh ui-vpn-deploy "printf '%s\n' '<sudo-password>' | sudo -S /usr/local/sbin/vpnctl --json nat-status"
ssh ui-vpn-deploy "printf '%s\n' '<sudo-password>' | sudo -S /usr/local/sbin/vpnctl --json site-routes list"
ssh ui-vpn-deploy "printf '%s\n' '<sudo-password>' | sudo -S /usr/local/sbin/vpnctl --json preview test_router_s2s router_vipnet 192.168.50.201 --client-type router_site_to_site --remote-lan 192.168.51.0/24 --create-server-route"
```

Expected addressing:

- OpenVPN tunnel pool: `192.168.50.0/24`.
- OpenVPN server tunnel IP: `192.168.50.1`.
- User VPN-IP range: `192.168.50.2-199`.
- Router VPN-IP range: `192.168.50.200-249`.
- Remote LANs behind site-to-site routers: `192.168.51.0/24`, `192.168.52.0/24`.

The expected production design is routing without SNAT from OpenVPN to ViPNet. `nat-status` should report `mode=disabled_expected`; legacy `vipnet-openvpn-nat.service` and `VIPNET_OPENVPN_SNAT` should be inactive or absent.

`openvpn-server@server.service` starts OpenVPN with `--status /run/openvpn-server/status-server.log`; this command-line setting overrides any `status` directive in `server.conf`. Set `STATUS_LOG` to that runtime path so `vpnctl connected --source status-log` uses the live fallback file.

## WireGuard policy-routing health

The VLAN50 (`ens18.50`) egress policy is intentionally narrow: only mark `0x1`,
priority `1000`, table `123`, and the `VPN_POLICY_MARK` / `VPN_POLICY_NAT`
chains belong to `vpn-policy.service`. `wg0.conf` must retain `Table = off` so
WireGuard cannot install a global default route.

`vpn-policy-reconcile.timer` runs once per minute and repairs only drift in
those owned objects. It first probes the active state (when `wg0` exists) or
the fail-closed state (when it does not); a healthy state is not flushed or
rebuilt. The reconciler shares `/run/lock/vpn-policy.lock` with
`vpn-policy.service`, so a timer tick cannot race the normal policy-service
lifecycle. It never starts, restarts, stops, or reconfigures WireGuard or
OpenVPN. If a WG peer fails, VLAN50 remains fail-closed until an operator or
the normal WG service lifecycle brings `wg0` back.

`vpn-runtime-health.timer` is deliberately separate and alarm-only: it runs
`vpnctl --json runtime-health --strict` once per minute and records an error in
journald if OpenVPN management, `wg0`, the handshake, table 123 or its managed
chains disappear. It never changes routes, firewall rules, or services.

Use these post-deploy checks or an explicit scoped repair:

```bash
sudo systemctl status vpn-policy-reconcile.timer vpn-runtime-health.timer --no-pager
sudo systemctl start vpn-policy-reconcile.service
sudo /usr/local/sbin/vpnctl --json runtime-health --strict
curl -fsS -H "Authorization: Bearer $OPENVPN_WEB_API_TOKEN" http://127.0.0.1:8088/api/v1/runtime-health
```

`systemctl start vpn-policy-reconcile.service` is the explicit repair command:
it only writes the managed PBR/NAT objects if its probe finds drift, and never
starts, stops, or restarts WireGuard or OpenVPN. The other commands shown are
read-only. The final command is the read-only Bearer integration endpoint. Browser users
do not use that token: an authenticated session can view the same sanitized
state in `/network/dashboard`, whose VPN Runtime card polls
`/network/runtime-health` every 30 seconds. An unauthenticated request to the
session endpoint redirects with HTTP 303 to `/login`. The card displays only
the health fields and redacts key-like values, endpoint names, IP addresses,
and ports from warning/error text before rendering it.

Use the acceptance and maintenance-window procedure in
[`wg-policy-resilience-deploy-rollback.md`](runbooks/wg-policy-resilience-deploy-rollback.md).

## Route Update Behavior

When client networks are changed from the web UI or API, the app writes CCD through `vpnctl`, runs auto sync, then calls `reconnect-client`. If the client is connected and OpenVPN management is available, the session is dropped so the client reconnects and receives fresh pushed routes. If the client is offline, the new CCD is applied at the next connection.

For `router_site_to_site` clients, `vpnctl` writes an `iroute` into the CCD and can add the matching server `route` only inside its managed block. Do not add remote LAN routes by hand outside the managed block; use `vpnctl --json site-routes add ...` and run `vpnctl --json validate-network-plan` before and after changes.

## Safety Rules

- Do not edit OpenVPN PKI, CRL, CCD, `.ovpn`, iptables or systemd directly from the web app.
- Use `vpnctl --json` for all privileged OpenVPN changes.
- Do not expose a delete-client API or MCP tool. Disable clients instead.
- Require `confirm_client` and `reason` for client-impacting API/MCP actions.
- Keep bearer tokens, password files, generated configs and private keys out of git.

## ACTI in the existing Server Observer

The `acti` and `acti_backup` roles extend `server-observer.timer`; no additional
daemon or notification destination is introduced. Keep the six existing role
definitions unchanged. Configuration remains the exact local-only
`{role, host, user, checks}` target shape. Browser/API reads never collect data.
The authenticated page is `/network/server-health`; the existing API-token
boundary protects `/api/v1/network/server-health`.

For `acti`, `host` must match the ACTI certificate SAN and published OIDC issuer.
The only SSH command is `/usr/bin/sudo -n /usr/local/sbin/acti-v3-observe`.
Its `acti-observer-v1` JSON has exactly `format`, six boolean `services`
(`frontend`, `api`, `postgres`, `redis`, `worker`, `keycloak`) and the boolean
fields `worker_heartbeat`, `mounts_verified`, `storage_capacity`,
`outbox_healthy`, `backup_fresh`, `backup_check_fresh`. Missing, extra or
incorrectly typed fields fail closed. The observer also accepts `acti-observer-v2`,
which adds `backup_job` with the daily systemd job state, UTC completion time,
process exit code and timer state. Deploy this observer before updating the ACTI
helper to v2. The source helper, forced SSH key,
source-address restriction, sudo rule and pinned host key require separately
verified operational preparation. Never copy an operator's private key.

Three independent gateway-origin HTTPS GETs check `/api/v1/health/live`,
`/api/v1/health/ready` and `/idp/realms/acti/.well-known/openid-configuration`,
even when SSH fails. They require the fixed public CA file
`/etc/openvpn-web/acti-ca.crt`, root-owned mode 0644, normal certificate/hostname
verification, JSON bodies no larger than 16 KiB, three seconds per request and
a ten-second total budget. Proxy variables, cookies and redirects are ignored.
Readiness requires database/Redis/storage to be true; discovery requires the
exact issuer and HTTPS endpoints within the same origin and realm. Installing
the observer validates the CA before stopping its timer when `acti` is configured;
the optional read-only systemd bind leaves other roles usable without that CA.
The installer does not install trust or create credentials.

Set `https_host` on the `acti` target when the public HTTPS name differs from
the SSH target. The observer uses `https_host` for the TLS hostname, HTTP Host,
and OIDC issuer. It connects to the configured `host` address for both SSH and
HTTPS.

For `acti_backup`, identify the actual host containing the ACTI backup repository
and verify its machine identity and `ACTIBackup` provider before configuring a
target. An existing `file_server` role can point to a different machine; never
copy its transport details without that verification. Use a dedicated confined
reader and a separately verified SSH host pin; preserve the existing SFTP backup
account and all earlier role definitions.
The fixed PowerShell probe reads only the newest `ACTIBackup` Application event;
it never changes a Windows task, script, account, ACL or backup file. The exact
`acti-backup-watchdog-v1` receipt must have compatible event/status fields,
nonnegative finite metrics, fresh UTC report/event timestamps (30 hours, up to
five minutes clock skew), and no unknown/duplicate fields. Snapshot freshness
uses the snapshot timestamp at collection time, rather than trusting an old
reported age. Capacity requires at least 100 GiB free and at most 300 GiB in the
repository. The `acti-backup-observer-v1` response has empty `services` and
three booleans, `watchdog_fresh`, `backup_snapshot_fresh` and
`repository_capacity`. A valid watchdog report also provides the snapshot
count and, when the snapshot timestamp is consistent, its age at collection.
If SSH uses a forced command, deploy the same fixed probe body on the target
and verify the installed reader through the ordinary collector. Preserve the
forced command and its existing file permissions.
Unavailable providers or malformed evidence remain visible as failure/unknown.

Acceptance must verify healthy and controlled failure fixtures, strict TLS,
both roles in the ordinary read-only page/API, existing role preservation,
and timer freshness. Source-code tests do not establish live acceptance or
delivery of an external notification; notification delivery is a separate
existing-channel contract.

### Dedicated Helpdesk route listener

Use the separate installer for each Helpdesk environment on the
UI_VPN host. The listener accepts only POST /api/v1/network/diagnostics/checks
from the configured Helpdesk IPv4 peer over TLS. A dedicated bearer credential
authorizes only the fixed linux_route destination. It returns the route status
and check time from the local kernel lookup. The worker runs without root
privileges and writes the check outcome to its systemd journal.

Use a root-owned 0700 directory at `/etc/openvpn-web/helpdesk-route-staging` for
staging or `/etc/openvpn-web/helpdesk-route-production` for production.
Install three root-owned 0600 files in it through the protected channel.

- token.sha256 contains the lowercase SHA-256 digest of the independently issued
  environment token. Install the original token in Helpdesk's protected credential
  file.
- tls-cert.pem contains the server certificate chain with the assigned listener
  IP in its subject alternative name.
- tls-key.pem contains the corresponding private key. Place the issuing CA's
  public certificate in Helpdesk's trust store.

From an exact Git archive, supply the offline wheels for
deploy/helpdesk-route-staging-requirements.txt and run:

~~~bash
sudo bash deploy/install-helpdesk-route-staging.sh \
  "$LISTEN_IP" "$PORT" "$STAGING_PEER_IP" "$DESTINATION_IP" "$WHEELHOUSE"
~~~

For production, choose a distinct port, issue separate credentials and run:

~~~bash
sudo bash deploy/install-helpdesk-route-staging.sh --production \
  "$LISTEN_IP" "$PRODUCTION_PORT" "$PRODUCTION_PEER_IP" "$DESTINATION_IP" "$WHEELHOUSE"
~~~

The production service is `helpdesk-ui-vpn-route-production.service`. Use the
same `--production` switch with `--disable` to stop that listener.

The installer refuses an occupied port or existing deployment paths, verifies
wheel hashes, and rolls back a failed activation. Verify the fixed route lookup
from the corresponding Helpdesk host over certificate-validated TLS. Exercise
the rejected token, destination, and method with the same TLS client. Record
only the HTTP statuses and the successful check's result.

Use `sudo bash deploy/install-helpdesk-route-staging.sh --disable` to stop the
staging listener. The disable operations preserve the environment's protected
credential files for recovery.
