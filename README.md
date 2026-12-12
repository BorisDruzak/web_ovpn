# web_ovpn

FastAPI/Jinja2 web UI for managing OpenVPN profiles through `vpnctl`, plus a read-only Network Observer backend through `netctl`.

## Условия использования

© 2026 Дрыжак Борис Николаевич. Для коммерческого использования собственного кода
web_ovpn требуется предварительное письменное разрешение правообладателя и
отдельный лицензионный договор. См. [LICENSE](LICENSE) и [COPYRIGHT](COPYRIGHT).
OpenVPN и другие [сторонние компоненты](THIRD_PARTY_NOTICES.md) сохраняют свои лицензии.

## Documentation

Deployment runbook: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

Inventory optionally uses Endpoint Platform through its published HTTPS SDK.
See the [Endpoint service-client runbook](docs/runbooks/inventory-endpoint-platform-service-client.md)
for the separate administrative client with `devices.read`, `context.read`
and `context.collect`, protected token/CA files, immutable SDK release lock,
pre-enable smoke and rollback. `ENDPOINT_PLATFORM_ENABLED=0` is the default;
the SDK release must be supplied and pinned before enablement. Inventory keeps
manual/Netctl data and last saved Endpoint context usable during an outage.

ALT Linux workstation deployment context: [docs/ALT_LINUX_AUTOINSTALL.md](docs/ALT_LINUX_AUTOINSTALL.md).

Руководство по автоустановке через веб: [Рабочие места — гайд оператора](docs/WORKSTATIONS_WEB_GUIDE.md).

The separate **Рабочие места** section at `/workstations` provides protected
Setup planning, explicit existing-employee/device links, AD/DNS/network/inventory
comparison, step-by-step job progress and sanitized journals. Setup retains the
native sequential queue. Employee creation remains unavailable. Integration is
disabled until its separate directory identity and restricted gateway pass
deployment checks. See the [workstation runbook](docs/runbooks/workstations.md)
and [existing MCP extension](docs/runbooks/workstations-mcp.md).

## Security Model

- The web app does not edit OpenVPN PKI, CRL, CCD, `.ovpn`, iptables, RouterOS, or systemd directly.
- Privileged OpenVPN actions go through `vpnctl --json ...`.
- Network inventory actions go through `netctl --json ...`.
- `app/vpnctl_client.py` and `app/netctl_client.py` use `subprocess.run([...], shell=False)`.
- API uses a bearer token; `/etc/openvpn-web/openvpn-web.env` stores only `OPENVPN_WEB_API_TOKEN_HASH`.
- Dangerous client actions require POST, CSRF, and explicit confirmation.
- Client delete is intentionally not exposed; disable is the supported destructive action.
- Network Observer is read-only for MikroTik in the MVP.
- Network Observer secrets are kept outside SQLite in `/etc/netctl/secrets.env`.

## Install

```bash
sudo apt-get update
sudo apt-get install -y python3-venv
sudo useradd --system --home /opt/openvpn-web --shell /usr/sbin/nologin openvpn-web
sudo mkdir -p /opt/openvpn-web /etc/openvpn-web /var/lib/openvpn-web
sudo chown -R openvpn-web:openvpn-web /opt/openvpn-web /var/lib/openvpn-web
```

Copy the project to `/opt/openvpn-web`, then:

```bash
cd /opt/openvpn-web
sudo -u openvpn-web python3 -m venv .venv
sudo -u openvpn-web .venv/bin/pip install -r requirements.txt
sudo install -m 0440 deploy/sudoers-openvpn-web /etc/sudoers.d/openvpn-web
sudo visudo -cf /etc/sudoers.d/openvpn-web
sudo install -m 0644 deploy/openvpn-web.service /etc/systemd/system/openvpn-web.service
sudo systemctl daemon-reload
sudo systemctl enable --now openvpn-web.service
```

The installer script `deploy/install-openvpn-web.sh` performs the production install, including `vpnctl`, `netctl`, env defaults, and systemd units.

## Environment

Example `/etc/openvpn-web/openvpn-web.env`:

```env
DATABASE_URL=sqlite:////var/lib/openvpn-web/openvpn-web.sqlite
VPNCTL_PATH=/usr/local/sbin/vpnctl
VPNCTL_USE_SUDO=1
NETCTL_PATH=/usr/local/sbin/netctl
NETCTL_USE_SUDO=1
NETCTL_SUDO_USER=netctl
NETWORK_OBSERVER_ENABLED=1
APP_SECRET_KEY=<long-random-secret>
ADMIN_USERNAME=admin
ADMIN_PASSWORD=<initial-admin-password>
OPENVPN_WEB_API_TOKEN_HASH=<sha256-hex-of-token>
OPENVPN_WEB_API_ACTOR=api:codex-local
OUT_DIR=/etc/openvpn/client-generator/output
SHARE_OUT_DIR=/mnt/antares_soft/vpn_config
ARCHIVE_DIR=/etc/openvpn/client-generator/archive
ROUTEROS_BACKUP_DIR=/var/backups/routeros
DOWNLOAD_TOKEN_TTL_MINUTES=15
```

## OpenVPN Management

Recommended setup is through `vpnctl`:

```bash
sudo vpnctl --json server-config apply \
  --status-interval 10 \
  --status-version 2 \
  --enable-management \
  --management-socket /run/openvpn/server.sock \
  --management-client-group openvpn-web \
  --management-log-cache 300 \
  --restart

sudo vpnctl --json management test
sudo vpnctl --json connected --source auto
```

When a client network/template changes, the web UI runs sync and then `reconnect-client` so connected clients receive fresh pushed routes on reconnect.

## Network Observer

Network Observer adds a second read-only backend:

Before deploying the context-import migration, follow the
[netctl context-import backup and rollback runbook](docs/runbooks/netctl-context-import-backup-rollback.md).
Before deploying the runtime asset identity migration, follow the
[runtime asset identity backup and rollback runbook](docs/runbooks/netctl-runtime-asset-identity-backup-rollback.md).
The sanitized production closure record for migration 2 is available in
[runtime asset identity production verification](docs/verification/netctl-runtime-asset-identity-production.md).
The deployment readiness record for the live runtime writer and active-context
classifier is [netctl live-context readiness](docs/verification/netctl-live-context-readiness.md).

```bash
sudo /usr/local/sbin/netctl --json sources list
sudo /usr/local/sbin/netctl --json sources test mikrotik-main
sudo /usr/local/sbin/netctl --json sources test mikrotik-hex
sudo /usr/local/sbin/netctl --json collect mikrotik-main
sudo /usr/local/sbin/netctl --json hosts list
sudo /usr/local/sbin/netctl --json dashboard
sudo /usr/local/sbin/netctl --json runtime-assets status
sudo /usr/local/sbin/netctl --json ipsec status
```

`sources list` reads the last committed source inventory from the initialized database. Collection and source-management commands synchronize configured sources.

Main files:

- `/usr/local/sbin/netctl` - CLI wrapper.
- `/etc/netctl/sources.d/mikrotik-main.yaml` - central MikroTik source metadata without password.
- `/etc/netctl/sources.d/mikrotik-hex.yaml` - m-arhiv hEX source metadata, using the `netctl` SSH key.
- `/etc/netctl/secrets.env` - root-owned secrets file readable by the `netctl` group.
- `/var/lib/netctl/netctl.sqlite` - SQLite snapshots owned by the `netctl` service user.
- `netctl-collect.timer` - primary collection every 5 minutes as the `netctl` user; a fully successful collection also reconciles topology and device attachments.
- `netctl-reconcile.timer` - boot recovery for availability, topology and attachments. Failed collection also triggers this recovery through `netctl-collect.service`. Recovery runs availability and reconciliation under one lock.
- `netctl-availability.timer` - boot fallback for host availability. The regular checks run in the primary collection.
- `netctl-retention.timer` - daily 03:17 cleanup of local Netctl history older than 30 days. It does not run `VACUUM`; see the [backup-first compaction runbook](docs/runbooks/netctl-retention-compact.md) for the separate operator procedure.

### Persistent host snapshots

The Network Hosts page and host-list API read a persisted, versioned SQLite
snapshot. Availability is projected in batches during snapshot refresh; host
filters and pagination run in SQL before the selected page is decoded. Host
list GET requests do not start collection, probes, reconciliation, or live VPN
lookups. The Endpoint Agent column remains neutral until that integration exists.

Migrations 25 and 26 add projection indexes and the current host snapshot tables.
Successful complete collection/reconciliation and availability collection publish
a replacement snapshot under the collection lock. Failed publication preserves
the previous snapshot. After installing the migrations, an operator can publish
the initial snapshot from existing local observations as the `netctl` service user:

```bash
sudo -u netctl /usr/local/sbin/netctl --json hosts snapshot-refresh
sudo -u netctl /usr/local/sbin/netctl --json hosts snapshot-status
sudo -u netctl /usr/local/sbin/netctl --json hosts list --status all --page 1 --limit 50
```

The direct `snapshot-refresh` command above explicitly writes the local snapshot.
Status and list open a read-only database connection; a missing database or
unpublished snapshot yields an empty pending result. Successful collection,
reconciliation, and manual availability `probe` or `force` commands also publish
snapshots as described below. List limits are clamped to 1–250 and pages to at
least 1.
The API exposes `GET /api/v1/network/hosts` and the inexpensive metadata endpoint
`GET /api/v1/network/hosts/meta`; both accept bearer authorization or an existing
authenticated browser session. The page polls metadata every 15 seconds and
fetches its filtered page when the snapshot ID changes, preserving current rows
when refresh fails. Metadata includes ID, generation time, host count and refresh
duration and a `stale` boolean. A published snapshot becomes stale after more
than 20 minutes (two expected ten-minute collection cycles); invalid or future
generation timestamps are also stale. Pending snapshots have `stale=false` and
ID zero. Freshness is calculated from the stored generation timestamp on every
read, without a database write, and the 15-second metadata poll updates its
label even when the snapshot ID is unchanged. Successful manual availability
`probe` and `force` commands publish a new snapshot inside the collection lock,
making their saved results visible on the next poll. If publication fails, the
command reports `host_snapshot_failed`; its saved manual result remains intact
and the previous complete snapshot remains visible until a successful refresh.

Migration 27 adds expression indexes on `netctl_normalize_mac(mac)` for bridge
and switch FDB evidence. The deterministic function uses the existing full MAC
normalizer (including case, whitespace and separator handling), and is
registered before migration and on all netctl writable/read-only connections.
Raw MAC values and raw indexes remain intact; SQLite maintains the expression
indexes on writes. Maintenance tools that write these tables must use
`netctl.db.connect` or register this same deterministic function first. For a
rollback to code predating this registration, restore the matching database
backup together with the old code. No device configuration changes are required.

At INFO level, snapshot refresh and completed list reads log only snapshot ID,
counts, pagination and elapsed milliseconds. Payloads and filter values are never
included. Local SQL counts, regression results and pending production checks are
recorded in the [host snapshot verification record](docs/verification/2026-09-07-network-host-snapshot.md).

### Read-only SNMP switch readiness

PR 3A provides a disabled-by-default SNMPv2c switch collector core and the
sanitized DGS profile tests. The installer does not create an SNMP source, the
collector issues no SNMP SET requests, and this release does not authorize a
production pilot. Follow the
[DGS SNMP pilot gate](docs/runbooks/netctl-snmp-dgs-pilot.md) only after a
separate deployment approval.

This documentation-only source uses an IANA TEST-NET address. Replace its
metadata during an approved pilot; keep it disabled while staging and testing:

```yaml
name: switch-dgs-pilot
driver: snmp_switch
host: 192.0.2.10
port: 161
secret_ref: switch_dgs_pilot_snmp
site: documentation
role: access-switch
snmp_version: 2c
snmp_profile_hint: dgs
enabled: false
```

The source file stores only `secret_ref`. The corresponding secret value is
entered interactively into the protected environment file during the approved
pilot and must never be placed in YAML, shell history, logs, test data, or Git.

Default source:

```yaml
name: mikrotik-main
driver: mikrotik_api
host: 192.168.100.250
port: 8729
tls: true
verify_tls: false
username: netobserver
secret_ref: mikrotik-main
site: main
role: core-router
enabled: true
```

Remote hEX source:

```yaml
name: mikrotik-hex
driver: mikrotik_ssh
host: 192.168.99.1
port: 22
tls: false
verify_tls: false
username: asmr_admin
secret_ref: mikrotik-hex
site: m-arhiv
role: edge-router
ssh_identity_file: /var/lib/netctl/.ssh/m_arhiv_hex_rsa
ssh_connect_timeout: 12
enabled: true
```

`mikrotik_ssh` is read-only and exists for RouterOS 6 devices where API access is not available. It uses legacy SSH algorithms required by RouterOS 6 and does not collect `installed-sa` keys from the remote side.

Secrets file:

```bash
sudo install -m 0640 -o root -g netctl /dev/null /etc/netctl/secrets.env
sudoedit /etc/netctl/secrets.env
```

```env
NETCTL_SECRET_MIKROTIK_MAIN_PASSWORD='strong-password'
```

Recommended MikroTik setup:

- Use RouterOS API-SSL on `8729`.
- Restrict API/API-SSL service by source address to the OpenVPN/Web server IP.
- Use dedicated read-only user `netobserver`.
- Use a strong password.
- Do not expose API to WAN.
- SSH is only fallback/debug.
- SNMP switch sources remain disabled pending the separately approved pilot.

Remote hEX SSH requirements:

- `/ip service ssh` on the hEX must allow `192.168.100.30/32`.
- The public key for `/var/lib/netctl/.ssh/m_arhiv_hex_rsa` must be imported for the RouterOS user configured in `mikrotik-hex.yaml`.
- The web IPsec page checks both policy directions: central LAN/telephony to `192.168.99.0/24`, and `192.168.99.0/24` back to central LAN/telephony.

RouterOS commands:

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

Web pages:

- `/network/dashboard`
- `/network/hosts`
- `/network/sources`
- `/network/interfaces`
- `/network/routes`
- `/network/ipsec`
- `/network/backups`
- `/network/collect`

HTTP API endpoints are under `/api/v1/network/...`.

## Local Run

```bash
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
export DATABASE_URL=sqlite:///./openvpn-web.sqlite
export VPNCTL_PATH=/path/to/vpnctl
export VPNCTL_USE_SUDO=0
export NETCTL_PATH=/path/to/netctl
export NETCTL_USE_SUDO=0
export APP_SECRET_KEY=dev-secret
export ADMIN_USERNAME=admin
export ADMIN_PASSWORD=admin-pass
uvicorn app.main:app --reload
```

## Tests

```bash
pytest
```

## API And MCP

Main HTTP API prefix: `/api/v1`.

```bash
curl -H "Authorization: Bearer $OPENVPN_WEB_API_TOKEN" \
  http://192.168.100.30:8088/api/v1/status

curl -H "Authorization: Bearer $OPENVPN_WEB_API_TOKEN" \
  http://192.168.100.30:8088/api/v1/network/hosts
```

The local Codex plugin `openvpn-control` uses the MCP server in `mcp/openvpn_mcp_server.py`.
