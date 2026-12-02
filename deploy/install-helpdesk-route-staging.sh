#!/usr/bin/env bash
# Install only the dedicated route service on the UI_VPN host.
set -euo pipefail
umask 077

profile=staging
runtime=/opt/helpdesk-ui-vpn-route
if [[ ${1:-} == --production ]]; then
    profile=production
    runtime=/opt/helpdesk-ui-vpn-route-production
    shift
fi
readonly profile runtime
readonly unit="${runtime##*/}.service"
readonly config="/etc/openvpn-web/helpdesk-route-$profile"
readonly units=/etc/systemd/system
readonly dropin="$units/$unit.d"
readonly peer_dropin="$dropin/10-$profile-peer.conf"
readonly source="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"

if [[ $EUID -ne 0 || $(hostname -s) != openvpn ]]; then
    echo "Run as root on the UI_VPN host" >&2
    exit 1
fi
exec 9>/run/lock/helpdesk-ui-vpn-route-install.lock
flock -n 9

if [[ ${1:-} == --disable && $# == 1 ]]; then
    systemctl disable --now "$unit"
    exit
fi
if [[ $# != 5 ]]; then
    echo "Usage: $0 [--production] LISTEN_IP PORT HELPDESK_PEER_IP DESTINATION_IP WHEELHOUSE" >&2
    exit 2
fi
readonly listen="$1" port="$2" peer="$3" destination="$4" wheels="$5"

# Canonical IPv4 syntax also protects generated systemd configuration.
python3 - "$listen" "$port" "$peer" "$destination" <<'PY'
import ipaddress
import sys

listen, port, peer, destination = sys.argv[1:]
for value in (listen, peer, destination):
    address = ipaddress.IPv4Address(value)
    if str(address) != value or not address.is_private or address.is_loopback or address.is_unspecified or address.is_multicast:
        raise SystemExit("Expected canonical private non-loopback IPv4")
if listen == peer or not port.isascii() or not port.isdecimal() or not 1024 <= int(port) <= 65535:
    raise SystemExit("Invalid listener or peer")
PY
if ! ip -o -4 address show | awk '{sub(/\/.*/, "", $4); print $4}' | grep -Fx "$listen" >/dev/null; then
    echo "The requested listener address is unavailable" >&2
    exit 1
fi
if [[ -n $(ss -Hlt "sport = :$port") ]]; then
    echo "The requested listener port is already in use" >&2
    exit 1
fi
if [[ -e "$runtime" || -L "$runtime" || -e "$units/$unit" || -L "$units/$unit" ||
      -e "$dropin" || -L "$dropin" || -e "$config/listener.env" || -L "$config/listener.env" ]]; then
    echo "The isolated deployment paths already exist" >&2
    exit 1
fi
if [[ -L "$config" || $(stat -c '%u:%a' -- "$config") != 0:700 ]]; then
    echo "Expected protected root-owned credential directory" >&2
    exit 1
fi
for file in token.sha256 tls-cert.pem tls-key.pem; do
    if [[ -L "$config/$file" || ! -f "$config/$file" || $(stat -c '%u:%a' -- "$config/$file") != 0:600 ]]; then
        echo "Credential directory contains an invalid file" >&2
        exit 1
    fi
done
grep -Eq '^[0-9a-f]{64}$' "$config/token.sha256"
openssl x509 -checkend 86400 -noout -in "$config/tls-cert.pem" >/dev/null
openssl x509 -checkip "$listen" -noout -in "$config/tls-cert.pem" | grep -Fq 'does match certificate'
if [[ $(openssl x509 -in "$config/tls-cert.pem" -pubkey -noout) != $(openssl pkey -in "$config/tls-key.pem" -pubout) ]]; then
    echo "TLS key and certificate do not match" >&2
    exit 1
fi

rollback() {
    code=$?
    if (( code != 0 )); then
        systemctl disable --now "$unit" >/dev/null 2>&1 || true
        rm -f -- "$units/$unit" "$peer_dropin" "$config/listener.env"
        rmdir -- "$dropin" 2>/dev/null || true
        rm -rf -- "$runtime"
        systemctl daemon-reload
    fi
}
trap rollback EXIT

install -d -m 0755 "$runtime/app" "$dropin"
for file in helpdesk_route_api.py linux_route.py; do
    install -m 0644 "$source/app/$file" "$runtime/app/$file"
done
(
    umask 022
    python3 -m venv "$runtime/venv"
    "$runtime/venv/bin/python" -m pip --disable-pip-version-check install --no-index --require-hashes \
        --find-links "$wheels" -r "$source/deploy/helpdesk-route-staging-requirements.txt"
)
printf 'HELPDESK_ROUTE_LISTEN=%s\nHELPDESK_ROUTE_PORT=%s\nHELPDESK_ROUTE_PEER=%s\nHELPDESK_ROUTE_DESTINATION=%s\n' \
    "$listen" "$port" "$peer" "$destination" >"$config/listener.env"
printf '[Service]\nIPAddressAllow=%s/32\n' "$peer" >"$peer_dropin"
chmod 0644 "$peer_dropin"
sed -e "s|/opt/helpdesk-ui-vpn-route|$runtime|g" \
    -e "s|/etc/openvpn-web/helpdesk-route-staging|$config|g" \
    -e "s/^Description=.*/Description=Helpdesk fixed UI_VPN route lookup ($profile)/" \
    "$source/deploy/helpdesk-ui-vpn-route.service" >"$units/$unit"
chmod 0644 "$units/$unit"
systemd-analyze verify "$units/$unit"
systemctl daemon-reload
systemctl enable --now "$unit"
for attempt in {1..20}; do
    if systemctl is-active --quiet "$unit" && ss -Hlt "sport = :$port" | grep -F "$listen:$port" >/dev/null; then
        trap - EXIT
        exit 0
    fi
    sleep 0.25
done
echo "The dedicated route listener failed to start" >&2
exit 1
