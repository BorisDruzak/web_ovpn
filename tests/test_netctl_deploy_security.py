from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_netctl_collect_service_runs_as_dedicated_user():
    unit = (ROOT / "deploy" / "netctl-collect.service").read_text(encoding="utf-8")

    assert "User=netctl" in unit
    assert "Group=netctl" in unit
    assert "ExecStart=/usr/bin/flock -F -w 1260 /var/lib/netctl/scheduled.lock /usr/local/sbin/netctl --json collect all --reconcile" in unit


def test_netctl_collect_timer_retries_on_a_calendar_even_after_a_failed_run():
    timer = (ROOT / "deploy" / "netctl-collect.timer").read_text(encoding="utf-8")

    assert "OnCalendar=*:0/5" in timer
    assert "OnUnitActiveSec" not in timer
    assert "Persistent=true" in timer


def test_sudoers_runs_netctl_as_dedicated_user_not_root():
    sudoers = (ROOT / "deploy" / "sudoers-openvpn-web").read_text(encoding="utf-8")

    assert "openvpn-web ALL=(netctl) NOPASSWD: /usr/local/sbin/netctl *" in sudoers
    assert "openvpn-web ALL=(root) NOPASSWD: /usr/local/sbin/netctl *" not in sudoers


def test_installer_creates_netctl_user_without_changing_operational_config():
    installer = (ROOT / "deploy" / "install-openvpn-web.sh").read_text(encoding="utf-8")

    assert "useradd --system --home /var/lib/netctl --shell /usr/sbin/nologin --gid netctl netctl" in installer
    assert "groupadd --system netctl" in installer
    assert "chown -R netctl:netctl /var/lib/netctl" not in installer
    assert "chown root:netctl /etc/netctl/secrets.env" not in installer
    assert "chmod 0640 /etc/netctl/secrets.env" not in installer
    assert "NETCTL_SUDO_USER=netctl" in installer


def test_installer_runs_venv_commands_by_absolute_path_after_app_permissions_change():
    installer = (ROOT / "deploy" / "install-openvpn-web.sh").read_text(encoding="utf-8")

    assert 'cd "$APP"' not in installer
    assert 'python3 -m venv "$APP/.venv"' in installer
    assert '"$APP/.venv/bin/python" -m pip install --upgrade pip' in installer
    assert '"$APP/.venv/bin/pip" install -r "$APP/requirements.txt"' in installer
