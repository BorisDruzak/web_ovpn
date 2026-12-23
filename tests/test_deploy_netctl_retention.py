from __future__ import annotations

import json
from pathlib import Path
import runpy
import subprocess
import sys

from test_deploy_netctl import _run_installer


ROOT = Path(__file__).resolve().parents[1]
VERIFIER = ROOT / "deploy" / "verify_netctl_systemd.py"
FIXTURE = ROOT / "tests" / "fixtures" / "systemd" / "netctl-retention.properties"
MULTIPLE_CALENDAR_FIXTURE = ROOT / "tests" / "fixtures" / "systemd" / "netctl-retention-multiple-calendar.properties"
AVAILABILITY_FIXTURE = ROOT / "tests" / "fixtures" / "systemd" / "netctl-availability.properties"


def test_installer_installs_and_enables_retention_only_after_systemd_verification(tmp_path: Path) -> None:
    result, _bin_dir, calls_path, environment = _run_installer(tmp_path)

    assert result.returncode == 0, result.stderr
    sudo_calls = Path(environment["SUDO_CALLS"]).read_text(encoding="utf-8")
    assert "deploy/netctl-retention.service" in sudo_calls
    assert "deploy/netctl-retention.timer" in sudo_calls

    calls = calls_path.read_text(encoding="utf-8").splitlines()
    verification_index = next(
        index
        for index, call in enumerate(
            Path(environment["SUDO_CALLS"]).read_text(encoding="utf-8").splitlines()
        )
        if call.startswith("/usr/local/sbin/verify-netctl-systemd")
    )
    reload_index = calls.index("daemon-reload")
    retention_index = calls.index("enable --now netctl-retention.timer")
    assert reload_index < retention_index

    sudo_lines = Path(environment["SUDO_CALLS"]).read_text(encoding="utf-8").splitlines()
    retention_enable = "systemctl enable --now netctl-retention.timer"
    assert verification_index < sudo_lines.index(retention_enable)


def test_systemd_verifier_expects_the_retention_command() -> None:
    verifier = runpy.run_path(str(VERIFIER))

    prefix = ["/usr/bin/flock", "-F", "-w", "1260", "/var/lib/netctl/scheduled.lock"]
    for service in ("netctl-retention.service", "netctl-collect.service"):
        expected = verifier["EXPECTED_EXEC_STARTS"][service]
        assert expected[:len(prefix)] == prefix
        lines = (ROOT / "deploy" / service).read_text(encoding="utf-8").splitlines()
        assert [line for line in lines if line.startswith("ExecStart=")] == ["ExecStart=" + " ".join(expected)]
    assert verifier["EXPECTED_EXEC_STARTS"]["netctl-retention.service"] == [
        *prefix,
        "/usr/local/sbin/netctl",
        "--json",
        "retention",
        "cleanup",
        "--days",
        "30",
        "--apply",
    ]
    assert verifier["EXPECTED_PROPERTIES"]["netctl-retention.timer"]["TimersCalendar"] == "*-*-* 03:17:00"
    properties = verifier["EXPECTED_PROPERTIES"]["netctl-retention.service"]
    assert properties["TimeoutStartUSec"] == "20min"
    assert properties["TimeoutStopUSec"] == "15s"
    unit = (ROOT / "deploy" / "netctl-retention.service").read_text(encoding="utf-8")
    assert "TimeoutStartSec=20min" in unit.splitlines()
    assert "TimeoutStopSec=15s" in unit.splitlines()


def test_systemd_verifier_expects_hardened_read_only_availability_recovery() -> None:
    """A permissive recovery unit could run with different privileges or modify network configuration."""
    verifier = runpy.run_path(str(VERIFIER))

    assert verifier["EXPECTED_PROPERTIES"]["netctl-availability.service"] == {
        "User": "netctl",
        "Group": "netctl",
        "NoNewPrivileges": "yes",
        "PrivateTmp": "yes",
        "ProtectHome": "yes",
    }
    assert verifier["EXPECTED_PROPERTIES"]["netctl-availability.timer"] == {
        "TimersMonotonic": ("OnBootUSec=6min",),
        "TimersCalendar": "",
        "AccuracyUSec": "30s",
        "Persistent": "no",
        "Unit": "netctl-availability.service",
    }


def test_systemd_verifier_accepts_captured_availability_timer_dbus_properties() -> None:
    """Linux exposes the availability schedule through DBus timer properties."""
    verifier = runpy.run_path(str(VERIFIER))
    properties = verifier["parse_show_properties"](AVAILABILITY_FIXTURE.read_text(encoding="utf-8"))

    assert verifier["property_matches"](
        "TimersMonotonic", properties["TimersMonotonic"], ("OnBootUSec=6min",)
    ) is True
    assert verifier["property_matches"](
        "TimersCalendar", properties.get("TimersCalendar", ""), ""
    ) is True
    assert not verifier["property_matches"]("TimersCalendar", "{ OnCalendar=*-*-* *:04/5:00 ; next_elapse=0 }", "")


def test_systemd_verifier_accepts_repeated_monotonic_timer_properties() -> None:
    """An obsolete OnUnitActive trigger must not be accepted with the boot trigger."""
    verifier = runpy.run_path(str(VERIFIER))
    properties = verifier["parse_show_properties"](
        "TimersMonotonic={ OnUnitActiveUSec=5min ; next_elapse=0 }\n"
        "TimersMonotonic={ OnBootUSec=6min ; next_elapse=0 }\n"
        "TimersCalendar={ OnCalendar=*-*-* *:04/5:00 ; next_elapse=0 }\n"
        "AccuracyUSec=30s\n"
        "Persistent=yes\n"
        "Unit=netctl-availability.service\n"
    )

    assert verifier["property_matches"](
        "TimersMonotonic", properties["TimersMonotonic"], ("OnBootUSec=6min",)
    ) is False


def test_systemd_show_property_parser_reads_retention_hardening_and_schedule() -> None:
    result = subprocess.run(
        [sys.executable, "-B", str(VERIFIER), "--parse-show-properties"],
        text=True,
        encoding="utf-8",
        input=FIXTURE.read_text(encoding="utf-8"),
        capture_output=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {
        "Group": "netctl",
        "NoNewPrivileges": "yes",
        "TimersCalendar": "{ OnCalendar=*-*-* 03:17:00 ; next_elapse=(null) }",
        "Persistent": "yes",
        "PrivateTmp": "yes",
        "ProtectHome": "yes",
        "Unit": "netctl-retention.service",
        "User": "netctl",
    }


def test_systemd_verifier_rejects_extra_retention_calendar_entries() -> None:
    verifier = runpy.run_path(str(VERIFIER))
    one_calendar = verifier["parse_show_properties"](FIXTURE.read_text(encoding="utf-8"))
    properties = verifier["parse_show_properties"](
        MULTIPLE_CALENDAR_FIXTURE.read_text(encoding="utf-8")
    )

    assert verifier["property_matches"](
        "TimersCalendar", one_calendar["TimersCalendar"], "*-*-* 03:17:00"
    ) is True
    assert verifier["property_matches"](
        "TimersCalendar", properties["TimersCalendar"], "*-*-* 03:17:00"
    ) is False
