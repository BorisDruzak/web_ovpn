"""SIP certificate status from a CA receipt, never from an active SIP probe."""

import json
from datetime import datetime, timedelta, timezone

import pytest

from app import infrastructure_service_probes as probes
from app.infrastructure_map import _public_service_check, _service_check_status


@pytest.fixture
def receipt(tmp_path, monkeypatch):
    file = tmp_path / "status.json"
    monkeypatch.setattr(probes, "CA_RECEIPT", file)
    monkeypatch.setattr(probes.socket, "create_connection", lambda *a, **k: pytest.fail("unexpected TCP"))
    monkeypatch.setattr(probes, "_sip_options", lambda *a: pytest.fail("unexpected SIP"))
    now = datetime.now(timezone.utc)
    fingerprint = "a" * 64
    spec = {"type": "ca_registry", "sha256": fingerprint, "serial": "01AF", "installed_sha256": fingerprint,
            "expiresAt": (now + timedelta(days=100)).isoformat(), "ip": "192.0.2.1"}
    report = {key: spec[key] for key in ("serial", "sha256", "expiresAt")}
    report.update(status="V", observedAt=now.isoformat())
    return file, spec, report


def check(receipt):
    file, spec, report = receipt
    if report:
        file.write_text(json.dumps(report))
    node = {"kind": "Сервис", "id": "test", "probeTargetIP": spec["ip"]}
    probes.apply_service_probes([node], {"test": [spec]})
    item, = node["serviceChecks"]
    public = _public_service_check(item, datetime.now(timezone.utc))
    assert public["method"] == "Реестр УЦ · SIP TLS"
    return _service_check_status(public), public


def test_installed_only(receipt):
    _, spec, _ = receipt
    result, public = check(receipt)
    assert result == "ok"
    assert public["tlsExpiresAt"] == spec["expiresAt"]
    del spec["installed_sha256"]
    assert check(receipt)[0] == "unknown"


@pytest.mark.parametrize(("status", "days", "expected", "reason"), [
    ("V", 29, "warn", "tls_certificate_expiring"),
    ("V", -1, "critical", "tls_certificate_expired"),
    ("E", 31, "critical", "tls_certificate_expired"),
    ("R", 5, "critical", "tls_certificate_revoked"),
    ("?", 10, "unknown", "tls_certificate_unconfirmed"),
])
def test_certificate_state(receipt, status, days, expected, reason):
    _, spec, report = receipt
    spec["expiresAt"] = report["expiresAt"] = (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()
    report["status"] = status
    level, public = check(receipt)
    assert level == expected
    assert public["reason"] == reason


@pytest.mark.parametrize("changes", [
    {"serial": "01AA"}, {"sha256": "b" * 64}, {"sha256": None},
    {"observedAt": "2021-01-01T10:00:00+00:00"}, {"observedAt": "9999-12-30T12:00:00+00:00"},
    {"expiresAt": "2099-12-31T12:00:00+00:00"}, {"expiresAt": None}, {"observedAt": "no time"},
])
def test_rejects_bad_report(receipt, changes):
    receipt[2].update(changes)
    assert check(receipt)[0] == "unknown"


def test_missing_or_corrupt_report(receipt):
    file, _, report = receipt
    report.clear()
    assert check(receipt)[0] == "unknown"
    file.write_text("{")
    assert check(receipt)[0] == "unknown"
