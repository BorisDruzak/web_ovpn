"""A receipt discloses only the selected entry and never forwards arbitrary fields."""

import hashlib
import io
import json
from datetime import datetime, timezone

import pytest

from netctl import ca_ledger as ledger

NOW = datetime(2027, 1, 1, tzinfo=timezone.utc)
ENTRY = "V\t280102180049Z\t\t0ABC\tunknown\t/CN=test.invalid\n"


@pytest.fixture
def table(tmp_path):
    (tmp_path / "index.txt").write_text(ENTRY + ENTRY.replace("0ABC", "FE01"))
    certs = tmp_path / "newcerts"
    certs.mkdir()
    (certs / "0ABC.pem").write_text("-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n")
    return tmp_path


def test_select_and_publish(table):
    row = ledger.ledger_entry(table, "0ABC", NOW)
    assert row == {"serial": "0ABC", "status": "V", "expiresAt": "2028-01-02T18:00:49+00:00",
                   "observedAt": NOW.isoformat(), "sha256": hashlib.sha256(b"a").hexdigest()}
    path = table / "output"
    ledger.receive(json.dumps(row).encode(), "0ABC", NOW, path)
    assert json.loads(path.read_text()) == row
    assert path.stat().st_size < ledger.LIMIT


@pytest.mark.parametrize("line", [ENTRY + ENTRY, "", ENTRY.replace("V", "X")])
def test_bad_entry(table, line):
    (table / "index.txt").write_text(line)
    with pytest.raises(ValueError):
        ledger.ledger_entry(table, "0ABC", NOW)


@pytest.mark.parametrize("changes", [
    {"serial": "0001"}, {"sha256": "wrong"}, {"status": "unknown"}, {"expiresAt": "2026-01-01"},
    {"observedAt": "2000-01-01T00:00:00+00:00"}, {"field": 1}, {"field": "x" * 2048},
])
def test_invalid_receipt_not_written(table, changes):
    row = ledger.ledger_entry(table, "0ABC", NOW)
    path = table / "result"
    payload = json.dumps(row | changes).encode()
    with pytest.raises(ValueError):
        ledger.receive(payload, "0ABC", NOW, path)
    assert not path.exists()


def test_commands(table, monkeypatch, capsys):
    with pytest.raises(ValueError):
        ledger.ledger_entry(table, "../x", NOW)
    assert ledger.main(["publish", "../x"]) == 1
    assert ledger.main([]) == 1
    monkeypatch.setenv("SSH_ORIGINAL_COMMAND", "other")
    assert ledger.main(["receive", "0ABC"]) == 2
    monkeypatch.delenv("SSH_ORIGINAL_COMMAND")
    monkeypatch.setattr(ledger, "RECEIPT", table / "result")
    monkeypatch.setattr(ledger.signal, "alarm", lambda _: None, raising=False)
    monkeypatch.setattr(ledger, "Path", lambda _: table)
    assert ledger.main(["publish", "0ABC"]) == 0
    data = capsys.readouterr().out.encode()
    monkeypatch.setattr(ledger, "Path", type(table))
    monkeypatch.setattr(ledger.sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))
    assert ledger.main(["receive", "0ABC"]) == 0
    assert json.loads(ledger.RECEIPT.read_bytes())["status"] == "V"
