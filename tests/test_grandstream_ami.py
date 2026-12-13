import io
import json
import ssl
from unittest.mock import MagicMock

import pytest

from netctl import grandstream_ami as ami


class Session:
    def __init__(self, frames):
        self.reply = io.BytesIO(frames)
        self.sent = []

    def readline(self, limit):
        return self.reply.readline(limit)

    def write(self, data):
        self.sent.append(data.split(b"\r\n")[0])

    def flush(self):
        pass


HELLO = b"Asterisk Call Manager/5.0.0\r\nResponse: Success\r\n\r\n"
ROW = b"Event: ExtensionStatus\r\nActionID: inventory\r\n"
END = b"Event: ExtensionStateListComplete\r\nActionID: inventory\r\n"
LOCAL = ROW + b"Context: ext-local\r\nExten: 123\r\nHint: PJSIP/123&private\r\n"


def test_sanitized_results_and_logoff():
    s = Session(HELLO + b"Event: Other\r\n\r\n" +
                LOCAL + b"Status: 0\r\n\r\n" +
                LOCAL.replace(b"123", b"124") + b"Status: 4\r\n\r\n" +
                ROW + b"Context: ext-group\r\nExten: 123\r\nStatus: 4\r\n\r\n" +
                LOCAL.replace(b"PJSIP/123", b"PJSIP/1234") + b"Status: 4\r\n\r\n" +
                END + b"ListItems: 4\r\n\r\n")
    data = ami._session(s, "test", "x" * 24)
    assert data == {"123": "idle", "124": "unavailable"}
    assert "private" not in json.dumps(data)
    assert s.sent == [b"Action: Login", b"Action: ExtensionStateList", b"Action: Logoff"]


@pytest.mark.parametrize(("frames", "code"), [
    (b"incorrect\r\n", "unexpected_service"),
    (b"Asterisk Call Manager/5\r\nResponse: Error\r\n\r\n", "authentication_rejected"),
    (HELLO + b"ActionID: inventory\r\nResponse: Error\r\n\r\n", "query_rejected"),
    (HELLO + LOCAL + b"\r\n", "invalid_frame"),
    (HELLO + (LOCAL + b"\r\n") * 2, "duplicate_extension"),
    (HELLO + LOCAL + b"\r\n" + END + b"ListItems: 2\r\n\r\n", "incomplete_inventory"),
    (HELLO + END + b"ListItems: 3\r\n\r\n", "incomplete_inventory"),
    (HELLO + b"x" * 8193, "invalid_frame"),
    (HELLO + b"x: y\r\n" * 128, "frame_limit"),
])
def test_fail_closed(frames, code):
    s = Session(frames)
    with pytest.raises(ami.AmiError, match=code):
        ami._session(s, "test", "x" * 24)
    assert s.sent.count(b"Action: Login") <= 1


def test_reject_injected_headers():
    s = Session(HELLO)
    with pytest.raises(ami.AmiError, match="invalid_credentials_format"):
        ami._session(s, "test\r\nAction: Other", "x" * 24)
    assert not s.sent


def test_unknown_state_and_bounded_inventory():
    reply = Session(HELLO + LOCAL + b"Status: private\r\n\r\n" + END + b"ListItems: 1\r\n\r\n")
    assert ami._session(reply, "test", "x" * 24) == {"123": "unknown"}
    with pytest.raises(ami.AmiError, match="read_timeout"):
        ami._list_states(reply, -1)
    endless = Session(b"\r\n" * 4096)
    deadline = float("inf")
    with pytest.raises(ami.AmiError, match="inventory_limit"):
        ami._list_states(endless, deadline)


def test_no_login_on_invalid_certificate(monkeypatch):
    ctx = MagicMock()
    ctx.wrap_socket.side_effect = ssl.SSLCertVerificationError()
    monkeypatch.setattr(ami.ssl, "create_default_context", lambda **kw: ctx)
    connect = MagicMock()
    monkeypatch.setattr(ami.socket, "create_connection", connect)
    login = MagicMock()
    monkeypatch.setattr(ami, "_session", login)
    with pytest.raises(ssl.SSLCertVerificationError):
        ami.collect(address="10.1.1.1", source="10.1.1.2", server_name="pbx.example",
                    ca_file="test.crt", username="test", secret="x" * 24)
    login.assert_not_called()
    connect.assert_called_once_with(("10.1.1.1", 5039), timeout=5, source_address=("10.1.1.2", 0))


def test_run_once_from_credentials(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path))
    assert ami.main() == 1
    assert not capsys.readouterr().out
    (tmp_path / "ami.json").write_text(json.dumps(dict(address="10.1.1.1", source="10.1.1.2",
                                                      server_name="pbx.example", username="test")))
    (tmp_path / "ami.secret").write_text("x" * 24)
    ctx = MagicMock()
    stream = ctx.wrap_socket.return_value.__enter__.return_value.makefile.return_value.__enter__
    stream.return_value = Session(HELLO + LOCAL + b"Status: 1\r\n\r\n" + END + b"ListItems: 1\r\n\r\n")
    monkeypatch.setattr(ami.ssl, "create_default_context", lambda **kw: ctx)
    monkeypatch.setattr(ami.socket, "create_connection", MagicMock())
    assert ami.main() == 0
    result = json.loads(capsys.readouterr().out)
    assert result["states"] == {"123": "in_use"}
    assert set(result) == {"states", "observedAt"}
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
    assert ctx.wrap_socket.call_args.kwargs["server_hostname"] == "pbx.example"
