"""Remaining edge paths: network errors, hidden input on a TTY, entry dispatch, fallbacks."""
import io
import sys

import pytest
from botocore.exceptions import EndpointConnectionError

from awsm import awsfiles, cli, entry, store
from conftest import session


def test_network_error_is_reported(run, aws, make_account):
    make_account("acme")
    aws.errors["GetSessionToken"] = EndpointConnectionError(endpoint_url="https://sts.amazonaws.com")
    r = run("login", "acme", "-c", "123456")
    assert r.exit_code == 1
    assert 'Could not connect to the endpoint URL: "https://sts.amazonaws.com"' in r.stderr


def test_fmt_left():
    from datetime import timedelta

    assert cli._fmt_left(None) == ""
    assert cli._fmt_left(timedelta(minutes=5)) == "0h 05m"
    assert cli._fmt_left(timedelta(hours=36)) == "36h 00m"


class TTYInput(io.StringIO):
    def isatty(self):
        return True


def test_hidden_input_uses_getpass_on_a_tty(monkeypatch, capsys):
    import getpass

    seen = {}

    def fake_getpass(prompt, stream=None):
        seen["stream"] = stream
        return "  typed-secret  "

    monkeypatch.setattr(sys, "stdin", TTYInput(""))
    monkeypatch.setattr(getpass, "getpass", fake_getpass)
    assert cli._ask("Secret access key", hide=True) == "typed-secret"
    assert seen["stream"] is sys.stderr
    out, err = capsys.readouterr()
    assert out == "" and err == "Secret access key: "


def test_hidden_input_without_tty_reads_stdin(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.StringIO("piped-secret\n"))
    assert cli._ask("Secret", hide=True) == "piped-secret"
    assert capsys.readouterr().out == ""


def test_ask_default_and_crlf(monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.StringIO("\r\n"))
    assert cli._ask("Region", default="eu-central-1") == "eu-central-1"


def test_entry_runs_cli_for_normal_commands(make_account, monkeypatch, capsys):
    make_account("acme", sess=session())
    monkeypatch.setattr(sys, "argv", ["awsm", "_names"])
    with pytest.raises(SystemExit) as e:
        entry.main()
    assert e.value.code == 0
    assert capsys.readouterr().out == "acme\n"


def test_entry_creds_needs_exactly_one_name(env, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["awsm", "_creds"])
    with pytest.raises(SystemExit) as e:
        entry.main()
    assert e.value.code != 0  # handled by the CLI, which has no `_creds` command


def test_self_command_falls_back_to_argv0(env, monkeypatch, tmp_path):
    import shutil

    monkeypatch.setattr(shutil, "which", lambda _: None)
    monkeypatch.setattr(sys, "argv", [str(tmp_path / "somewhere" / "awsm")])
    assert awsfiles.self_command() == str(tmp_path / "somewhere" / "awsm")
