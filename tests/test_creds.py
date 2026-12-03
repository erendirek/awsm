"""credential_process handler (`awsm _creds NAME`) and the entry-point fast path."""
import json
import os
import subprocess
import sys

import pytest

from awsm import creds, entry
from conftest import session


def emit(capsys, name):
    rc = creds.emit(name)
    out, err = capsys.readouterr()
    return rc, out, err


def test_unknown_account(env, capsys):
    rc, out, err = emit(capsys, "nope")
    assert rc == 1 and out == ""
    assert "unknown account 'nope'" in err


def test_mfa_account_without_session(make_account, capsys):
    make_account("acme")
    rc, out, err = emit(capsys, "acme")
    assert rc == 1 and out == ""
    assert "Run: awsm login acme" in err


def test_mfa_account_with_expired_session(make_account, capsys):
    make_account("acme", sess=session(hours=-1))
    rc, out, err = emit(capsys, "acme")
    assert rc == 1 and "expired" in err


def test_mfa_account_with_valid_session(make_account, capsys):
    s = session(key="ASIAOK")
    make_account("acme", sess=s)
    rc, out, err = emit(capsys, "acme")
    assert rc == 0 and err == ""
    data = json.loads(out)
    assert data == {"Version": 1, "AccessKeyId": "ASIAOK", "SecretAccessKey": "sess-secret",
                    "SessionToken": "sess-token", "Expiration": s["Expiration"]}


def test_mfa_account_never_returns_long_term_key(make_account, capsys):
    make_account("acme", key=("AKIALONG", "long"), sess=session())
    _, out, _ = emit(capsys, "acme")
    assert "AKIALONG" not in out and "long\"" not in out


def test_no_mfa_account_returns_keychain_key(make_account, capsys):
    make_account("plain", mfa=False, key=("AKIAPLAIN", "plain-secret"))
    rc, out, _ = emit(capsys, "plain")
    assert rc == 0
    assert json.loads(out) == {"Version": 1, "AccessKeyId": "AKIAPLAIN",
                               "SecretAccessKey": "plain-secret"}


def test_no_mfa_account_missing_keychain_entry(make_account, capsys):
    make_account("plain", mfa=False, key=None)
    rc, out, err = emit(capsys, "plain")
    assert rc == 1 and out == ""
    assert "no key in keychain" in err


# ---------------------------------------------------------------- entry point

def test_entry_dispatches_creds(make_account, monkeypatch, capsys):
    make_account("acme", sess=session(key="ASIAENTRY"))
    monkeypatch.setattr(sys, "argv", ["awsm", "_creds", "acme"])
    with pytest.raises(SystemExit) as e:
        entry.main()
    assert e.value.code == 0
    assert json.loads(capsys.readouterr().out)["AccessKeyId"] == "ASIAENTRY"


def test_entry_exit_code_on_failure(env, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["awsm", "_creds", "missing"])
    with pytest.raises(SystemExit) as e:
        entry.main()
    assert e.value.code == 1


def test_creds_fast_path_does_not_import_heavy_modules(make_account):
    """credential_process runs on every AWS call: it must not load typer/boto3/rich/keyring."""
    make_account("acme", sess=session())
    probe = (
        "import sys\n"
        "sys.argv = ['awsm', '_creds', 'acme']\n"
        "from awsm import entry\n"
        "try:\n    entry.main()\nexcept SystemExit as e:\n    code = e.code\n"
        "heavy = [m for m in ('typer', 'boto3', 'botocore', 'rich', 'keyring') if m in sys.modules]\n"
        "print('\\nRESULT', code, heavy, file=sys.stderr)\n"
    )
    r = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True,
                       env=os.environ.copy())
    assert "RESULT 0 []" in r.stderr, r.stderr
    assert json.loads(r.stdout)["Version"] == 1
