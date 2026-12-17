"""Shared fixtures.

Every test runs in a throwaway HOME with its own ~/.aws, XDG dirs, an
in-memory keyring and fake AWS clients. Nothing touches the real keychain,
the real ~/.aws or the network.
"""
from __future__ import annotations

import json
import os
import stat
import sys
import textwrap
from datetime import datetime, timedelta, timezone
from pathlib import Path

import keyring
import keyring.backend
import keyring.errors
import pytest
from botocore.exceptions import ClientError
from rich.console import Console
from typer.testing import CliRunner

from awsm import awsfiles, cli, store

# ---------------------------------------------------------------- keyring


class MemoryKeyring(keyring.backend.KeyringBackend):
    priority = 1

    def __init__(self):
        super().__init__()
        self.data: dict[tuple[str, str], str] = {}

    def get_password(self, service, username):
        return self.data.get((service, username))

    def set_password(self, service, username, password):
        self.data[(service, username)] = password

    def delete_password(self, service, username):
        if (service, username) not in self.data:
            raise keyring.errors.PasswordDeleteError("not found")
        del self.data[(service, username)]


# ---------------------------------------------------------------- environment


@pytest.fixture(autouse=True)
def env(tmp_path, monkeypatch):
    """Isolated HOME / XDG / AWS files / keyring for every test."""
    home = tmp_path / "home"
    (home / ".aws").mkdir(parents=True)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()

    # An `awsm` executable that runs this checkout with the test interpreter.
    exe = bin_dir / "awsm"
    exe.write_text(f"#!{sys.executable}\nfrom awsm.entry import main\nmain()\n")
    exe.chmod(0o755)

    for var in list(os.environ):
        if var.startswith("AWS_"):
            monkeypatch.delenv(var)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(home / ".cache"))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(home / ".aws" / "config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(home / ".aws" / "credentials"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    # Subprocesses must never reach the real keychain either.
    monkeypatch.setenv("PYTHON_KEYRING_BACKEND", "keyring.backends.null.Keyring")

    # store resolves its paths at import time.
    cfg, cache = home / ".config" / "awsm", home / ".cache" / "awsm"
    monkeypatch.setattr(store, "CONFIG_DIR", cfg)
    monkeypatch.setattr(store, "CACHE_DIR", cache)
    monkeypatch.setattr(store, "ACCOUNTS_FILE", cfg / "accounts.json")
    monkeypatch.setattr(store, "CURRENT_FILE", cfg / "current")
    monkeypatch.setattr(store, "DURATION_FILE", cfg / "duration")

    # Wide consoles so assertions don't depend on line wrapping.
    monkeypatch.setenv("COLUMNS", "300")
    monkeypatch.setattr(cli, "out", Console(width=300))
    monkeypatch.setattr(cli, "err", Console(stderr=True, width=300))

    kr = MemoryKeyring()
    previous = keyring.get_keyring()
    keyring.set_keyring(kr)

    class Env:
        pass

    e = Env()
    e.home, e.bin, e.exe, e.keyring = home, bin_dir, exe, kr
    e.config = home / ".aws" / "config"
    e.credentials = home / ".aws" / "credentials"
    e.cfg_dir, e.cache_dir = cfg, cache
    yield e
    keyring.set_keyring(previous)


# ---------------------------------------------------------------- helpers


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text).lstrip())


def mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def account(account_id="111111111111", region="us-east-1", mfa=True, user="alice"):
    return {
        "account_id": account_id,
        "arn": f"arn:aws:iam::{account_id}:user/{user}",
        "region": region,
        "mfa_arn": f"arn:aws:iam::{account_id}:mfa/{user}" if mfa else None,
    }


def session(hours=1.0, key="ASIASESSION"):
    exp = datetime.now(timezone.utc) + timedelta(hours=hours)
    return {"AccessKeyId": key, "SecretAccessKey": "sess-secret", "SessionToken": "sess-token",
            "Expiration": store.fmt_ts(exp)}


@pytest.fixture
def make_account(env):
    """Register an account the way `awsm add` would, without calling AWS."""

    def _make(name, *, key=("AKIALONGTERM", "long-secret"), sess=None, install=True, **kw):
        accounts = store.load_accounts()
        accounts[name] = account(**kw)
        store.save_accounts(accounts)
        if key:
            env.keyring.set_password(store.KEYRING_SERVICE, name, json.dumps(
                {"AccessKeyId": key[0], "SecretAccessKey": key[1]}))
        if sess is not None:
            store.save_session(name, sess)
        if install:
            awsfiles.install_profile(name, accounts[name]["region"])
        return accounts[name]

    return _make


# ---------------------------------------------------------------- fake AWS


def client_error(code="AccessDenied", message="denied", op="Op"):
    return ClientError({"Error": {"Code": code, "Message": message}}, op)


class FakeAWS:
    """Stands in for cli._client. Records every client and call."""

    def __init__(self):
        self.clients: list[dict] = []
        self.calls: list[tuple[str, dict]] = []
        self.identity = {"Account": "111111111111", "Arn": "arn:aws:iam::111111111111:user/alice",
                         "UserId": "AIDA"}
        self.mfa_devices = ["arn:aws:iam::111111111111:mfa/alice"]
        self.errors: dict[str, Exception] = {}
        self.new_key = {"AccessKeyId": "AKIANEWKEY", "SecretAccessKey": "new-secret"}

    def factory(self, service, key_id, secret, region, token=None):
        self.clients.append({"service": service, "key": key_id, "secret": secret,
                             "region": region, "token": token})
        return _FakeClient(self, service)

    def _call(self, op, kw):
        self.calls.append((op, kw))
        if op in self.errors:
            raise self.errors[op]

    def ops(self):
        return [op for op, _ in self.calls]


class _FakeClient:
    def __init__(self, aws: FakeAWS, service: str):
        self.aws, self.service = aws, service

    # STS
    def get_caller_identity(self, **kw):
        self.aws._call("GetCallerIdentity", kw)
        return dict(self.aws.identity)

    def get_session_token(self, **kw):
        self.aws._call("GetSessionToken", kw)
        exp = datetime.now(timezone.utc) + timedelta(seconds=kw["DurationSeconds"])
        return {"Credentials": {"AccessKeyId": "ASIANEW", "SecretAccessKey": "new-sess-secret",
                                "SessionToken": "new-sess-token", "Expiration": exp}}

    # IAM
    def list_mfa_devices(self, **kw):
        self.aws._call("ListMFADevices", kw)
        return {"MFADevices": [{"SerialNumber": s} for s in self.aws.mfa_devices]}

    def create_access_key(self, **kw):
        self.aws._call("CreateAccessKey", kw)
        return {"AccessKey": dict(self.aws.new_key)}

    def delete_access_key(self, **kw):
        self.aws._call("DeleteAccessKey", kw)
        return {}


@pytest.fixture
def aws(monkeypatch):
    fake = FakeAWS()
    monkeypatch.setattr(cli, "_client", fake.factory)
    return fake


# ---------------------------------------------------------------- CLI runner


@pytest.fixture
def run():
    """Invoke the CLI in-process. Returns a result with .stdout / .stderr / .exit_code."""
    runner = CliRunner()

    def _run(*args, input=None):
        return runner.invoke(cli.app, list(args), input=input)

    return _run
