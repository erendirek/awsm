"""End-to-end with the real AWS CLI: credential_process wiring and precedence.

No network: `aws configure export-credentials` and `aws configure get` only
resolve credentials/config locally.
"""
import os
import shutil
import subprocess

import pytest

from awsm import awsfiles
from conftest import session, write

pytestmark = pytest.mark.skipif(not shutil.which("aws"), reason="AWS CLI not installed")


def aws_cli(*args, profile=None):
    env = os.environ.copy()
    env.pop("AWS_PROFILE", None)
    if profile:
        env["AWS_PROFILE"] = profile
    return subprocess.run(["aws", *args], capture_output=True, text=True, env=env, timeout=60)


def exported(r):
    return dict(line.split("=", 1) for line in r.stdout.splitlines() if "=" in line)


def test_profile_serves_cached_mfa_session(make_account):
    s = session(key="ASIAE2E")
    make_account("acme", sess=s)
    r = aws_cli("configure", "export-credentials", "--profile", "acme", "--format", "env-no-export")
    assert r.returncode == 0, r.stderr
    got = exported(r)
    assert got["AWS_ACCESS_KEY_ID"] == "ASIAE2E"
    assert got["AWS_SECRET_ACCESS_KEY"] == "sess-secret"
    assert got["AWS_SESSION_TOKEN"] == "sess-token"
    assert got["AWS_CREDENTIAL_EXPIRATION"].startswith(s["Expiration"][:19])


def test_aws_profile_env_selects_account(make_account):
    make_account("acme", sess=session(key="ASIAACME"))
    make_account("beta", sess=session(key="ASIABETA"), account_id="222222222222")
    r = aws_cli("configure", "export-credentials", "--format", "env-no-export", profile="beta")
    assert exported(r)["AWS_ACCESS_KEY_ID"] == "ASIABETA"


def test_expired_session_error_tells_what_to_run(make_account):
    make_account("acme", sess=session(hours=-1))
    r = aws_cli("configure", "export-credentials", "--profile", "acme")
    assert r.returncode != 0
    assert "Run: awsm login acme" in r.stderr


def test_region_comes_from_profile(make_account):
    make_account("acme", region="ap-northeast-1", sess=session())
    assert aws_cli("configure", "get", "region", profile="acme").stdout.strip() == "ap-northeast-1"


def test_static_keys_would_override_credential_process(env, make_account):
    """Why `add --from-profile` deletes the plaintext keys: AWS prefers them."""
    make_account("acme", sess=session(key="ASIAMFA"))
    write(env.credentials, "[acme]\naws_access_key_id = AKIASTATIC\naws_secret_access_key = s\n")
    r = aws_cli("configure", "export-credentials", "--profile", "acme", "--format", "env-no-export")
    assert exported(r)["AWS_ACCESS_KEY_ID"] == "AKIASTATIC"

    awsfiles.remove_static_keys("acme")
    r = aws_cli("configure", "export-credentials", "--profile", "acme", "--format", "env-no-export")
    assert exported(r)["AWS_ACCESS_KEY_ID"] == "ASIAMFA"


def test_import_then_cli_uses_mfa_session(run, env, aws):
    write(env.credentials, "[acme]\naws_access_key_id = AKIAFILE\naws_secret_access_key = s\n")
    assert run("add", "acme", "-f", "acme", "-r", "us-east-1").exit_code == 0
    assert run("login", "acme", "-c", "123456").exit_code == 0
    r = aws_cli("configure", "export-credentials", "--profile", "acme", "--format", "env-no-export")
    assert exported(r)["AWS_ACCESS_KEY_ID"] == "ASIANEW"


def test_default_profile_follows_awsm_default(env, make_account):
    write(env.config, "[default]\nlogin_session = arn:aws:iam::999999999999:user/me\nregion = eu-central-1\n")
    write(env.credentials, "[default]\naws_access_key_id = AKIADEFAULT\naws_secret_access_key = s\n")
    make_account("acme", region="us-west-2", sess=session(key="ASIADEFAULT"))

    awsfiles.set_default("acme", "us-west-2")
    r = aws_cli("configure", "export-credentials", "--format", "env-no-export")
    assert exported(r)["AWS_ACCESS_KEY_ID"] == "ASIADEFAULT", r.stderr
    assert aws_cli("configure", "get", "region").stdout.strip() == "us-west-2"

    awsfiles.reset_default()
    r = aws_cli("configure", "export-credentials", "--format", "env-no-export")
    assert exported(r)["AWS_ACCESS_KEY_ID"] == "AKIADEFAULT"
    assert aws_cli("configure", "get", "region").stdout.strip() == "eu-central-1"


def test_shell_profile_beats_default(env, make_account):
    make_account("acme", sess=session(key="ASIAACME"))
    make_account("beta", sess=session(key="ASIABETA"), account_id="222222222222")
    awsfiles.set_default("acme", "us-east-1")
    r = aws_cli("configure", "export-credentials", "--format", "env-no-export", profile="beta")
    assert exported(r)["AWS_ACCESS_KEY_ID"] == "ASIABETA"
