"""`awsm ls`, `whoami`, `rm`, `rotate`, `default`, `shell-init`, help."""
import json

import pytest

from awsm import awsfiles, cli, store
from conftest import client_error, session, write


# ---------------------------------------------------------------- ls

def test_ls_empty(run):
    r = run("ls")
    assert r.exit_code == 0
    assert "No accounts yet" in r.stderr and r.stdout == ""


def test_bare_awsm_lists(run, make_account):
    make_account("acme", sess=session())
    assert run().stdout == run("ls").stdout != ""


def test_ls_columns_and_states(run, make_account, monkeypatch):
    make_account("b-valid", account_id="222222222222", region="eu-west-1", sess=session(hours=2))
    make_account("a-expired", account_id="111111111111", sess=session(hours=-1))
    make_account("c-plain", account_id="333333333333", mfa=False)
    monkeypatch.setenv("AWS_PROFILE", "b-valid")
    lines = run("ls").stdout.splitlines()
    assert lines[0].split() == ["NAME", "ACCOUNT", "REGION", "MFA", "SESSION"]
    rows = [l.split() for l in lines[1:]]
    assert rows[0][:5] == ["a-expired", "111111111111", "us-east-1", "alice", "expired"]
    assert rows[1][:5] == ["*", "b-valid", "222222222222", "eu-west-1", "alice"]
    assert "1h 59m left" in lines[2]
    assert rows[2][:4] == ["c-plain", "333333333333", "us-east-1", "-"]
    assert "static key" in lines[3]


def test_ls_marks_default(run, make_account):
    make_account("acme", sess=session())
    make_account("other")
    awsfiles.set_default("acme", "us-east-1")
    out = run("ls").stdout
    assert "(default)" in [l for l in out.splitlines() if "acme" in l][0]
    assert "(default)" not in [l for l in out.splitlines() if "other" in l][0]


# ---------------------------------------------------------------- whoami

class FakeSession:
    instances = []

    def __init__(self, profile_name=None):
        self.profile_name = profile_name
        FakeSession.instances.append(self)

    def client(self, service):
        assert service == "sts"
        return self

    def get_caller_identity(self):
        return {"Arn": f"arn:aws:iam::111111111111:user/{self.profile_name or 'env'}"}


@pytest.fixture
def fake_boto_session(monkeypatch):
    import boto3

    FakeSession.instances = []
    monkeypatch.setattr(boto3, "Session", FakeSession)
    return FakeSession


def test_whoami_named_uses_that_profile(run, make_account, fake_boto_session):
    make_account("acme")
    r = run("whoami", "acme")
    assert r.exit_code == 0
    assert fake_boto_session.instances[0].profile_name == "acme"
    assert r.stdout.strip() == "acme  arn:aws:iam::111111111111:user/acme"


def test_whoami_unnamed_uses_default_chain(run, make_account, fake_boto_session, monkeypatch):
    make_account("acme")
    monkeypatch.setenv("AWS_PROFILE", "acme")
    r = run("whoami")
    assert fake_boto_session.instances[0].profile_name is None  # same resolution as the CLI
    assert r.stdout.startswith("acme ")


def test_whoami_without_profile_says_default(run, fake_boto_session):
    assert run("whoami").stdout.startswith("default ")


def test_whoami_warns_about_env_credentials(run, fake_boto_session, monkeypatch):
    monkeypatch.setenv("AWS_PROFILE", "acme")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAENV")
    r = run("whoami")
    assert "AWS_ACCESS_KEY_ID is set in this shell" in r.stderr
    assert r.stdout.startswith("env ")


def test_whoami_unknown_named(run, fake_boto_session):
    assert run("whoami", "ghost").exit_code == 1


def test_whoami_error(run, make_account, monkeypatch):
    import boto3

    class Failing(FakeSession):
        def get_caller_identity(self):
            raise client_error("ExpiredToken", "expired")

    monkeypatch.setattr(boto3, "Session", Failing)
    make_account("acme")
    r = run("whoami", "acme")
    assert r.exit_code == 1 and "ExpiredToken: expired" in r.stderr


# ---------------------------------------------------------------- rm

def test_rm_removes_everything(run, env, make_account):
    make_account("acme", sess=session())
    make_account("keep", sess=session())
    store.set_current("acme")
    r = run("rm", "acme", input="y\n")
    assert r.exit_code == 0
    assert store.get_account("acme") is None
    assert env.keyring.get_password(store.KEYRING_SERVICE, "acme") is None
    assert store.load_session("acme") is None
    assert awsfiles.profile_state("acme") == "absent"
    assert store.get_current() is None
    # the other account is untouched
    assert store.get_account("keep") and store.load_session("keep")
    assert env.keyring.get_password(store.KEYRING_SERVICE, "keep")
    assert awsfiles.profile_state("keep") == "managed"


def test_rm_declined(run, make_account):
    make_account("acme")
    r = run("rm", "acme", input="n\n")
    assert r.exit_code == 1
    assert store.get_account("acme")


def test_rm_yes(run, make_account):
    make_account("acme")
    assert run("rm", "acme", "-y").exit_code == 0
    assert store.get_account("acme") is None


def test_rm_keeps_foreign_profile(run, env, make_account):
    make_account("acme", install=False)
    write(env.config, "[profile acme]\nregion = us-east-1\nsso_session = x\n")
    run("rm", "acme", "-y")
    assert "sso_session" in env.config.read_text()


def test_rm_missing_keychain_entry_is_fine(run, make_account):
    make_account("acme", key=None)
    assert run("rm", "acme", "-y").exit_code == 0


def test_rm_unknown(run):
    assert run("rm", "ghost", "-y").exit_code == 1


def test_rm_active_shell_hint(run, make_account, monkeypatch):
    make_account("acme")
    monkeypatch.setenv("AWS_PROFILE", "acme")
    assert "Run: awsm off" in run("rm", "acme", "-y").stderr


def test_rm_default_account_restores_original_default(run, env, make_account):
    write(env.config, "[default]\nlogin_session = mine\nregion = eu-central-1\n")
    make_account("acme")
    awsfiles.set_default("acme", "us-east-1")
    r = run("rm", "acme", "-y")
    assert "original [default] restored" in r.stderr
    assert awsfiles.get_default() is None
    assert "login_session = mine" in env.config.read_text()


# ---------------------------------------------------------------- rotate

def test_rotate_with_mfa_session(run, env, aws, make_account):
    make_account("acme", key=("AKIAOLD", "old"), sess=session(key="ASIASESS"))
    r = run("rotate", "acme")
    assert r.exit_code == 0, r.stderr
    assert aws.ops() == ["CreateAccessKey", "DeleteAccessKey"]
    assert aws.calls[0][1] == {"UserName": "alice"}
    assert aws.calls[1][1] == {"UserName": "alice", "AccessKeyId": "AKIAOLD"}
    assert aws.clients[0]["key"] == "ASIASESS" and aws.clients[0]["token"] == "sess-token"
    stored = json.loads(env.keyring.get_password(store.KEYRING_SERVICE, "acme"))
    assert stored == {"AccessKeyId": "AKIANEWKEY", "SecretAccessKey": "new-secret"}


def test_rotate_logs_in_first_when_needed(run, aws, make_account):
    make_account("acme", key=("AKIAOLD", "old"))
    r = run("rotate", "acme", "-c", "123456")
    assert r.exit_code == 0
    assert aws.ops() == ["GetSessionToken", "CreateAccessKey", "DeleteAccessKey"]
    assert aws.calls[0][1]["DurationSeconds"] == 3600


def test_rotate_without_mfa_uses_long_term_key(run, aws, make_account):
    make_account("plain", mfa=False, key=("AKIAOLD", "old"))
    assert run("rotate", "plain").exit_code == 0
    assert aws.clients[0]["key"] == "AKIAOLD" and aws.clients[0]["token"] is None


def test_rotate_create_fails_keeps_old_key(run, env, aws, make_account):
    make_account("acme", key=("AKIAOLD", "old"), sess=session())
    aws.errors["CreateAccessKey"] = client_error("LimitExceeded", "2 keys max")
    r = run("rotate", "acme")
    assert r.exit_code == 1 and "LimitExceeded: 2 keys max" in r.stderr
    assert json.loads(env.keyring.get_password(store.KEYRING_SERVICE, "acme"))["AccessKeyId"] == "AKIAOLD"


def test_rotate_delete_fails_keeps_new_key_and_says_so(run, env, aws, make_account):
    make_account("acme", key=("AKIAOLD", "old"), sess=session())
    aws.errors["DeleteAccessKey"] = client_error("AccessDenied", "no")
    r = run("rotate", "acme")
    assert r.exit_code == 1
    assert "New key is active, but deleting old key AKIAOLD failed" in r.stderr
    assert json.loads(env.keyring.get_password(store.KEYRING_SERVICE, "acme"))["AccessKeyId"] == "AKIANEWKEY"


def test_rotate_active_profile(run, aws, make_account, monkeypatch):
    make_account("acme", sess=session())
    monkeypatch.setenv("AWS_PROFILE", "acme")
    assert run("rotate").exit_code == 0


# ---------------------------------------------------------------- default

def test_default_show_unset(run):
    r = run("default")
    assert r.exit_code == 0 and r.stdout == ""
    assert "isn't managed by awsm" in r.stderr


def test_default_set_and_show(run, make_account):
    make_account("acme", sess=session())
    r = run("default", "acme")
    assert r.exit_code == 0 and "[default] now uses acme" in r.stderr
    assert run("default").stdout.strip() == "acme"


def test_default_confirms_before_replacing_real_default(run, env, make_account):
    write(env.config, "[default]\nsso_session = corp\nregion = eu-west-1\n")
    make_account("acme", sess=session())
    r = run("default", "acme", input="n\n")
    assert r.exit_code == 1
    assert "currently uses: sso_session" in r.stderr
    assert "sso_session = corp" in env.config.read_text()
    assert run("default", "acme", input="y\n").exit_code == 0
    assert awsfiles.get_default() == "acme"


def test_default_yes_skips_confirmation(run, env, make_account):
    write(env.config, "[default]\nlogin_session = x\n")
    make_account("acme")
    r = run("default", "acme", "-y")
    assert r.exit_code == 0 and "Continue?" not in r.stderr


def test_default_no_confirmation_for_harmless_default(run, env, make_account):
    write(env.config, "[default]\nregion = us-east-1\noutput = json\n")
    make_account("acme", sess=session())
    r = run("default", "acme")
    assert r.exit_code == 0 and "Continue?" not in r.stderr


def test_default_switch_does_not_ask_again(run, env, make_account):
    write(env.config, "[default]\nlogin_session = x\n")
    make_account("a", sess=session())
    make_account("b", sess=session(), region="eu-west-1")
    run("default", "a", input="y\n")
    r = run("default", "b")
    assert r.exit_code == 0 and "Continue?" not in r.stderr
    assert awsfiles.read_profile_region("default") == "eu-west-1"


def test_default_warns_without_session(run, make_account):
    make_account("acme")
    assert "can't prompt for a code, so run: awsm login acme" in run("default", "acme").stderr


def test_default_unknown_account(run):
    assert run("default", "ghost").exit_code == 1


def test_default_reset(run, env, make_account):
    write(env.config, "[default]\nlogin_session = mine\n")
    make_account("acme", sess=session())
    run("default", "acme", "-y")
    r = run("default", "--reset")
    assert r.exit_code == 0 and "Original [default] profile restored" in r.stderr
    assert "login_session = mine" in env.config.read_text()


def test_default_reset_nothing(run):
    r = run("default", "--reset")
    assert r.exit_code == 0 and "nothing to reset" in r.stderr


def test_default_reset_with_name_is_error(run, make_account):
    make_account("acme")
    assert run("default", "acme", "--reset").exit_code == 1


# ---------------------------------------------------------------- shell-init / names / help

def test_shell_init(run, env):
    out = run("shell-init").stdout
    assert out.startswith("# awsm shell integration")
    assert str(store.CURRENT_FILE) in out
    assert "__CURRENT__" not in out
    assert "compdef _awsm awsm" in out
    completion = next(l for l in out.splitlines() if l.strip().startswith("compadd use"))
    assert set(completion.split()[1:]) == {
        "use", "login", "logout", "ls", "whoami", "add", "rm", "rotate", "default", "duration", "off", "shell-init"}


def test_names(run, make_account):
    make_account("b")
    make_account("a")
    assert run("_names").stdout == "a\nb\n"


def test_names_hidden_from_help(run):
    assert "_names" not in run("--help").stdout


@pytest.mark.parametrize("cmd", [[], ["add"], ["login"], ["use"], ["off"], ["ls"], ["whoami"],
                                 ["logout"], ["rm"], ["rotate"], ["default"], ["shell-init"]])
@pytest.mark.parametrize("flag", ["-h", "--help"])
def test_help_everywhere(run, cmd, flag):
    r = run(*cmd, flag)
    assert r.exit_code == 0
    assert "Usage: " in r.stdout and "[OPTIONS]" in r.stdout


def test_help_renders_literal_default_brackets(run):
    out = run("default", "-h").stdout
    assert "Point [default] at an account" in out
    assert "Account to use as [default]" in out
    assert "[default]" in run("use", "-h").stdout


def test_use_help_lists_duration_examples(run):
    out = run("use", "-h").stdout
    for s in ("--duration", "-d", "8h", "default 1h30m", "--global", "-g", "--force", "--code"):
        assert s in out


@pytest.mark.parametrize("flag", ["--version", "-V"])
def test_version(run, flag):
    from awsm import __version__

    r = run(flag)
    assert r.exit_code == 0 and r.stdout == f"awsm {__version__}\n"


def test_version_matches_package_metadata():
    from importlib.metadata import version

    from awsm import __version__

    assert version("awsm") == __version__
