"""`awsm add`."""
import json

import pytest

from awsm import awsfiles, store
from conftest import client_error, session, write


def keychain(env, name):
    raw = env.keyring.get_password(store.KEYRING_SERVICE, name)
    return json.loads(raw) if raw else None


# ---------------------------------------------------------------- interactive

def test_add_interactive(run, env, aws):
    r = run("add", "acme-prod", input="AKIAKEY\nthe-secret\nus-east-1\n")
    assert r.exit_code == 0, r.stderr
    assert r.stdout == ""  # everything human-facing goes to stderr
    assert keychain(env, "acme-prod") == {"AccessKeyId": "AKIAKEY", "SecretAccessKey": "the-secret"}
    assert store.get_account("acme-prod") == {
        "account_id": "111111111111", "arn": "arn:aws:iam::111111111111:user/alice",
        "region": "us-east-1", "mfa_arn": "arn:aws:iam::111111111111:mfa/alice"}
    assert awsfiles.profile_state("acme-prod") == "managed"
    assert "Found MFA device" in r.stderr
    assert "Next: awsm login acme-prod" in r.stderr


def test_add_secret_is_not_echoed(run, aws):
    r = run("add", "acme", input="AKIAKEY\nsuper-secret-value\nus-east-1\n")
    assert "super-secret-value" not in r.stderr + r.stdout


def test_add_default_region(run, aws):
    r = run("add", "acme", input="AKIA\nsecret\n\n")
    assert r.exit_code == 0
    assert store.get_account("acme")["region"] == "eu-central-1"


def test_add_strips_whitespace(run, env, aws):
    run("add", "acme", input="  AKIAKEY  \n  sec  \n us-east-1 \n")
    assert keychain(env, "acme") == {"AccessKeyId": "AKIAKEY", "SecretAccessKey": "sec"}
    assert store.get_account("acme")["region"] == "us-east-1"


def test_add_uses_only_the_given_keys(run, aws, monkeypatch):
    monkeypatch.setenv("AWS_PROFILE", "something-else")
    run("add", "acme", "-r", "eu-west-1", input="AKIAKEY\nsecret\n")
    assert {(c["key"], c["secret"], c["region"]) for c in aws.clients} == {("AKIAKEY", "secret", "eu-west-1")}
    assert aws.ops() == ["GetCallerIdentity", "ListMFADevices"]
    assert aws.calls[1][1] == {"UserName": "alice"}


def test_add_clears_old_session(run, env, aws, make_account):
    make_account("acme", sess=session())
    run("add", "acme", "-y", input="AKIA\nsecret\nus-east-1\n")
    assert store.load_session("acme") is None


# ---------------------------------------------------------------- MFA detection

def test_add_multiple_mfa_devices_choice(run, aws):
    aws.mfa_devices = ["arn:aws:iam::111111111111:mfa/a", "arn:aws:iam::111111111111:mfa/b"]
    r = run("add", "acme", "-r", "us-east-1", input="AKIA\nsecret\n2\n")
    assert r.exit_code == 0
    assert store.get_account("acme")["mfa_arn"].endswith("/b")


def test_add_multiple_mfa_devices_rejects_out_of_range(run, aws):
    aws.mfa_devices = ["arn:aws:iam::111111111111:mfa/a", "arn:aws:iam::111111111111:mfa/b"]
    r = run("add", "acme", "-r", "us-east-1", input="AKIA\nsecret\n5\n0\n1\n")
    assert r.exit_code == 0
    assert store.get_account("acme")["mfa_arn"].endswith("/a")


def test_add_no_mfa_devices_prompts_for_arn(run, aws):
    aws.mfa_devices = []
    r = run("add", "acme", "-r", "us-east-1",
            input="AKIA\nsecret\narn:aws:iam::111111111111:mfa/manual\n")
    assert r.exit_code == 0
    assert store.get_account("acme")["mfa_arn"].endswith("/manual")


def test_add_list_mfa_denied_falls_back_to_prompt(run, aws):
    aws.errors["ListMFADevices"] = client_error("AccessDenied", "nope")
    r = run("add", "acme", "-r", "us-east-1", input="AKIA\nsecret\n\n")
    assert r.exit_code == 0
    assert "Could not list MFA devices (AccessDenied: nope)" in r.stderr
    assert store.get_account("acme")["mfa_arn"] is None


def test_add_role_identity_skips_device_listing(run, aws):
    aws.identity["Arn"] = "arn:aws:sts::111111111111:assumed-role/R/x"
    r = run("add", "acme", "-r", "us-east-1", input="AKIA\nsecret\n\n")
    assert r.exit_code == 0
    assert "ListMFADevices" not in aws.ops()


def test_add_explicit_mfa_arn_skips_detection(run, aws):
    r = run("add", "acme", "-r", "us-east-1", "-m", "arn:aws:iam::111111111111:mfa/given",
            input="AKIA\nsecret\n")
    assert r.exit_code == 0
    assert aws.ops() == ["GetCallerIdentity"]
    assert store.get_account("acme")["mfa_arn"].endswith("/given")


def test_add_no_mfa(run, aws):
    r = run("add", "acme", "-r", "us-east-1", "--no-mfa", input="AKIA\nsecret\n")
    assert r.exit_code == 0
    assert store.get_account("acme")["mfa_arn"] is None
    assert "no MFA" in r.stderr
    assert "Next:" not in r.stderr


def test_add_mfa_in_wrong_account_is_rejected(run, env, aws):
    r = run("add", "acme", "-r", "us-east-1", "-m", "arn:aws:iam::999999999999:mfa/alice",
            input="AKIA\nsecret\n")
    assert r.exit_code == 1
    assert "MFA device is in account 999999999999 but the keys are in 111111111111" in r.stderr
    assert store.get_account("acme") is None
    assert keychain(env, "acme") is None
    assert not env.config.exists()


@pytest.mark.parametrize("arn", ["arn:aws:iam::111111111111:user/alice", "garbage",
                                 "arn:aws:iam::1111:mfa/x"])
def test_add_invalid_mfa_arn(run, aws, arn):
    r = run("add", "acme", "-r", "us-east-1", "-m", arn, input="AKIA\nsecret\n")
    assert r.exit_code == 1
    assert "Not an MFA ARN" in r.stderr


def test_add_govcloud_mfa_arn_accepted(run, aws):
    r = run("add", "acme", "-r", "us-gov-west-1", "-m", "arn:aws-us-gov:iam::111111111111:mfa/x",
            input="AKIA\nsecret\n")
    assert r.exit_code == 0


# ---------------------------------------------------------------- failures

def test_add_rejected_keys(run, env, aws):
    aws.errors["GetCallerIdentity"] = client_error("InvalidClientTokenId", "bad token")
    r = run("add", "acme", "-r", "us-east-1", input="AKIA\nsecret\n")
    assert r.exit_code == 1
    assert "Keys rejected by AWS: InvalidClientTokenId: bad token" in r.stderr
    assert store.get_account("acme") is None and keychain(env, "acme") is None


@pytest.mark.parametrize("name", ["default", "has space", "a/b", "", "a;b"])
def test_add_invalid_name(run, aws, name):
    r = run("add", name, input="AKIA\nsecret\nus-east-1\n")
    assert r.exit_code != 0
    assert aws.calls == []


# ---------------------------------------------------------------- overwrite protection

def test_add_existing_awsm_account_asks(run, aws, make_account, env):
    make_account("acme", key=("AKIAOLD", "old"))
    r = run("add", "acme", input="n\n")
    assert r.exit_code == 1 and "already exists in awsm" in r.stderr
    assert keychain(env, "acme")["AccessKeyId"] == "AKIAOLD"

    r = run("add", "acme", input="y\nAKIANEW\nnew\nus-east-1\n")
    assert r.exit_code == 0
    assert keychain(env, "acme")["AccessKeyId"] == "AKIANEW"


def test_add_over_foreign_profile_asks(run, aws, env):
    write(env.config, "[profile acme]\nregion = us-east-1\n")
    r = run("add", "acme", input="n\n")
    assert r.exit_code == 1
    assert "already exists in your AWS config and will be replaced" in r.stderr
    assert awsfiles.profile_state("acme") == "foreign"


def test_add_over_sso_profile_names_what_is_lost(run, aws, env):
    write(env.config, "[profile acme]\nsso_session = corp\nregion = us-east-1\n")
    write(env.credentials, "[acme]\naws_access_key_id = AKIA\naws_secret_access_key = s\n")
    r = run("add", "acme", "--from-profile", "acme", input="n\n")
    assert r.exit_code == 1
    assert "(it has: sso_session)" in r.stderr


def test_add_yes_skips_all_confirmations(run, aws, env, make_account):
    write(env.config, "[profile acme]\nsso_session = corp\n")
    r = run("add", "acme", "-y", input="AKIA\nsecret\nus-east-1\n")
    assert r.exit_code == 0
    assert "Continue?" not in r.stderr


# ---------------------------------------------------------------- --from-profile

def test_import_same_profile_without_prompt(run, aws, env):
    write(env.config, "[profile acme]\nregion = ap-south-1\n\n[profile keep]\nregion = x\n")
    write(env.credentials, "[acme]\naws_access_key_id = AKIAFILE\naws_secret_access_key = file-secret\n\n"
                           "[keep]\naws_access_key_id = AKIAKEEP\naws_secret_access_key = k\n")
    r = run("add", "acme", "--from-profile", "acme")
    assert r.exit_code == 0, r.stderr
    assert "Continue?" not in r.stderr
    assert keychain(env, "acme") == {"AccessKeyId": "AKIAFILE", "SecretAccessKey": "file-secret"}
    assert store.get_account("acme")["region"] == "ap-south-1"  # region taken from the profile
    creds = env.credentials.read_text()
    assert "AKIAFILE" not in creds and "AKIAKEEP" in creds
    assert "Plaintext keys removed" in r.stderr
    assert "[profile keep]" in env.config.read_text()


def test_import_from_other_profile_removes_source(run, aws, env):
    write(env.credentials, "[old]\naws_access_key_id = AKIAOLD\naws_secret_access_key = s\n")
    r = run("add", "new", "-f", "old", "-r", "us-east-1")
    assert r.exit_code == 0, r.stderr
    assert "[old]" not in env.credentials.read_text()
    assert keychain(env, "new")["AccessKeyId"] == "AKIAOLD"


def test_import_missing_profile(run, aws, env):
    r = run("add", "acme", "-f", "ghost")
    assert r.exit_code == 1
    assert "No aws_access_key_id/aws_secret_access_key under [ghost]" in r.stderr
    assert aws.calls == []


def test_import_prompts_region_when_profile_has_none(run, aws, env):
    write(env.credentials, "[acme]\naws_access_key_id = AKIA\naws_secret_access_key = s\n")
    r = run("add", "acme", "-f", "acme", input="sa-east-1\n")
    assert r.exit_code == 0
    assert store.get_account("acme")["region"] == "sa-east-1"


def test_import_from_alternate_credentials_file(run, aws, env, monkeypatch, tmp_path):
    other = tmp_path / "legacy-credentials"
    write(other, "[acme]\naws_access_key_id = AKIALEGACY\naws_secret_access_key = s\n")
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(other))
    r = run("add", "acme", "-f", "acme", "-r", "us-east-1")
    assert r.exit_code == 0
    assert keychain(env, "acme")["AccessKeyId"] == "AKIALEGACY"
    assert "AKIALEGACY" not in other.read_text()


# ---------------------------------------------------------------- [default] sync

def test_re_adding_default_account_updates_default_region(run, aws, env, make_account):
    make_account("acme", region="us-east-1")
    awsfiles.set_default("acme", "us-east-1")
    r = run("add", "acme", "-y", "-r", "eu-north-1", input="AKIA\nsecret\n")
    assert r.exit_code == 0
    assert awsfiles.read_profile_region("default") == "eu-north-1"
    assert awsfiles.get_default() == "acme"


# ---------------------------------------------------------------- prompts

def test_add_requires_key_and_secret(run, env, aws):
    r = run("add", "acme", input="\n\nus-east-1\n")
    assert r.exit_code == 1
    assert "Access key ID and secret are required" in r.stderr
    assert aws.calls == []


def test_add_eof_aborts_cleanly(run, env, aws):
    r = run("add", "acme", input="AKIA\n")
    assert r.exit_code == 1
    assert store.get_account("acme") is None and aws.calls == []


@pytest.mark.parametrize("answer,ok", [("y", True), ("yes", True), ("Y", True), ("YES", True),
                                       ("", False), ("n", False), ("no", False), ("sure", False)])
def test_confirm_answers(run, aws, make_account, answer, ok):
    make_account("acme")
    r = run("rm", "acme", input=f"{answer}\n")
    assert (r.exit_code == 0) is ok
    assert (store.get_account("acme") is None) is ok


def test_prompts_never_touch_stdout(run, aws, make_account):
    aws.mfa_devices = ["arn:aws:iam::111111111111:mfa/a", "arn:aws:iam::111111111111:mfa/b"]
    r = run("add", "acme", input="AKIA\nsecret\n\n2\n")
    assert r.exit_code == 0 and r.stdout == ""
    assert "Region [eu-central-1]: " in r.stderr
    assert "Which MFA device [1]: " in r.stderr


def test_brackets_in_messages_survive_rich_markup(run, aws):
    r = run("add", "acme", "-f", "[weird]")
    assert "under [[weird]] in" in r.stderr
