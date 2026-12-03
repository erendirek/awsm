"""awsfiles.py: edits to ~/.aws/config and ~/.aws/credentials."""
import configparser
import json
import shlex

import pytest

from awsm import awsfiles, store
from conftest import mode, write


def sections(path):
    cp = configparser.RawConfigParser(interpolation=None)
    cp.optionxform = str
    cp.read(path)
    return [(s, dict(cp[s])) for s in cp.sections()]


@pytest.fixture
def user_files(env):
    """A realistic pre-existing setup awsm must not damage."""
    write(env.config, """
        [default]
        login_session = arn:aws:iam::999999999999:user/me
        region = eu-central-1
        output = json

        [profile sso-dev]
        sso_session = corp
        sso_account_id = 333333333333
        sso_role_name = Dev
        region = eu-west-1

        [sso-session corp]
        sso_start_url = https://corp.awsapps.com/start
        sso_region = eu-west-1

        [profile acme]
        region = us-east-1
        """)
    write(env.credentials, """
        [default]
        aws_access_key_id = AKIADEFAULT
        aws_secret_access_key = default-secret

        [acme]
        aws_access_key_id = AKIAACME
        aws_secret_access_key = acme-secret

        [other]
        aws_access_key_id = AKIAOTHER
        aws_secret_access_key = other-secret
        """)
    return sections(env.config), sections(env.credentials)


# ---------------------------------------------------------------- paths

def test_paths_follow_env(env, monkeypatch, tmp_path):
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "c"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "k"))
    assert awsfiles.config_path() == tmp_path / "c"
    assert awsfiles.credentials_path() == tmp_path / "k"


def test_paths_default_to_home(env, monkeypatch):
    monkeypatch.delenv("AWS_CONFIG_FILE")
    monkeypatch.delenv("AWS_SHARED_CREDENTIALS_FILE")
    assert awsfiles.config_path() == env.home / ".aws" / "config"
    assert awsfiles.credentials_path() == env.home / ".aws" / "credentials"


def test_self_command_uses_path_lookup_without_resolving_symlinks(env, tmp_path, monkeypatch):
    link_dir = tmp_path / "linkbin"
    link_dir.mkdir()
    (link_dir / "awsm").symlink_to(env.exe)
    monkeypatch.setenv("PATH", f"{link_dir}:/usr/bin:/bin")
    assert awsfiles.self_command() == str(link_dir / "awsm")


# ---------------------------------------------------------------- reading

def test_read_static_keys(user_files):
    assert awsfiles.read_static_keys("acme") == ("AKIAACME", "acme-secret")
    assert awsfiles.read_static_keys("missing") is None


def test_read_static_keys_incomplete_section(env):
    write(env.credentials, "[half]\naws_access_key_id = AKIA\n")
    assert awsfiles.read_static_keys("half") is None


def test_read_static_keys_missing_file(env):
    assert awsfiles.read_static_keys("x") is None


def test_read_profile_region(user_files):
    assert awsfiles.read_profile_region("acme") == "us-east-1"
    assert awsfiles.read_profile_region("default") == "eu-central-1"
    assert awsfiles.read_profile_region("missing") is None


def test_profile_state(user_files, make_account):
    assert awsfiles.profile_state("nothing") == "absent"
    assert awsfiles.profile_state("acme") == "foreign"
    assert awsfiles.profile_state("other") == "foreign"  # credentials file only
    assert awsfiles.profile_state("sso-dev") == "foreign"
    make_account("mine")
    assert awsfiles.profile_state("mine") == "managed"


def test_profile_extra_keys(user_files):
    assert awsfiles.profile_extra_keys("acme") == []
    assert awsfiles.profile_extra_keys("sso-dev") == ["sso_session", "sso_account_id", "sso_role_name"]
    assert awsfiles.profile_extra_keys("missing") == []


# ---------------------------------------------------------------- install / remove

def test_install_profile_writes_credential_process(env):
    awsfiles.install_profile("acme", "us-east-1")
    assert sections(env.config) == [("profile acme", {
        "region": "us-east-1",
        "credential_process": f"{shlex.quote(str(env.exe))} _creds acme"})]


def test_install_profile_replaces_section_and_drops_static_keys(user_files, env):
    cfg_before, creds_before = user_files
    awsfiles.install_profile("acme", "eu-west-2")

    cfg = dict(sections(env.config))
    assert cfg["profile acme"]["region"] == "eu-west-2"
    assert "_creds acme" in cfg["profile acme"]["credential_process"]
    # everything else untouched
    for name, body in cfg_before:
        if name != "profile acme":
            assert cfg[name] == body

    creds = sections(env.credentials)
    assert "acme" not in dict(creds)
    assert creds == [s for s in creds_before if s[0] != "acme"]


def test_writes_keep_files_private_and_back_up(user_files, env):
    env.config.chmod(0o644)
    original = env.config.read_text()
    awsfiles.install_profile("acme", "us-east-1")
    assert mode(env.config) == 0o600
    assert mode(env.credentials) == 0o600
    bak = env.config.with_name("config.awsm.bak")
    assert bak.read_text() == original
    assert mode(bak) == 0o600
    assert mode(env.credentials.with_name("credentials.awsm.bak")) == 0o600
    assert not list(env.config.parent.glob("*.awsm.tmp"))


def test_install_creates_missing_aws_dir(env):
    env.config.parent.rmdir()
    awsfiles.install_profile("acme", "us-east-1")
    assert env.config.exists()


def test_remove_static_keys(user_files, env):
    assert awsfiles.remove_static_keys("other") is True
    assert awsfiles.remove_static_keys("other") is False
    assert "other" not in dict(sections(env.credentials))


def test_uninstall_profile(user_files, env):
    awsfiles.uninstall_profile("acme")
    assert "profile acme" not in dict(sections(env.config))
    awsfiles.uninstall_profile("acme")  # idempotent


def test_key_case_is_preserved(env):
    write(env.config, "[profile x]\nRegion = us-east-1\nS3 =\n  addressing_style = path\n")
    awsfiles.install_profile("acme", "us-east-1")
    assert "Region = us-east-1" in env.config.read_text()


def test_path_with_spaces_is_quoted(env, monkeypatch):
    monkeypatch.setattr(awsfiles, "self_command", lambda: "/Users/John Doe/bin/awsm")
    awsfiles.install_profile("acme", "us-east-1")
    line = dict(sections(env.config))["profile acme"]["credential_process"]
    assert shlex.split(line) == ["/Users/John Doe/bin/awsm", "_creds", "acme"]


# ---------------------------------------------------------------- [default]

def test_get_default_unmanaged(user_files):
    assert awsfiles.get_default() is None


def test_get_default_no_config(env):
    assert awsfiles.get_default() is None


@pytest.mark.parametrize("proc", ["", "something-else", "awsm _creds", "'unbalanced _creds x"])
def test_get_default_ignores_foreign_processes(env, proc):
    write(env.config, f"[default]\ncredential_process = {proc}\n")
    assert awsfiles.get_default() is None


def test_original_default_credentials(user_files):
    assert awsfiles.original_default_credentials() == [
        "login_session",
        "aws_access_key_id (credentials file)",
        "aws_secret_access_key (credentials file)",
    ]


def test_original_default_credentials_ignores_harmless_settings(env):
    write(env.config, "[default]\nregion = us-east-1\noutput = json\n")
    assert awsfiles.original_default_credentials() == []


def test_set_default(user_files, env):
    awsfiles.set_default("acme", "us-east-1")
    cfg = sections(env.config)
    name, body = cfg[0]
    assert name == "default"  # stays first
    assert body == {"region": "us-east-1",
                    "credential_process": f"{shlex.quote(str(env.exe))} _creds acme",
                    "output": "json"}  # non-credential settings kept, login_session gone
    assert awsfiles.get_default() == "acme"
    assert "default" not in dict(sections(env.credentials))
    # other sections untouched
    assert cfg[1:] == user_files[0][1:]


def test_set_default_backs_up_original_once(user_files, env):
    awsfiles.set_default("acme", "us-east-1")
    backup_file = store.CONFIG_DIR / "default-backup.json"
    backup = json.loads(backup_file.read_text())
    assert backup == {
        "config": {"login_session": "arn:aws:iam::999999999999:user/me",
                   "region": "eu-central-1", "output": "json"},
        "credentials": {"aws_access_key_id": "AKIADEFAULT",
                        "aws_secret_access_key": "default-secret"},
    }
    assert mode(backup_file) == 0o600

    awsfiles.set_default("other", "ap-south-1")
    assert json.loads(backup_file.read_text()) == backup  # not overwritten by switching
    assert awsfiles.get_default() == "other"
    assert dict(sections(env.config))["default"]["region"] == "ap-south-1"


@pytest.mark.parametrize("key", sorted(awsfiles._CREDENTIAL_KEYS - {"region"}))
def test_set_default_strips_every_credential_source(env, key):
    write(env.config, f"[default]\n{key} = x\ncli_pager =\n")
    awsfiles.set_default("acme", "us-east-1")
    body = dict(sections(env.config))["default"]
    assert body.get(key, "").endswith("_creds acme") if key == "credential_process" else key not in body
    assert "cli_pager" in body


def test_reset_default_restores_exactly(user_files, env):
    awsfiles.set_default("acme", "us-east-1")
    awsfiles.set_default("other", "eu-west-1")
    assert awsfiles.reset_default() is True
    assert sections(env.config) == user_files[0]
    assert sections(env.credentials) == user_files[1]
    assert not (store.CONFIG_DIR / "default-backup.json").exists()
    assert awsfiles.reset_default() is False


def test_set_and_reset_without_original_default(env):
    write(env.config, "[profile x]\nregion = us-east-1\n")
    before = sections(env.config)
    awsfiles.set_default("acme", "eu-west-1")
    assert sections(env.config)[0] == ("default", {
        "region": "eu-west-1", "credential_process": f"{shlex.quote(str(env.exe))} _creds acme"})
    assert awsfiles.reset_default() is True
    assert sections(env.config) == before
    assert not env.credentials.exists()  # never created


def test_reset_with_lost_backup_just_drops_managed_default(user_files, env):
    awsfiles.set_default("acme", "us-east-1")
    (store.CONFIG_DIR / "default-backup.json").unlink()
    assert awsfiles.reset_default() is True
    assert "default" not in dict(sections(env.config))


def test_reset_when_never_set(user_files, env):
    assert awsfiles.reset_default() is False
    assert sections(env.config) == user_files[0]


def test_set_default_when_already_managed_without_backup_does_not_backup_awsm_section(env):
    write(env.config, f"[default]\ncredential_process = {env.exe} _creds old\nregion = us-east-1\n")
    awsfiles.set_default("acme", "us-east-1")
    assert not (store.CONFIG_DIR / "default-backup.json").exists()
