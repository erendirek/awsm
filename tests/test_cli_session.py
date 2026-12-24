"""`awsm login`, `use`, `off`, `logout`."""
import pytest

from awsm import awsfiles, cli, store
from conftest import client_error, session, write

UNSET = ("unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN "
         "AWS_SECURITY_TOKEN AWS_CREDENTIAL_EXPIRATION")


def sts_calls(aws):
    return [kw for op, kw in aws.calls if op == "GetSessionToken"]


# ---------------------------------------------------------------- login

def test_login_prompts_and_caches(run, aws, make_account):
    make_account("acme")
    r = run("login", "acme", input="123456\n")
    assert r.exit_code == 0, r.stderr
    assert sts_calls(aws) == [{"DurationSeconds": 5400, "TokenCode": "123456",
                               "SerialNumber": "arn:aws:iam::111111111111:mfa/alice"}]
    s = store.load_session("acme")
    assert s["AccessKeyId"] == "ASIANEW" and s["SessionToken"] == "new-sess-token"
    assert s["Expiration"].endswith("Z")
    assert "MFA session valid for 1h 29m" in r.stderr
    assert r.stdout == ""


def test_login_uses_long_term_key_from_keychain_and_account_region(run, aws, make_account):
    make_account("acme", key=("AKIAKC", "kc-secret"), region="eu-west-3")
    run("login", "acme", "-c", "123456")
    assert aws.clients == [{"service": "sts", "key": "AKIAKC", "secret": "kc-secret",
                            "region": "eu-west-3", "token": None}]


def test_login_code_option(run, aws, make_account):
    make_account("acme")
    r = run("login", "acme", "-c", "654321")
    assert r.exit_code == 0
    assert sts_calls(aws)[0]["TokenCode"] == "654321"
    assert "MFA code" not in r.stderr


@pytest.mark.parametrize("bad", ["12345", "1234567", "abcdef", "12 456"])
def test_login_reprompts_on_malformed_code(run, aws, make_account, bad):
    make_account("acme")
    r = run("login", "acme", input=f"{bad}\n123456\n")
    assert r.exit_code == 0
    assert "Code must be 6 digits" in r.stderr
    assert [c["TokenCode"] for c in sts_calls(aws)] == ["123456"]


def test_login_skips_valid_session(run, aws, make_account):
    make_account("acme", sess=session(hours=1))
    r = run("login", "acme")
    assert r.exit_code == 0
    assert aws.calls == []
    assert "already has a session" in r.stderr and "--force to renew" in r.stderr


def test_login_force_renews(run, aws, make_account):
    make_account("acme", sess=session(hours=1))
    run("login", "acme", "-f", "-c", "123456")
    assert sts_calls(aws)[0]["DurationSeconds"] == 5400
    assert store.load_session("acme")["AccessKeyId"] == "ASIANEW"


@pytest.mark.parametrize("value,seconds", [("8h", 28800), ("15m", 900), ("36h", 129600), ("3600", 3600)])
def test_login_duration_implies_force(run, aws, make_account, value, seconds):
    make_account("acme", sess=session(hours=1))
    r = run("login", "acme", "-d", value, "-c", "123456")
    assert r.exit_code == 0
    assert sts_calls(aws)[0]["DurationSeconds"] == seconds


def test_login_bad_duration(run, aws, make_account):
    make_account("acme")
    r = run("login", "acme", "-d", "2d")
    assert r.exit_code == 2
    assert aws.calls == []


def test_login_multiple_accounts_prompt_each(run, aws, make_account):
    make_account("a", account_id="111111111111")
    make_account("b", account_id="222222222222", sess=session())   # still valid: skipped
    make_account("c", account_id="333333333333")
    r = run("login", "a", "b", "c", input="111111\n333333\n")
    assert r.exit_code == 0, r.stderr
    assert [(c["SerialNumber"].split(":")[4], c["TokenCode"]) for c in sts_calls(aws)] == [
        ("111111111111", "111111"), ("333333333333", "333333")]
    assert "MFA code for a" in r.stderr and "MFA code for c" in r.stderr
    assert "MFA code for b" not in r.stderr


def test_login_multiple_accounts_enter_skips(run, aws, make_account):
    for n in ("a", "b", "c"):
        make_account(n)
    r = run("login", "a", "b", "c", input="111111\n\n333333\n")
    assert r.exit_code == 0, r.stderr
    assert [c["TokenCode"] for c in sts_calls(aws)] == ["111111", "333333"]
    assert "b: skipped" in r.stderr
    assert store.load_session("b") is None and store.load_session("c")


def test_login_multiple_accounts_continue_after_failure(run, aws, make_account):
    make_account("a", key=None)
    make_account("b")
    r = run("login", "a", "b", input="222222\n")
    assert r.exit_code == 1
    assert "No access key in keychain for 'a'" in r.stderr
    assert store.load_session("b")


def test_login_multiple_accounts_continue_after_rejected_code(run, aws, make_account):
    make_account("a")
    make_account("b")
    aws.errors["GetSessionToken"] = client_error("AccessDenied", "MultiFactorAuthentication failed")
    r = run("login", "a", "b", input="111111\n222222\n")
    assert r.exit_code == 1
    assert [c["TokenCode"] for c in sts_calls(aws)] == ["111111", "222222"]


def test_login_multiple_accounts_unknown_name_fails_before_prompting(run, aws, make_account):
    make_account("a")
    r = run("login", "a", "ghost", input="111111\n")
    assert r.exit_code == 1
    assert "Unknown account 'ghost'" in r.stderr
    assert "MFA code" not in r.stderr and aws.calls == []


def test_login_single_account_empty_code_reprompts(run, aws, make_account):
    make_account("acme")
    r = run("login", "acme", input="\n123456\n")
    assert r.exit_code == 0
    assert "Enter to skip" not in r.stderr and "Code must be 6 digits" in r.stderr


def test_login_code_with_multiple_accounts_rejected(run, aws, make_account):
    make_account("a")
    make_account("b")
    r = run("login", "a", "b", "-c", "123456")
    assert r.exit_code == 1
    assert "--code can only be used with a single account" in r.stderr
    assert aws.calls == []


def test_login_defaults_to_active_profile(run, aws, make_account, monkeypatch):
    make_account("acme")
    monkeypatch.setenv("AWS_PROFILE", "acme")
    r = run("login", "-c", "123456")
    assert r.exit_code == 0
    assert store.load_session("acme")


def test_login_falls_back_to_current_file(run, aws, make_account):
    make_account("acme")
    store.set_current("acme")
    assert run("login", "-c", "123456").exit_code == 0


def test_login_no_name_no_profile(run, aws):
    r = run("login")
    assert r.exit_code == 1
    assert "No account given and no active profile" in r.stderr


def test_login_unknown_account(run, aws, make_account):
    make_account("known")
    r = run("login", "ghost")
    assert r.exit_code == 1
    assert "Unknown account 'ghost'. Known: known" in r.stderr


def test_login_account_without_mfa(run, aws, make_account):
    make_account("plain", mfa=False)
    r = run("login", "plain")
    assert r.exit_code == 0
    assert "no MFA configured" in r.stderr
    assert aws.calls == []


def test_login_sts_failure_keeps_old_state(run, aws, make_account):
    make_account("acme")
    aws.errors["GetSessionToken"] = client_error("AccessDenied", "MultiFactorAuthentication failed")
    r = run("login", "acme", "-c", "123456")
    assert r.exit_code == 1
    assert "acme: GetSessionToken failed: AccessDenied: MultiFactorAuthentication failed" in r.stderr
    assert store.load_session("acme") is None


def test_login_missing_keychain_entry(run, aws, make_account):
    make_account("acme", key=None)
    r = run("login", "acme", "-c", "123456")
    assert r.exit_code == 1
    assert "No access key in keychain for 'acme'" in r.stderr
    assert aws.calls == []


def test_real_client_ignores_profiles_and_uses_given_keys(env, monkeypatch):
    """The real _client must never resolve AWS_PROFILE or [default]: a broken or
    session-based [default] (e.g. `aws login`) is exactly what breaks GetSessionToken."""
    write(env.config, "[default]\nlogin_session = arn:aws:iam::1:user/x\n")
    monkeypatch.setenv("AWS_PROFILE", "does-not-exist")
    monkeypatch.setenv("AWS_DEFAULT_PROFILE", "does-not-exist-either")
    c = cli._client("sts", "AKIAEXPLICIT", "explicit-secret", "eu-west-1", "tok")
    creds = c._request_signer._credentials
    assert (creds.access_key, creds.secret_key, creds.token) == ("AKIAEXPLICIT", "explicit-secret", "tok")
    assert c.meta.region_name == "eu-west-1"


# ---------------------------------------------------------------- use

def test_use_stdout_is_only_shell_code(run, aws, make_account):
    make_account("acme", sess=session())
    r = run("use", "acme")
    assert r.exit_code == 0
    assert r.stdout == f"{UNSET}\nexport AWS_PROFILE=acme\n"
    assert "✓ acme (111111111111, us-east-1, 0h 59m)" in r.stderr
    assert aws.calls == []
    assert store.get_current() == "acme"


def test_use_quotes_name_for_shell(run, aws, make_account):
    make_account("a.b_c-1", sess=session())
    assert "export AWS_PROFILE=a.b_c-1\n" in run("use", "a.b_c-1").stdout


def test_use_logs_in_when_expired(run, aws, make_account):
    make_account("acme", sess=session(hours=-1))
    r = run("use", "acme", input="123456\n")
    assert r.exit_code == 0
    assert sts_calls(aws)[0]["DurationSeconds"] == 5400
    assert r.stdout.strip().endswith("export AWS_PROFILE=acme")
    assert "MFA code for acme" not in r.stdout  # prompt goes to stderr


def test_use_with_code_option(run, aws, make_account):
    make_account("acme")
    r = run("use", "acme", "-c", "123456")
    assert r.exit_code == 0 and sts_calls(aws)[0]["TokenCode"] == "123456"


def test_use_duration_renews_valid_session(run, aws, make_account):
    make_account("acme", sess=session(hours=1))
    r = run("use", "acme", "-d", "8h", "-c", "123456")
    assert r.exit_code == 0
    assert sts_calls(aws)[0]["DurationSeconds"] == 28800
    assert "7h 59m" in r.stderr


def test_use_force_renews_with_default(run, aws, make_account):
    make_account("acme", sess=session(hours=1))
    run("use", "acme", "-f", "-c", "123456")
    assert sts_calls(aws)[0]["DurationSeconds"] == 5400


def test_use_failed_login_prints_no_shell_code(run, aws, make_account):
    make_account("acme")
    aws.errors["GetSessionToken"] = client_error()
    r = run("use", "acme", "-c", "123456")
    assert r.exit_code == 1
    assert r.stdout == ""
    assert store.get_current() is None


def test_use_bad_duration_prints_no_shell_code(run, aws, make_account):
    make_account("acme", sess=session())
    r = run("use", "acme", "-d", "nope")
    assert r.exit_code == 2 and r.stdout == ""


def test_use_unknown_account(run, aws):
    r = run("use", "ghost")
    assert r.exit_code == 1 and r.stdout == ""
    assert "Known: none" in r.stderr


def test_use_account_without_mfa(run, aws, make_account):
    make_account("plain", mfa=False)
    r = run("use", "plain", "-d", "8h")
    assert r.exit_code == 0
    assert aws.calls == []
    assert "no MFA" in r.stderr


def test_use_warns_without_shell_integration(run, aws, make_account, monkeypatch):
    make_account("acme", sess=session())
    monkeypatch.setattr(cli, "_stdout_is_tty", lambda: True)
    r = run("use", "acme")
    assert "Shell integration is not loaded" in r.stderr
    assert 'eval "$(awsm shell-init)"' in r.stderr


def test_use_no_warning_when_captured(run, aws, make_account):
    make_account("acme", sess=session())
    assert "Shell integration" not in run("use", "acme").stderr


def test_use_global_sets_default(run, aws, make_account, env):
    make_account("acme", sess=session())
    r = run("use", "acme", "-g")
    assert r.exit_code == 0
    assert awsfiles.get_default() == "acme"
    assert "[default] now uses acme" in r.stderr
    assert r.stdout == f"{UNSET}\nexport AWS_PROFILE=acme\n"


def test_use_global_declined_switches_nothing(run, aws, make_account, env):
    write(env.config, "[default]\nlogin_session = x\n")
    make_account("acme", sess=session())
    r = run("use", "acme", "-g", input="n\n")
    assert r.exit_code == 1
    assert r.stdout == ""
    assert awsfiles.get_default() is None
    assert store.get_current() is None


# ---------------------------------------------------------------- off

def test_off(run, make_account):
    store.set_current("acme")
    r = run("off")
    assert r.exit_code == 0
    assert r.stdout == f"{UNSET}\nunset AWS_PROFILE\n"
    assert store.get_current() is None


# ---------------------------------------------------------------- logout

def test_logout_named(run, make_account):
    make_account("a", sess=session())
    make_account("b", sess=session())
    r = run("logout", "a")
    assert r.exit_code == 0 and "a session removed" in r.stderr
    assert store.load_session("a") is None and store.load_session("b") is not None


def test_logout_all(run, make_account):
    make_account("a", sess=session())
    make_account("b", sess=session())
    make_account("c")
    r = run("logout", "--all")
    assert r.exit_code == 0
    assert store.load_session("a") is None and store.load_session("b") is None
    assert "c session removed" not in r.stderr


def test_logout_active(run, make_account, monkeypatch):
    make_account("a", sess=session())
    monkeypatch.setenv("AWS_PROFILE", "a")
    run("logout")
    assert store.load_session("a") is None


def test_logout_nothing_to_do_is_quiet(run, make_account):
    make_account("a")
    r = run("logout", "a")
    assert r.exit_code == 0 and r.stderr == ""


# ---------------------------------------------------------------- saved default duration

def test_duration_shows_builtin_default(run):
    r = run("duration")
    assert r.exit_code == 0 and r.stdout.strip() == "1h30m"


@pytest.mark.parametrize("value,shown,seconds", [("36h", "36h", 129600), ("8h", "8h", 28800),
                                                 ("1h30m", "1h30m", 5400), ("45m", "45m", 2700)])
def test_duration_set_and_show(run, value, shown, seconds):
    r = run("duration", value)
    assert r.exit_code == 0, r.stderr
    assert store.get_duration() == seconds
    assert oct(store.DURATION_FILE.stat().st_mode & 0o777) == "0o600"
    assert run("duration").stdout.strip() == shown


def test_duration_rejects_bad_value_and_keeps_old(run):
    run("duration", "8h")
    r = run("duration", "37h")
    assert r.exit_code == 2
    assert store.get_duration() == 28800


def test_duration_reset(run):
    run("duration", "36h")
    r = run("duration", "--reset")
    assert r.exit_code == 0
    assert store.get_duration() is None and not store.DURATION_FILE.exists()
    assert run("duration").stdout.strip() == "1h30m"


def test_duration_reset_takes_no_value(run):
    assert run("duration", "8h", "--reset").exit_code == 1


def test_login_uses_saved_default(run, aws, make_account):
    make_account("acme")
    run("duration", "36h")
    r = run("login", "acme", "-c", "123456")
    assert r.exit_code == 0, r.stderr
    assert sts_calls(aws)[0]["DurationSeconds"] == 129600


def test_use_uses_saved_default_when_session_expired(run, aws, make_account):
    make_account("acme")
    run("duration", "36h")
    r = run("use", "acme", "-c", "123456")
    assert r.exit_code == 0, r.stderr
    assert sts_calls(aws)[0]["DurationSeconds"] == 129600


def test_saved_default_does_not_renew_valid_session(run, aws, make_account):
    make_account("acme", sess=session(hours=1))
    run("duration", "36h")
    assert run("use", "acme").exit_code == 0
    assert run("login", "acme").exit_code == 0
    assert sts_calls(aws) == []


def test_duration_flag_beats_saved_default(run, aws, make_account):
    make_account("acme")
    run("duration", "36h")
    run("login", "acme", "-d", "2h", "-c", "123456")
    assert sts_calls(aws)[0]["DurationSeconds"] == 7200


def test_force_renews_with_saved_default(run, aws, make_account):
    make_account("acme", sess=session(hours=1))
    run("duration", "8h")
    run("login", "acme", "-f", "-c", "123456")
    assert sts_calls(aws)[0]["DurationSeconds"] == 28800


@pytest.mark.parametrize("content", ["junk\n", "", "60\n", "999999\n"])
def test_unreadable_or_out_of_range_file_falls_back(run, aws, make_account, content):
    make_account("acme")
    store.DURATION_FILE.parent.mkdir(parents=True, exist_ok=True)
    store.DURATION_FILE.write_text(content)
    run("login", "acme", "-c", "123456")
    assert sts_calls(aws)[0]["DurationSeconds"] == 5400
