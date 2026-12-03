"""Shell integration (`eval "$(awsm shell-init)"`) in real zsh and bash."""
import os
import shutil
import subprocess

import pytest

from awsm import store
from conftest import session

SHELLS = {
    "zsh": ["zsh", "-f", "-c"],
    "bash": ["bash", "--norc", "--noprofile", "-c"],
}


def sh(shell, script, **env):
    if not shutil.which(shell):
        pytest.skip(f"{shell} not installed")
    e = os.environ.copy()
    e.update(env)
    r = subprocess.run(SHELLS[shell] + ['eval "$(awsm shell-init)"\n' + script],
                       capture_output=True, text=True, env=e, timeout=60)
    return r


@pytest.fixture(params=list(SHELLS))
def shell(request):
    return request.param


@pytest.fixture
def acme(make_account):
    make_account("acme", sess=session())
    make_account("beta", account_id="222222222222", sess=session())


def test_init_defines_function(shell, env):
    r = sh(shell, "type awsm")
    assert r.returncode == 0
    assert "function" in r.stdout


def test_use_switches_shell_and_clears_env_credentials(shell, acme):
    r = sh(shell, 'awsm use acme 2>/dev/null; echo "P=$AWS_PROFILE K=${AWS_ACCESS_KEY_ID-unset} T=${AWS_SESSION_TOKEN-unset}"',
           AWS_ACCESS_KEY_ID="AKIALEFTOVER", AWS_SESSION_TOKEN="old")
    assert r.stdout.strip() == "P=acme K=unset T=unset", r.stderr


def test_switching_between_accounts(shell, acme):
    r = sh(shell, 'awsm use acme 2>/dev/null; a=$AWS_PROFILE; awsm use beta 2>/dev/null; echo "$a $AWS_PROFILE"')
    assert r.stdout.strip() == "acme beta"


@pytest.mark.parametrize("flag", ["-h", "--help"])
@pytest.mark.parametrize("cmd", ["use", "off"])
def test_help_is_printed_not_evaluated(shell, acme, cmd, flag):
    r = sh(shell, f'awsm {cmd} acme {flag}; echo "rc=$? P=${{AWS_PROFILE-unset}}"'
           if cmd == "use" else f'awsm {cmd} {flag}; echo "rc=$? P=${{AWS_PROFILE-unset}}"',
           AWS_PROFILE="before")
    assert "Usage: awsm" in r.stdout
    assert "rc=0 P=before" in r.stdout
    assert "command not found" not in r.stderr and "no matches found" not in r.stderr


def test_failed_use_leaves_shell_untouched(shell, acme):
    r = sh(shell, 'awsm use ghost; echo "rc=$? P=$AWS_PROFILE"', AWS_PROFILE="before")
    assert "rc=1 P=before" in r.stdout
    assert "Unknown account 'ghost'" in r.stderr


def test_bad_option_leaves_shell_untouched(shell, acme):
    r = sh(shell, 'awsm use acme -d 99h; echo "rc=$? P=$AWS_PROFILE"', AWS_PROFILE="before")
    assert "rc=2 P=before" in r.stdout


def test_off(shell, acme):
    r = sh(shell, 'awsm use acme 2>/dev/null; awsm off 2>/dev/null; echo "P=${AWS_PROFILE-unset}"')
    assert r.stdout.strip() == "P=unset"


def test_other_commands_pass_through(shell, acme):
    r = sh(shell, "awsm _names")
    assert r.stdout.split() == ["acme", "beta"]


def test_new_shell_starts_on_last_used_account(shell, acme):
    sh(shell, "awsm use beta 2>/dev/null")
    assert store.get_current() == "beta"
    r = sh(shell, 'echo "P=$AWS_PROFILE"')
    assert r.stdout.strip() == "P=beta"


def test_new_shell_keeps_explicit_profile(shell, acme):
    store.set_current("beta")
    r = sh(shell, 'echo "P=$AWS_PROFILE"', AWS_PROFILE="acme")
    assert r.stdout.strip() == "P=acme"


def test_new_shell_after_off_has_no_profile(shell, acme):
    sh(shell, "awsm use beta 2>/dev/null; awsm off 2>/dev/null")
    r = sh(shell, 'echo "P=${AWS_PROFILE-unset}"')
    assert r.stdout.strip() == "P=unset"


def test_init_is_silent_and_harmless_twice(shell, env):
    r = sh(shell, 'eval "$(awsm shell-init)"; echo ok')
    assert r.stdout.strip() == "ok" and r.stderr == ""


# ---------------------------------------------------------------- zsh completion

def test_zsh_completion_registered_with_compinit(env, tmp_path):
    if not shutil.which("zsh"):
        pytest.skip("zsh not installed")
    script = ('autoload -Uz compinit && compinit -u -d "$TMPD/zcompdump"\n'
              'eval "$(awsm shell-init)"\n'
              'echo "fn=$(whence -w _awsm)" "reg=${_comps[awsm]}"')
    r = subprocess.run(["zsh", "-f", "-c", script], capture_output=True, text=True,
                       env={**os.environ, "TMPD": str(tmp_path)}, timeout=60)
    assert "fn=_awsm: function reg=_awsm" in r.stdout, r.stderr


def test_zsh_without_compinit_skips_completion_quietly(env):
    if not shutil.which("zsh"):
        pytest.skip("zsh not installed")
    r = sh("zsh", 'whence -w _awsm || echo none')
    assert "none" in r.stdout and r.stderr == ""
