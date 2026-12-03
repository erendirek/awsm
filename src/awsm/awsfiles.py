"""Surgical edits to ~/.aws/config and ~/.aws/credentials.

Only the sections awsm manages are touched; [default], SSO / `aws login`
profiles and anything else stay as they are. A backup (<file>.awsm.bak) is
written before every change.
"""
from __future__ import annotations

import configparser
import os
import shlex
import shutil
import sys
from pathlib import Path


def config_path() -> Path:
    return Path(os.environ.get("AWS_CONFIG_FILE") or Path.home() / ".aws" / "config")


def credentials_path() -> Path:
    return Path(
        os.environ.get("AWS_SHARED_CREDENTIALS_FILE") or Path.home() / ".aws" / "credentials"
    )


def _read(path: Path) -> configparser.RawConfigParser:
    cp = configparser.RawConfigParser(interpolation=None, strict=False)
    cp.optionxform = str  # keep key case
    if path.exists():
        cp.read(path)
    return cp


def _write(path: Path, cp: configparser.RawConfigParser) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        bak = path.with_name(path.name + ".awsm.bak")
        shutil.copy2(path, bak)
        os.chmod(bak, 0o600)
    tmp = path.with_name(path.name + ".awsm.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        cp.write(f)
    os.replace(tmp, path)


def _section(name: str) -> str:
    return "default" if name == "default" else f"profile {name}"


def self_command() -> str:
    """Absolute path of the awsm executable, for credential_process."""
    exe = shutil.which("awsm")
    if exe:
        return os.path.abspath(exe)
    return os.path.abspath(sys.argv[0])


# ---------------------------------------------------------------- reading

def read_static_keys(profile: str) -> tuple[str, str] | None:
    cp = _read(credentials_path())
    if not cp.has_section(profile):
        return None
    s = cp[profile]
    if "aws_access_key_id" in s and "aws_secret_access_key" in s:
        return s["aws_access_key_id"].strip(), s["aws_secret_access_key"].strip()
    return None


def read_profile_region(profile: str) -> str | None:
    cp = _read(config_path())
    sec = _section(profile)
    if cp.has_section(sec):
        return cp[sec].get("region")
    return None


def profile_state(profile: str) -> str:
    """'absent', 'managed' (ours) or 'foreign' (someone else's)."""
    cp = _read(config_path())
    sec = _section(profile)
    if not cp.has_section(sec):
        return "absent" if not _read(credentials_path()).has_section(profile) else "foreign"
    proc = cp[sec].get("credential_process", "")
    return "managed" if " _creds " in f"{proc} " and "awsm" in proc else "foreign"


def profile_extra_keys(profile: str) -> list[str]:
    """Settings in [profile X] other than region/output, e.g. login_session, sso_*."""
    cp = _read(config_path())
    sec = _section(profile)
    if not cp.has_section(sec):
        return []
    return [k for k in cp[sec] if k not in ("region", "output")]


# ---------------------------------------------------------------- writing

def install_profile(profile: str, region: str) -> None:
    """Point [profile X] at awsm and drop static keys that would override it.

    Static keys in ~/.aws/credentials take precedence over credential_process,
    so they must go, otherwise MFA is silently bypassed.
    """
    cp = _read(config_path())
    sec = _section(profile)
    if cp.has_section(sec):
        cp.remove_section(sec)
    cp.add_section(sec)
    cp[sec]["region"] = region
    cp[sec]["credential_process"] = f"{shlex.quote(self_command())} _creds {profile}"
    _write(config_path(), cp)

    remove_static_keys(profile)


def remove_static_keys(profile: str) -> bool:
    cp = _read(credentials_path())
    if cp.has_section(profile):
        cp.remove_section(profile)
        _write(credentials_path(), cp)
        return True
    return False


def uninstall_profile(profile: str) -> None:
    cp = _read(config_path())
    sec = _section(profile)
    if cp.has_section(sec):
        cp.remove_section(sec)
        _write(config_path(), cp)


# ---------------------------------------------------------------- [default]
#
# `awsm default NAME` points [default] at an awsm account so tools that never
# see AWS_PROFILE (IDEs, GUI apps, cron) use it too. The user's original
# [default] sections are stashed on first use and restored by reset_default().

# Settings that decide *where credentials come from*. They are stashed and
# removed from [default]; anything else (output, cli_pager, ...) is kept.
_CREDENTIAL_KEYS = {
    "aws_access_key_id", "aws_secret_access_key", "aws_session_token",
    "aws_security_token", "credential_process", "credential_source",
    "login_session", "role_arn", "role_session_name", "source_profile",
    "external_id", "mfa_serial", "duration_seconds", "web_identity_token_file",
    "sso_session", "sso_account_id", "sso_role_name", "sso_region", "sso_start_url",
    "sso_registration_scopes", "region",
}


def _default_backup_path() -> Path:
    from awsm import store

    return store.CONFIG_DIR / "default-backup.json"


def _section_dict(cp: configparser.RawConfigParser, sec: str) -> dict | None:
    return dict(cp[sec]) if cp.has_section(sec) else None


def _with_default_first(cp: configparser.RawConfigParser, items: dict | None):
    """Copy of CP where [default] is replaced by ITEMS (None = removed) and comes first."""
    new = configparser.RawConfigParser(interpolation=None, strict=False)
    new.optionxform = str
    if items is not None:
        new.add_section("default")
        for k, v in items.items():
            new["default"][k] = v
    for sec in cp.sections():
        if sec != "default":
            new.add_section(sec)
            for k, v in cp[sec].items():
                new[sec][k] = v
    return new


def get_default() -> str | None:
    """Name of the awsm account [default] points at, if any."""
    cp = _read(config_path())
    if not cp.has_section("default"):
        return None
    try:
        parts = shlex.split(cp["default"].get("credential_process", ""))
    except ValueError:
        return None
    if len(parts) == 3 and parts[1] == "_creds" and "awsm" in parts[0]:
        return parts[2]
    return None


def original_default_credentials() -> list[str]:
    """Credential settings in the user's current [default] that awsm would replace."""
    found = []
    cfg = _section_dict(_read(config_path()), "default") or {}
    found += [k for k in cfg if k in _CREDENTIAL_KEYS and k != "region"]
    cred = _section_dict(_read(credentials_path()), "default") or {}
    found += [f"{k} (credentials file)" for k in cred if k in _CREDENTIAL_KEYS]
    return found


def default_backup_exists() -> bool:
    return _default_backup_path().exists()


def set_default(profile: str, region: str) -> None:
    """Make [default] use awsm account PROFILE, stashing the original once."""
    import json

    from awsm import store

    cfg = _read(config_path())
    creds = _read(credentials_path())

    if not default_backup_exists() and get_default() is None:
        backup = {
            "config": _section_dict(cfg, "default"),
            "credentials": _section_dict(creds, "default"),
        }
        store._write_private(_default_backup_path(), json.dumps(backup, indent=2) + "\n")

    items = {"region": region, "credential_process": f"{shlex.quote(self_command())} _creds {profile}"}
    items.update({k: v for k, v in (_section_dict(cfg, "default") or {}).items()
                  if k not in _CREDENTIAL_KEYS})
    _write(config_path(), _with_default_first(cfg, items))

    # Static keys in the credentials file would win over credential_process.
    if creds.has_section("default"):
        creds.remove_section("default")
        _write(credentials_path(), creds)


def reset_default() -> bool:
    """Restore the user's original [default]. Returns False if there was nothing to restore."""
    import json

    path = _default_backup_path()
    if not path.exists():
        if get_default() is None:
            return False
        # awsm owns [default] but the backup is gone: just drop our section.
        backup = {"config": None, "credentials": None}
    else:
        backup = json.loads(path.read_text())

    for file_path, key in ((config_path(), "config"), (credentials_path(), "credentials")):
        cp = _read(file_path)
        original = backup.get(key)
        if original is None and not cp.has_section("default"):
            continue
        _write(file_path, _with_default_first(cp, original))

    path.unlink(missing_ok=True)
    return True
