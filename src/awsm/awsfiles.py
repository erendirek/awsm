"""Surgical edits to ~/.aws/config and ~/.aws/credentials.

Only the sections awsm manages are touched; [default], SSO / `aws login`
profiles and anything else stay as they are. A backup (<file>.awsm.bak) is
written before every change.
"""
from __future__ import annotations

import configparser
import os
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
    cp[sec]["credential_process"] = f"{self_command()} _creds {profile}"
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
