"""On-disk state. Stdlib only: imported by the credential_process fast path.

- ~/.config/awsm/accounts.json  non-secret metadata (name, account, region, mfa_arn)
- ~/.config/awsm/current        last profile selected with `awsm use`
- ~/.config/awsm/duration       default MFA session length in seconds (`awsm duration`)
- ~/.cache/awsm/<name>.json     cached STS session (0600)
- macOS Keychain (service "awsm") long-term access key + secret
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

KEYRING_SERVICE = "awsm"
NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
# Treat a session as expired a bit early so a running command doesn't die mid-flight.
EXPIRY_MARGIN = timedelta(minutes=2)


def _xdg(var: str, fallback: str) -> Path:
    return Path(os.environ.get(var) or Path.home() / fallback)


CONFIG_DIR = _xdg("XDG_CONFIG_HOME", ".config") / "awsm"
CACHE_DIR = _xdg("XDG_CACHE_HOME", ".cache") / "awsm"
ACCOUNTS_FILE = CONFIG_DIR / "accounts.json"
CURRENT_FILE = CONFIG_DIR / "current"
DURATION_FILE = CONFIG_DIR / "duration"


def _ensure_dir(p: Path) -> None:
    p.mkdir(parents=True, exist_ok=True)
    os.chmod(p, 0o700)


def _write_private(path: Path, text: str) -> None:
    _ensure_dir(path.parent)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(tmp, path)


# ---------------------------------------------------------------- accounts

def load_accounts() -> dict[str, dict]:
    if not ACCOUNTS_FILE.exists():
        return {}
    return json.loads(ACCOUNTS_FILE.read_text())


def save_accounts(accounts: dict[str, dict]) -> None:
    _write_private(ACCOUNTS_FILE, json.dumps(accounts, indent=2, sort_keys=True) + "\n")


def get_account(name: str) -> dict | None:
    return load_accounts().get(name)


# ---------------------------------------------------------------- sessions

def session_path(name: str) -> Path:
    return CACHE_DIR / f"{name}.json"


def load_session(name: str) -> dict | None:
    """Return the cached session if it is still valid, else None."""
    p = session_path(name)
    if not p.exists():
        return None
    try:
        data = json.loads(p.read_text())
        exp = parse_ts(data["Expiration"])
    except (ValueError, KeyError):
        return None
    if exp - EXPIRY_MARGIN <= datetime.now(timezone.utc):
        return None
    return data


def save_session(name: str, creds: dict) -> None:
    _write_private(session_path(name), json.dumps(creds) + "\n")


def delete_session(name: str) -> bool:
    p = session_path(name)
    if p.exists():
        p.unlink()
        return True
    return False


def parse_ts(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def fmt_ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def remaining(name: str) -> timedelta | None:
    s = load_session(name)
    if not s:
        return None
    return parse_ts(s["Expiration"]) - datetime.now(timezone.utc)


# ---------------------------------------------------------------- current

def get_current() -> str | None:
    if CURRENT_FILE.exists():
        return CURRENT_FILE.read_text().strip() or None
    return None


def set_current(name: str | None) -> None:
    if name is None:
        CURRENT_FILE.unlink(missing_ok=True)
    else:
        _write_private(CURRENT_FILE, name + "\n")


# ---------------------------------------------------------------- duration

def get_duration() -> int | None:
    """Saved default session length in seconds, or None (unset or unreadable)."""
    try:
        return int(DURATION_FILE.read_text().strip())
    except (OSError, ValueError):
        return None


def set_duration(seconds: int | None) -> None:
    if seconds is None:
        DURATION_FILE.unlink(missing_ok=True)
    else:
        _write_private(DURATION_FILE, f"{seconds}\n")
