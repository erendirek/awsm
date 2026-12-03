"""store.py: accounts, session cache, current account, file permissions."""
import json
from datetime import datetime, timedelta, timezone

import pytest

from awsm import store
from conftest import account, mode, session


# ---------------------------------------------------------------- accounts

def test_no_accounts_file_means_empty(env):
    assert store.load_accounts() == {}
    assert store.get_account("x") is None


def test_accounts_roundtrip(env):
    store.save_accounts({"b": account(), "a": account("222222222222")})
    assert store.load_accounts() == {"b": account(), "a": account("222222222222")}
    assert store.get_account("a")["account_id"] == "222222222222"


def test_accounts_file_is_private(env):
    store.save_accounts({"a": account()})
    assert mode(store.ACCOUNTS_FILE) == 0o600
    assert mode(store.CONFIG_DIR) == 0o700


def test_accounts_file_has_no_secrets(env):
    store.save_accounts({"a": account()})
    text = store.ACCOUNTS_FILE.read_text()
    assert "secret" not in text.lower()


def test_save_is_atomic_no_tmp_left(env):
    store.save_accounts({"a": account()})
    assert [p.name for p in store.CONFIG_DIR.iterdir()] == ["accounts.json"]


# ---------------------------------------------------------------- sessions

def test_session_roundtrip_and_private(env):
    s = session()
    store.save_session("a", s)
    assert store.load_session("a") == s
    assert mode(store.session_path("a")) == 0o600
    assert mode(store.CACHE_DIR) == 0o700


def test_missing_session(env):
    assert store.load_session("a") is None
    assert store.remaining("a") is None


def test_expired_session_is_none(env):
    store.save_session("a", session(hours=-1))
    assert store.load_session("a") is None


def test_session_inside_expiry_margin_counts_as_expired(env):
    store.save_session("a", session(hours=1 / 60))  # 1 minute left < 2 minute margin
    assert store.load_session("a") is None


def test_session_just_outside_margin_is_valid(env):
    store.save_session("a", session(hours=5 / 60))
    assert store.load_session("a") is not None


@pytest.mark.parametrize("content", ["not json", "{}", '{"Expiration": "garbage"}'])
def test_corrupt_session_is_none(env, content):
    store.CACHE_DIR.mkdir(parents=True)
    store.session_path("a").write_text(content)
    assert store.load_session("a") is None


def test_remaining(env):
    store.save_session("a", session(hours=2))
    left = store.remaining("a")
    assert timedelta(hours=1, minutes=58) < left <= timedelta(hours=2)


def test_delete_session(env):
    store.save_session("a", session())
    assert store.delete_session("a") is True
    assert store.delete_session("a") is False
    assert not store.session_path("a").exists()


# ---------------------------------------------------------------- timestamps

def test_fmt_ts_is_utc_zulu():
    dt = datetime(2026, 1, 2, 5, 4, 3, tzinfo=timezone(timedelta(hours=3)))
    assert store.fmt_ts(dt) == "2026-01-02T02:04:03Z"


@pytest.mark.parametrize("s", ["2026-01-02T02:04:03Z", "2026-01-02T02:04:03+00:00"])
def test_parse_ts_accepts_both_forms(s):
    assert store.parse_ts(s) == datetime(2026, 1, 2, 2, 4, 3, tzinfo=timezone.utc)


# ---------------------------------------------------------------- current

def test_current_roundtrip(env):
    assert store.get_current() is None
    store.set_current("a")
    assert store.get_current() == "a"
    assert mode(store.CURRENT_FILE) == 0o600
    store.set_current(None)
    assert store.get_current() is None
    store.set_current(None)  # idempotent


def test_empty_current_file_is_none(env):
    store.CONFIG_DIR.mkdir(parents=True)
    store.CURRENT_FILE.write_text("\n")
    assert store.get_current() is None


# ---------------------------------------------------------------- names

@pytest.mark.parametrize("name", ["acme-prod", "a.b_c-1", "PROD"])
def test_valid_names(name):
    assert store.NAME_RE.match(name)


@pytest.mark.parametrize("name", ["", "a b", "a/b", "a;rm", "a]", "ä"])
def test_invalid_names(name):
    assert not store.NAME_RE.match(name)


# ---------------------------------------------------------------- XDG

def test_xdg_paths_follow_env(monkeypatch, tmp_path):
    import importlib

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "c"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "k"))
    fresh = importlib.reload(store)
    try:
        assert fresh.CONFIG_DIR == tmp_path / "c" / "awsm"
        assert fresh.CACHE_DIR == tmp_path / "k" / "awsm"
    finally:
        importlib.reload(store)


def test_xdg_fallback_to_home(monkeypatch, tmp_path):
    import importlib

    monkeypatch.delenv("XDG_CONFIG_HOME")
    monkeypatch.delenv("XDG_CACHE_HOME")
    monkeypatch.setenv("HOME", str(tmp_path))
    fresh = importlib.reload(store)
    try:
        assert fresh.CONFIG_DIR == tmp_path / ".config" / "awsm"
        assert fresh.CACHE_DIR == tmp_path / ".cache" / "awsm"
    finally:
        importlib.reload(store)
