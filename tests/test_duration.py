"""--duration parsing."""
import pytest
import typer

from awsm.cli import DEFAULT_DURATION, MAX_DURATION, MIN_DURATION, _parse_duration


def test_default_is_90_minutes():
    assert DEFAULT_DURATION == 90 * 60


def test_limits_match_get_session_token():
    assert (MIN_DURATION, MAX_DURATION) == (900, 129600)


def test_none_passes_through():
    assert _parse_duration(None) is None


@pytest.mark.parametrize("value,seconds", [
    ("8h", 8 * 3600),
    ("90m", 5400),
    ("1h30m", 5400),
    ("1h30m0s", 5400),
    ("3600", 3600),
    ("3600s", 3600),
    ("15m", 900),
    ("36h", 129600),
    ("2H", 7200),
    (" 2h ", 7200),
    ("0h15m", 900),
])
def test_valid(value, seconds):
    assert _parse_duration(value) == seconds


@pytest.mark.parametrize("value", ["14m", "899", "36h1m", "37h", "129601"])
def test_out_of_range(value):
    with pytest.raises(typer.BadParameter, match="between 15m and 36h"):
        _parse_duration(value)


@pytest.mark.parametrize("value", ["", "   ", "abc", "1d", "h", "1.5h", "-1h", "1h 30m", "m30"])
def test_malformed(value):
    with pytest.raises(typer.BadParameter, match="8h, 90m"):
        _parse_duration(value)
