import runpy

import pytest

from app import config


@pytest.fixture
def load_config(monkeypatch):
    """Run app/config.py again with extra variables, leaving the imported module alone."""
    def load(**env):
        for name, value in env.items():
            monkeypatch.setenv(name, value)
        return runpy.run_path(config.__file__)

    return load


def test_brute_force_limit_does_not_change_auth_retention(load_config):
    settings = load_config(HP_BRUTE_MAX="10")

    assert settings["BRUTE_MAX"] == 10
    assert settings["AUTH_RETENTION_PERIOD"] == 3600


def test_auth_retention_has_its_own_setting(load_config):
    settings = load_config(HP_AUTH_RETENTION="120")

    assert settings["AUTH_RETENTION_PERIOD"] == 120
    assert settings["BRUTE_MAX"] == 7


def test_brute_force_minimum_may_equal_the_maximum(load_config):
    settings = load_config(HP_BRUTE_MIN="5", HP_BRUTE_MAX="5")

    assert (settings["BRUTE_MIN"], settings["BRUTE_MAX"]) == (5, 5)


def test_brute_force_minimum_above_the_maximum_is_rejected(load_config):
    with pytest.raises(ValueError, match="HP_BRUTE_MIN"):
        load_config(HP_BRUTE_MIN="8", HP_BRUTE_MAX="7")


def test_tracked_ip_limit_must_be_positive(load_config):
    with pytest.raises(ValueError, match="HP_MAX_TRACKED_IPS"):
        load_config(HP_MAX_TRACKED_IPS="0")


def test_connection_limit_defaults(load_config):
    settings = load_config()

    assert (settings["MAX_CONNS_PER_IP"], settings["CONN_RATE_MAX"], settings["CONN_RATE_WINDOW"]) == (10, 120, 60)


def test_per_ip_limits_can_be_turned_off(load_config):
    settings = load_config(HP_MAX_CONNS_PER_IP="0", HP_CONN_RATE_MAX="0")

    assert (settings["MAX_CONNS_PER_IP"], settings["CONN_RATE_MAX"]) == (0, 0)


@pytest.mark.parametrize("name, value", [
    ("HP_MAX_CONNS_PER_IP", "-1"),
    ("HP_CONN_RATE_MAX", "-1"),
    ("HP_CONN_RATE_WINDOW", "0"),
])
def test_impossible_connection_limits_are_rejected(load_config, name, value):
    with pytest.raises(ValueError, match=name):
        load_config(**{name: value})


def test_maximum_session_duration_has_a_default_and_must_be_positive(load_config):
    assert load_config()["MAX_SESSION_DURATION"] == 600

    with pytest.raises(ValueError, match="HP_MAX_SESSION_DURATION"):
        load_config(HP_MAX_SESSION_DURATION="0")
