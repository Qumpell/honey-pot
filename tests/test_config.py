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
