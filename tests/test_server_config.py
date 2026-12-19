"""DG-H01: the development server must default to a safe configuration."""
import pathlib

import pytest

from shared.config import ConfigError, get_server_settings

ROOT = pathlib.Path(__file__).resolve().parent.parent


# 12. Debug mode defaults to False -------------------------------------------
def test_debug_defaults_to_false():
    _, _, debug = get_server_settings({})
    assert debug is False


# 13. Server host defaults to 127.0.0.1 --------------------------------------
def test_host_defaults_to_loopback():
    host, port, _ = get_server_settings({})
    assert host == '127.0.0.1'
    assert port == 5000


def test_blank_values_fall_back_to_safe_defaults():
    host, _, debug = get_server_settings({'DEVGUARD_HOST': '  ', 'DEVGUARD_DEBUG': ''})
    assert host == '127.0.0.1'
    assert debug is False


def test_settings_can_be_overridden_for_local_development():
    host, port, debug = get_server_settings({
        'DEVGUARD_HOST': 'localhost', 'DEVGUARD_PORT': '8080', 'DEVGUARD_DEBUG': 'true',
    })
    assert (host, port, debug) == ('localhost', 8080, True)


def test_debug_is_allowed_on_loopback_only():
    for host in ('127.0.0.1', 'localhost', '::1', '127.0.0.5'):
        assert get_server_settings({'DEVGUARD_HOST': host, 'DEVGUARD_DEBUG': '1'})[2] is True


@pytest.mark.parametrize('host', ['0.0.0.0', '192.168.1.20', '::', 'example.com'])
def test_debug_on_non_loopback_host_is_refused(host):
    with pytest.raises(ConfigError):
        get_server_settings({'DEVGUARD_HOST': host, 'DEVGUARD_DEBUG': 'true'})


def test_non_loopback_host_is_allowed_only_when_explicit_and_debug_off():
    host, _, debug = get_server_settings({'DEVGUARD_HOST': '0.0.0.0'})
    assert host == '0.0.0.0' and debug is False


@pytest.mark.parametrize('env', [
    {'DEVGUARD_HOST': 'bad host!'},
    {'DEVGUARD_HOST': 'http://x'},
    {'DEVGUARD_PORT': 'abc'},
    {'DEVGUARD_PORT': '0'},
    {'DEVGUARD_PORT': '70000'},
    {'DEVGUARD_DEBUG': 'maybe'},
])
def test_invalid_settings_are_rejected(env):
    with pytest.raises(ConfigError):
        get_server_settings(env)


def test_no_hardcoded_debug_or_wildcard_host_in_entry_points():
    for name in ('run.py', 'dashboard/app.py'):
        src = (ROOT / name).read_text(encoding='utf-8')
        assert 'debug=True' not in src, name
        assert '0.0.0.0' not in src, name
        assert 'get_server_settings' in src, name
