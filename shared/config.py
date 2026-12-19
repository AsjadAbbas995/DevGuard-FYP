"""
Server settings for running the Flask development server.

Defaults are deliberately safe:
    host  = 127.0.0.1   (this machine only)
    port  = 5000
    debug = False

Override with environment variables (or the .env file):
    DEVGUARD_HOST   address to bind to
    DEVGUARD_PORT   port number (1-65535)
    DEVGUARD_DEBUG  true / false  (also accepts 1/0, yes/no, on/off)
    DEVGUARD_MAX_REQUEST_BYTES  webhook request size limit (default 25 MiB)

The Werkzeug debugger allows code execution from the browser, so debug
mode is refused on any address other than a loopback address.

Supported start-up paths:
    python run.py                 full application (dashboard + webhook + worker)
    python -m dashboard.app       dashboard only (no webhook, no worker)
    gunicorn / waitress  run:app  production (see README)
All of them validate these settings; `run.py` also validates them when it is
imported by a WSGI server, and refuses to load if any value is invalid.
`python run.py` and `python -m dashboard.app` pass `debug` explicitly, so
FLASK_DEBUG cannot switch the debugger on.
NOT supported: `python dashboard/app.py` (fails to import `shared`),
`dashboard.app:app` (no such object) and `flask run`. The Flask CLI reads
--debug / --host / FLASK_DEBUG itself and never calls this module, so
DevGuard cannot stop an operator who runs `flask run --debug --host 0.0.0.0`
from exposing the debugger.

Shared / production deployment
------------------------------
Use a production WSGI server (gunicorn on Linux, waitress on Windows) behind
an HTTPS reverse proxy with `run:app`, and keep DEVGUARD_DEBUG off. Each
serving process runs its own scan worker and its own in-memory queue; see
the README for what that means with more than one process.
"""
import ipaddress
import re

DEFAULT_HOST = '127.0.0.1'
DEFAULT_PORT = 5000

# GitHub documents that webhook payloads are capped at 25 MB (larger events
# are not delivered at all). 25 MiB is slightly above that, so every payload
# GitHub can actually send fits. Override with DEVGUARD_MAX_REQUEST_BYTES.
DEFAULT_MAX_REQUEST_BYTES = 25 * 1024 * 1024
MIN_MAX_REQUEST_BYTES = 1024
MAX_MAX_REQUEST_BYTES = 100 * 1024 * 1024

_TRUE = {'1', 'true', 'yes', 'on'}
_FALSE = {'0', 'false', 'no', 'off', ''}
_HOSTNAME_RE = re.compile(
    r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
    r'(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*'
)


class ConfigError(ValueError):
    """Raised when a server setting is invalid or unsafe."""


def _parse_bool(value, name):
    v = str(value).strip().lower()
    if v in _TRUE:
        return True
    if v in _FALSE:
        return False
    raise ConfigError(f'{name} must be true or false, got {value!r}')


def _parse_host(value):
    host = str(value).strip()
    if not host:
        return DEFAULT_HOST
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    if host.lower() == 'localhost' or _HOSTNAME_RE.fullmatch(host):
        return host
    raise ConfigError(f'DEVGUARD_HOST is not a valid address: {host!r}')


def _parse_port(value):
    try:
        port = int(str(value).strip())
    except ValueError:
        raise ConfigError(f'DEVGUARD_PORT must be a number, got {value!r}')
    if not 1 <= port <= 65535:
        raise ConfigError('DEVGUARD_PORT must be between 1 and 65535')
    return port


def get_max_request_bytes(env=None):
    """
    Maximum size, in bytes, of a request body accepted by the webhook
    routes. Default 25 MiB; override with DEVGUARD_MAX_REQUEST_BYTES
    (allowed range 1 KiB - 100 MiB). Raises ConfigError for bad values.
    """
    if env is None:
        import os
        env = os.environ
    raw = str(env.get('DEVGUARD_MAX_REQUEST_BYTES', '')).strip()
    if not raw:
        return DEFAULT_MAX_REQUEST_BYTES
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(
            f'DEVGUARD_MAX_REQUEST_BYTES must be a whole number, got {raw!r}')
    if not MIN_MAX_REQUEST_BYTES <= value <= MAX_MAX_REQUEST_BYTES:
        raise ConfigError(
            'DEVGUARD_MAX_REQUEST_BYTES must be between '
            f'{MIN_MAX_REQUEST_BYTES} and {MAX_MAX_REQUEST_BYTES}')
    return value


REQUIRED_ENV = ('DATABASE_URL', 'SECRET_KEY')


def validate_required_environment(env=None):
    """
    DATABASE_URL and SECRET_KEY must be set (not blank). Without them the
    application either crashes with an obscure database error or starts
    and then fails on login, so refuse to start with a clear message.
    DevGuard does not check that the database is reachable at start-up, and
    does not judge how strong SECRET_KEY is.
    """
    if env is None:
        import os
        env = os.environ
    missing = [name for name in REQUIRED_ENV if not str(env.get(name, '')).strip()]
    if missing:
        raise ConfigError(
            'Required setting(s) missing or blank: ' + ', '.join(missing)
            + '. Set them in the environment or in the .env file.')


def is_loopback(host):
    """True for localhost and loopback IP addresses (127.x.x.x, ::1)."""
    if host.lower() == 'localhost':
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def get_server_settings(env=None):
    """
    Return (host, port, debug) from the given mapping (default os.environ).
    Raises ConfigError for invalid values, or for debug mode on a
    non-loopback host.
    """
    if env is None:
        import os
        env = os.environ

    host = _parse_host(env.get('DEVGUARD_HOST', DEFAULT_HOST))
    port = _parse_port(env.get('DEVGUARD_PORT', DEFAULT_PORT))
    debug = _parse_bool(env.get('DEVGUARD_DEBUG', 'false'), 'DEVGUARD_DEBUG')

    if debug and not is_loopback(host):
        raise ConfigError(
            'Refusing to start: DEVGUARD_DEBUG=true with a non-loopback '
            f'DEVGUARD_HOST ({host}) would expose the interactive debugger '
            'to the network. Turn debug off or bind to 127.0.0.1.'
        )
    return host, port, debug
