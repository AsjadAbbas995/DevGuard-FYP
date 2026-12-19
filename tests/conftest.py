"""
Shared test setup.

No test touches the network, a real PostgreSQL database or a real
repository clone. The Flask app is built against an in-memory SQLite
database only where a template has to be rendered.

Patch 22c: the SQLite URL is assigned unconditionally before any app or
model import, dotenv is disabled and patched out, every app and destructive
database call is guarded, and even an exported non-SQLite URL is replaced in
explicit subprocess environments.
"""
import functools
import hashlib
import hmac
import json
import os
import socket
import subprocess

import pytest

# Must be set BEFORE dashboard.app is imported anywhere. `setdefault` was not
# enough: an exported DATABASE_URL, or a .env loaded earlier, won.
os.environ['DATABASE_URL'] = 'sqlite://'
os.environ['SECRET_KEY'] = 'test-secret-key-not-used-in-production'
os.environ['PYTHON_DOTENV_DISABLED'] = '1'

DUMMY_DB_HOST = '127.0.0.1'
DUMMY_DB_PORT = 9
DUMMY_DB_ATTEMPTS = []


class DummyDBSocketAttempt(BaseException):
    """BaseException so application-level `except Exception` cannot swallow it."""


def _disabled_load_dotenv(*args, **kwargs):
    """Patch target for dotenv.load_dotenv: tests never read a .env file."""
    return {}


def _dummy_address(address):
    if isinstance(address, (tuple, list)) and len(address) >= 2:
        return address[0], address[1]
    return None, None


def _refuse_dummy_socket(address):
    host, port = _dummy_address(address)
    if host == DUMMY_DB_HOST and port == DUMMY_DB_PORT:
        DUMMY_DB_ATTEMPTS.append((host, port))
        raise DummyDBSocketAttempt(
            'TEST DATABASE SAFETY: test tried to connect to dummy database '
            '127.0.0.1:9')


def _engine_drivers():
    """Return (bind, driver) for every engine Flask-SQLAlchemy has bound."""
    from shared.models import db
    drivers = []
    for bind, engine in getattr(db, 'engines', {}).items():
        drivers.append((bind, engine.url.drivername))
    if not drivers:
        try:
            drivers.append(('default', db.engine.url.drivername))
        except Exception:
            pass
    return drivers


def _require_sqlite(context):
    drivers = _engine_drivers()
    bad = [(bind, driver) for bind, driver in drivers if driver != 'sqlite']
    if bad:
        detail = ', '.join('%s=%s' % item for item in bad)
        pytest.exit(
            'TEST DATABASE SAFETY: %s refused; non-SQLite engine(s): %s'
            % (context, detail), returncode=2)


def _guarded_init_app(original):
    # `original` is already bound to the db instance. Assigning this wrapper
    # to the instance means it receives `app` directly, not `self, app`.
    @functools.wraps(original)
    def init_app(app, *args, **kwargs):
        uri = app.config.get('SQLALCHEMY_DATABASE_URI') or ''
        if uri and not uri.startswith('sqlite:'):
            pytest.exit(
                'TEST DATABASE SAFETY: db.init_app refused non-SQLite URI '
                '(driver would be %s)' % uri.split(':', 1)[0], returncode=2)
        result = original(app, *args, **kwargs)
        with app.app_context():
            _require_sqlite('db.init_app()')
        return result
    init_app._dg_guarded = True
    return init_app


def _guarded_create_app(original):
    @functools.wraps(original)
    def create_app(*args, **kwargs):
        app = original(*args, **kwargs)
        with app.app_context():
            _require_sqlite('create_app()')
        return app
    create_app._dg_guarded = True
    return create_app


def _guarded_destructive(original, label):
    @functools.wraps(original)
    def guarded(*args, **kwargs):
        _require_sqlite(label)
        return original(*args, **kwargs)
    guarded._dg_guarded = True
    return guarded


@pytest.hookimpl(tryfirst=True)
def pytest_configure(config):
    """Install the dotenv, socket, app and destructive-call guards."""
    import dotenv
    from shared.models import db

    if not getattr(dotenv.load_dotenv, '_dg_noop', False):
        _disabled_load_dotenv._dg_noop = True
        dotenv.load_dotenv = _disabled_load_dotenv

    if not getattr(socket.socket.connect, '_dg_guarded', False):
        original_connect = socket.socket.connect

        @functools.wraps(original_connect)
        def guarded_connect(sock, address, *args, **kwargs):
            _refuse_dummy_socket(address)
            return original_connect(sock, address, *args, **kwargs)

        guarded_connect._dg_guarded = True
        socket.socket.connect = guarded_connect

    if not getattr(socket.create_connection, '_dg_guarded', False):
        original_create_connection = socket.create_connection

        @functools.wraps(original_create_connection)
        def guarded_create_connection(address, *args, **kwargs):
            _refuse_dummy_socket(address)
            return original_create_connection(address, *args, **kwargs)

        guarded_create_connection._dg_guarded = True
        socket.create_connection = guarded_create_connection

    if not getattr(db.init_app, '_dg_guarded', False):
        db.init_app = _guarded_init_app(db.init_app)

    for name in ('drop_all', 'create_all'):
        original = getattr(db, name)
        if not getattr(original, '_dg_guarded', False):
            setattr(db, name, _guarded_destructive(original, 'db.%s()' % name))

    for name in ('drop_all', 'create_all'):
        original = getattr(db.metadata, name)
        if not getattr(original, '_dg_guarded', False):
            setattr(db.metadata, name,
                    _guarded_destructive(original, 'db.metadata.%s()' % name))

    from dashboard import app as app_module
    if not getattr(app_module.create_app, '_dg_guarded', False):
        app_module.create_app = _guarded_create_app(app_module.create_app)

    if getattr(subprocess.run, '_dg_dotenv_disabled', False):
        return

    original_run = subprocess.run
    original_popen = subprocess.Popen

    def with_dotenv_disabled(original):
        @functools.wraps(original)
        def wrapper(*args, **kwargs):
            env = kwargs.get('env')
            if env is not None:
                env = dict(env)
                env.setdefault('PYTHON_DOTENV_DISABLED', '1')
                url = env.get('DATABASE_URL')
                if url and not url.startswith('sqlite:'):
                    env['DATABASE_URL'] = 'sqlite://'
                kwargs['env'] = env
            return original(*args, **kwargs)
        return wrapper

    run_wrapper = with_dotenv_disabled(original_run)
    popen_wrapper = with_dotenv_disabled(original_popen)
    run_wrapper._dg_dotenv_disabled = True
    popen_wrapper._dg_dotenv_disabled = True
    subprocess.run = run_wrapper
    subprocess.Popen = popen_wrapper


def pytest_sessionstart(session):
    """Fail the whole run before collection if the base URL is not SQLite."""
    url = os.environ.get('DATABASE_URL')
    if url != 'sqlite://':
        pytest.exit(
            'TEST DATABASE SAFETY: session start refused DATABASE_URL=%r; '
            'tests only use sqlite://' % url, returncode=2)
    from dashboard import app as app_module
    if not getattr(app_module.create_app, '_dg_guarded', False):
        pytest.exit('TEST DATABASE SAFETY: create_app guard is missing',
                    returncode=2)


def pytest_sessionfinish(session, exitstatus):
    print('\nDUMMY_DB_SOCKET_ATTEMPTS=%d' % len(DUMMY_DB_ATTEMPTS))


TEST_SECRET = 'unit-test-webhook-secret'

VALID_SHA = 'a' * 40


def sign(body: bytes, secret: str = TEST_SECRET) -> str:
    """Build a GitHub-style X-Hub-Signature-256 header value."""
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return f'sha256={digest}'


def push_payload(**overrides):
    """A minimal, valid GitHub push payload."""
    payload = {
        'ref': 'refs/heads/main',
        'after': VALID_SHA,
        'repository': {
            'name': 'my-project',
            'clone_url': 'https://github.com/octocat/my-project.git',
        },
        'pusher': {'name': 'octocat'},
    }
    payload.update(overrides)
    return payload


@pytest.fixture
def webhook_env(monkeypatch):
    """Configure a webhook secret for the test."""
    monkeypatch.setenv('WEBHOOK_SECRET', TEST_SECRET)
    return TEST_SECRET


@pytest.fixture
def queued(monkeypatch):
    """
    Minimal Flask app with only the webhook blueprint. Database access and
    the real job queue are replaced with mocks. Returns (client, jobs) where
    `jobs` collects every job that would have been queued.
    """
    from flask import Flask
    import pipeline.orchestrator as orch

    jobs = []

    def fake_add_job(**kwargs):
        jobs.append(kwargs)
        return kwargs

    import pipeline.worker as worker
    monkeypatch.setattr(worker, 'worker_is_running', lambda: True)
    monkeypatch.setattr(orch, 'add_job', fake_add_job)
    monkeypatch.setattr(orch, 'get_repo_config',
                        lambda name, url, **kwargs: {'run_semgrep': True})
    monkeypatch.setattr(orch, 'queue_size', lambda: len(jobs))

    app = Flask(__name__)
    app.register_blueprint(orch.pipeline_bp)
    return app.test_client(), jobs


def post_push(client, payload, secret=TEST_SECRET, event='push', headers=None):
    """POST a signed push event to /webhook."""
    body = json.dumps(payload).encode()
    hdrs = {'Content-Type': 'application/json', 'X-GitHub-Event': event}
    if secret is not None:
        hdrs['X-Hub-Signature-256'] = sign(body, secret)
    if headers:
        hdrs.update(headers)
    return client.post('/webhook', data=body, headers=hdrs)
