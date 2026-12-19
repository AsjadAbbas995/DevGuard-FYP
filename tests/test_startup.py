"""Start-up behaviour of the supported entry points. Each entry point is
really executed (via runpy); only the blocking server and the background
worker are replaced so their calls and order can be observed."""
import runpy
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
ENV_NAMES = ('DEVGUARD_HOST', 'DEVGUARD_PORT', 'DEVGUARD_DEBUG',
             'DEVGUARD_MAX_REQUEST_BYTES', 'FLASK_DEBUG', 'WEBHOOK_SECRET')


@pytest.fixture
def start(monkeypatch):
    """Returns run(entry, run_name, **env) -> (events, serve_kwargs)."""
    import pipeline.worker as worker
    import werkzeug.serving

    def run(entry, run_name='__main__', **env):
        for name in ENV_NAMES:
            monkeypatch.delenv(name, raising=False)
        for k, v in env.items():
            monkeypatch.setenv(k, v)
        events, served = [], {}
        monkeypatch.setattr(worker, 'start_worker', lambda app: events.append('worker'))

        def fake_run_simple(host, port, app, **options):
            events.append('serve')
            served.update(host=host, port=port, **options)
        monkeypatch.setattr(werkzeug.serving, 'run_simple', fake_run_simple)
        runpy.run_path(str(ROOT / entry), run_name=run_name)
        return events, served
    return run


# ── python run.py ──────────────────────────────────────────────────────────
def test_run_py_defaults_are_safe_and_worker_starts_before_serving(start):
    events, served = start('run.py')
    assert events == ['worker', 'serve']
    assert served['host'] == '127.0.0.1'
    assert served['port'] == 5000
    assert served['use_debugger'] is False
    assert served['use_reloader'] is False


def test_run_py_honours_explicit_loopback_debug(start):
    _, served = start('run.py', DEVGUARD_DEBUG='true', DEVGUARD_HOST='127.0.0.1',
                      DEVGUARD_PORT='8123')
    assert served['use_debugger'] is True
    assert served['port'] == 8123


@pytest.mark.parametrize('env', [
    {'DEVGUARD_DEBUG': 'true', 'DEVGUARD_HOST': '0.0.0.0'},     # debugger on the network
    {'DEVGUARD_PORT': 'abc'},
    {'DEVGUARD_HOST': 'bad host!'},
    {'DEVGUARD_DEBUG': 'maybe'},
    {'DEVGUARD_MAX_REQUEST_BYTES': '5'},
])
def test_run_py_bad_config_exits_before_worker_or_server_start(start, capsys, env):
    with pytest.raises(SystemExit) as exc:
        start('run.py', **env)
    assert exc.value.code == 1
    assert 'Configuration error' in capsys.readouterr().out


def test_run_py_bad_config_never_starts_the_worker(monkeypatch, capsys):
    import pipeline.worker as worker
    import werkzeug.serving
    started = []
    monkeypatch.setattr(worker, 'start_worker', lambda app: started.append(1))
    monkeypatch.setattr(werkzeug.serving, 'run_simple', lambda *a, **k: started.append(2))
    for name in ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv('DEVGUARD_DEBUG', 'true')
    monkeypatch.setenv('DEVGUARD_HOST', '0.0.0.0')
    with pytest.raises(SystemExit):
        runpy.run_path(str(ROOT / 'run.py'), run_name='__main__')
    assert started == []


def test_flask_debug_env_cannot_enable_the_debugger_via_run_py(start):
    _, served = start('run.py', FLASK_DEBUG='1', DEVGUARD_HOST='0.0.0.0')
    assert served['use_debugger'] is False
    assert served['host'] == '0.0.0.0'


def test_run_py_imported_by_wsgi_server_starts_no_worker_until_first_request(monkeypatch):
    """Import never starts the worker (a preloading master must not have one);
    the first request served by the process does."""
    import pipeline.worker as worker
    started = []
    monkeypatch.setattr(worker, 'start_worker', lambda app, **kwargs: started.append(1))
    for name in ENV_NAMES:
        monkeypatch.delenv(name, raising=False)

    module = runpy.run_path(str(ROOT / 'run.py'), run_name='run')
    assert started == []                                   # import: nothing
    # start_worker is stubbed here, so no worker really exists and
    # /webhook/status would report 503 ("not_started"). An ordinary page is
    # the right request for "the first request starts the worker".
    assert module['app'].test_client().get('/login').status_code == 200
    assert started == [1]                                  # first request: worker


def test_run_py_exposes_wsgi_app_with_webhook_routes(start):
    module = runpy.run_path(str(ROOT / 'run.py'), run_name='run_for_routes')
    rules = {r.rule for r in module['app'].url_map.iter_rules()}
    assert {'/webhook', '/webhook/blocked-push', '/webhook/status'} <= rules


# ── python dashboard/app.py ────────────────────────────────────────────────
def test_dashboard_app_defaults_are_safe(start):
    events, served = start('dashboard/app.py')
    assert events == ['serve']
    assert served['host'] == '127.0.0.1'
    assert served['use_debugger'] is False


def test_flask_debug_env_cannot_enable_the_debugger_via_dashboard_app(start):
    _, served = start('dashboard/app.py', FLASK_DEBUG='1', DEVGUARD_HOST='0.0.0.0')
    assert served['use_debugger'] is False


def test_dashboard_app_refuses_debug_on_non_loopback_host(start, capsys):
    with pytest.raises(SystemExit) as exc:
        start('dashboard/app.py', DEVGUARD_DEBUG='true', DEVGUARD_HOST='0.0.0.0')
    assert exc.value.code == 1
    assert 'Configuration error' in capsys.readouterr().out
