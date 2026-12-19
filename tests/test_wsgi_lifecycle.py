"""
Start-up and worker lifecycle, tested in REAL subprocesses.

These tests start fresh Python interpreters (and, where installed, real
gunicorn / waitress servers) with a clean environment and without pytest's
modified sys.path, because import order, environment variables, forking and
command-line behaviour are exactly what is being checked.

No test sends a scan job, so no repository is cloned and nothing is written
inside the project.
"""
import concurrent.futures
import contextlib
import json
import os
import re
import shlex
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
LAUNCH_RE = re.compile(r'Worker thread launched successfully \(pid (\d+)\)')
IS_WINDOWS = sys.platform == 'win32'


def clean_env(**extra):
    """A minimal environment: nothing from the developer's shell leaks in."""
    env = {
        'PATH': os.environ.get('PATH', ''),
        'DATABASE_URL': 'sqlite://',
        'SECRET_KEY': 'test-secret-key-not-used-in-production',
        'PYTHONDONTWRITEBYTECODE': '1',
    }
    for key in ('SYSTEMROOT', 'TEMP', 'TMP', 'HOME', 'USERPROFILE', 'PYTHONPATH'):
        if key in os.environ:
            env[key] = os.environ[key]
    for key, value in extra.items():
        if value is None:
            env.pop(key, None)
        else:
            env[key] = value
    return env


def run_python(*args, timeout=60, **env):
    """Run `python -B <args>` in the project directory (like `--chdir`)."""
    return subprocess.run(
        [sys.executable, '-B', *args], cwd=ROOT, env=clean_env(**env),
        capture_output=True, text=True, timeout=timeout)


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def tcp_ready(port):
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=0.3):
            return True
    except OSError:
        return False


def http_get(port, path='/webhook/status'):
    with urllib.request.urlopen(f'http://127.0.0.1:{port}{path}', timeout=5) as r:
        return r.status


@contextlib.contextmanager
def serve(args, port, tmp_path, ready='tcp', **env):
    """Start a server subprocess; yield (process, read_log). Always stops it."""
    log_path = tmp_path / 'server.log'
    with open(log_path, 'wb') as log:
        proc = subprocess.Popen([sys.executable, '-B', *args], cwd=ROOT,
                                env=clean_env(**env), stdout=log, stderr=log)
    read_log = lambda: log_path.read_text(errors='replace')
    try:
        deadline = time.time() + 25
        while time.time() < deadline:
            if proc.poll() is not None:
                pytest.fail(f'server exited early ({proc.returncode}):\n{read_log()}')
            ok = tcp_ready(port) if ready == 'tcp' else _http_ok(port)
            if ok:
                break
            time.sleep(0.1)
        else:
            pytest.fail(f'server did not become ready:\n{read_log()}')
        yield proc, read_log
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(5)


def _http_ok(port):
    try:
        return http_get(port) == 200
    except OSError:
        return False


def launches(text):
    return [int(p) for p in LAUNCH_RE.findall(text)]


# ═══ WSGI import (real subprocess, `import run` like a WSGI server does) ═══
IMPORT_PROBE = """
import json, threading
import run
print(json.dumps({
    'workers': [t.name for t in threading.enumerate()].count('DevGuardWorker'),
    'debug': run.app.debug,
}))
"""


def test_wsgi_import_with_valid_config_loads_without_starting_a_worker():
    r = run_python('-c', IMPORT_PROBE)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout.strip().splitlines()[-1]) == {'workers': 0, 'debug': False}
    assert 'Worker thread launched' not in r.stderr


INVALID_CONFIGS = [
    ({'DEVGUARD_PORT': 'abc'}, 'DEVGUARD_PORT'),
    ({'DEVGUARD_PORT': '0'}, 'DEVGUARD_PORT'),
    ({'DEVGUARD_PORT': '70000'}, 'DEVGUARD_PORT'),
    ({'DEVGUARD_PORT': ''}, 'DEVGUARD_PORT'),
    ({'DEVGUARD_MAX_REQUEST_BYTES': 'abc'}, 'DEVGUARD_MAX_REQUEST_BYTES'),
    ({'DEVGUARD_MAX_REQUEST_BYTES': '5'}, 'DEVGUARD_MAX_REQUEST_BYTES'),
    ({'DEVGUARD_MAX_REQUEST_BYTES': '999999999999'}, 'DEVGUARD_MAX_REQUEST_BYTES'),
    ({'DEVGUARD_DEBUG': 'maybe'}, 'DEVGUARD_DEBUG'),
    ({'DEVGUARD_HOST': 'bad host!'}, 'DEVGUARD_HOST'),
    ({'DEVGUARD_DEBUG': 'true', 'DEVGUARD_HOST': '0.0.0.0'}, 'DEVGUARD_DEBUG'),
    ({'SECRET_KEY': None}, 'SECRET_KEY'),
    ({'SECRET_KEY': '   '}, 'SECRET_KEY'),
    ({'DATABASE_URL': None}, 'DATABASE_URL'),
    ({'DATABASE_URL': ''}, 'DATABASE_URL'),
]

@pytest.mark.parametrize('env, variable', INVALID_CONFIGS)
def test_wsgi_import_with_invalid_or_unsafe_config_is_refused(env, variable):
    r = run_python('-c', IMPORT_PROBE, **env)
    assert r.returncode != 0
    assert 'ConfigError' in r.stderr and variable in r.stderr
    assert r.stdout.strip() == ''                       # the probe never ran
    assert 'Worker thread launched' not in r.stderr     # and no worker started


# `python run.py` and `python -m dashboard.app` print the problem and exit 1.
SCRIPT_PATHS = {'run.py': ['run.py'], 'dashboard': ['-m', 'dashboard.app']}

SCRIPT_CASES = [(path, env, variable)
                for path in SCRIPT_PATHS
                for env, variable in INVALID_CONFIGS]


@pytest.mark.parametrize('path, env, variable', SCRIPT_CASES)
def test_invalid_config_is_refused_by_every_script_start_path(path, env, variable):
    r = run_python(*SCRIPT_PATHS[path], timeout=30, **env)
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert 'Configuration error' in r.stdout and variable in r.stdout
    assert 'Worker thread launched' not in r.stdout + r.stderr


def test_wsgi_import_refusal_still_happens_with_a_webhook_secret_set():
    r = run_python('-c', IMPORT_PROBE, DEVGUARD_PORT='abc', WEBHOOK_SECRET='x')
    assert r.returncode != 0 and 'ConfigError' in r.stderr


def test_flask_debug_env_does_not_enable_debug_in_wsgi_import():
    r = run_python('-c', IMPORT_PROBE, FLASK_DEBUG='1')
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout.strip().splitlines()[-1])['debug'] is False


def test_flask_debug_env_is_what_turned_debug_on_before_the_fix():
    """Control: plain create_app() really does honour FLASK_DEBUG, so the
    False above is the result of run.py's explicit switch-off."""
    r = run_python('-c', 'from dashboard.app import create_app; '
                         'print(create_app().debug)', FLASK_DEBUG='1')
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == 'True'


def test_devguard_debug_does_not_enable_debug_in_wsgi_import():
    r = run_python('-c', IMPORT_PROBE, DEVGUARD_DEBUG='true')   # loopback host
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout.strip().splitlines()[-1])['debug'] is False


# ═══ Missing webhook secret ═══
REQUEST_PROBE = """
import json
import run
c = run.app.test_client()
print(json.dumps({
    'login': c.get('/login').status_code,
    'webhook': c.post('/webhook', data=b'{}',
                      headers={'Content-Type': 'application/json'}).status_code,
}))
"""


def test_missing_webhook_secret_warns_but_dashboard_loads_and_webhook_fails_closed():
    r = run_python('-c', REQUEST_PROBE)
    assert r.returncode == 0, r.stderr
    assert 'WEBHOOK_SECRET is not set' in r.stderr
    result = json.loads(r.stdout.strip().splitlines()[-1])
    assert result['login'] in (200, 302)          # dashboard works
    assert result['webhook'] == 503               # webhook fails closed


def test_no_secret_warning_when_the_secret_is_set():
    r = run_python('-c', REQUEST_PROBE, WEBHOOK_SECRET='some-secret')
    assert r.returncode == 0, r.stderr
    assert 'WEBHOOK_SECRET is not set' not in r.stderr
    assert 'some-secret' not in r.stderr


def test_blank_secret_counts_as_missing():
    r = run_python('-c', REQUEST_PROBE, WEBHOOK_SECRET='   ')
    assert 'WEBHOOK_SECRET is not set' in r.stderr


# ═══ Worker lifecycle inside one process ═══
FIRST_REQUEST_PROBE = """
import json, threading
import run
import pipeline.worker as w
def workers():
    return [t for t in threading.enumerate() if t.name == 'DevGuardWorker']
before = len(workers())
c = run.app.test_client()
c.get('/webhook/status')
after_first = [t.ident for t in workers()]
for _ in range(5):
    c.get('/webhook/status')
a = w.start_worker(run.app); b = w.start_worker(run.app)
print(json.dumps({
    'before': before,
    'after_first': len(after_first),
    'after_many': [t.ident for t in workers()] == after_first,
    'same_thread_returned': a is b and a.ident == after_first[0],
    'count_now': len(workers()),
}))
"""


def test_worker_starts_on_first_request_and_never_twice_in_one_process():
    r = run_python('-c', FIRST_REQUEST_PROBE)
    assert r.returncode == 0, r.stderr
    result = json.loads(r.stdout.strip().splitlines()[-1])
    assert result == {'before': 0, 'after_first': 1, 'after_many': True,
                      'same_thread_returned': True, 'count_now': 1}
    assert len(launches(r.stderr)) == 1


@pytest.fixture
def isolated_worker(monkeypatch):
    """Real start_worker with a worker_loop that just waits to be stopped."""
    import pipeline.worker as worker
    stop = threading.Event()
    monkeypatch.setattr(worker, 'worker_loop', lambda app: stop.wait())
    monkeypatch.setattr(worker, '_worker_thread', None)
    monkeypatch.setattr(worker, '_worker_pid', None)
    yield worker, stop
    stop.set()


def test_repeated_start_returns_the_same_running_thread(isolated_worker):
    worker, stop = isolated_worker
    first = worker.start_worker(object())
    assert all(worker.start_worker(object()) is first for _ in range(10))
    assert worker.worker_is_running()
    assert sum(t.name == 'DevGuardWorker' and t.is_alive()
               for t in threading.enumerate()) == 1


def test_concurrent_first_requests_start_exactly_one_worker(isolated_worker):
    worker, stop = isolated_worker
    with concurrent.futures.ThreadPoolExecutor(16) as pool:
        threads = list(pool.map(lambda _: worker.start_worker(object()), range(64)))
    assert len({id(t) for t in threads}) == 1
    assert sum(t.name == 'DevGuardWorker' and t.is_alive()
               for t in threading.enumerate()) == 1


def test_a_dead_worker_is_replaced_not_duplicated(isolated_worker):
    worker, stop = isolated_worker
    first = worker.start_worker(object())
    stop.set()
    first.join(5)
    assert not first.is_alive() and not worker.worker_is_running()
    stop.clear()
    second = worker.start_worker(object())
    assert second is not first and second.is_alive()


FORK_PROBE = """
import os, sys, json, threading
import run
import pipeline.worker as w
parent_thread = w.start_worker(run.app)          # worker exists before fork
r, wfd = os.pipe()
pid = os.fork()
if pid == 0:                                      # child: threads do not survive fork
    os.close(r)
    mine = [t for t in threading.enumerate() if t.name == 'DevGuardWorker']
    inherited_alive = len(mine)
    running_in_child = w.worker_is_running()
    t = w.start_worker(run.app)
    after = len([x for x in threading.enumerate() if x.name == 'DevGuardWorker'])
    os.write(wfd, json.dumps({'inherited_alive': inherited_alive,
                              'running_before_start': running_in_child,
                              'after': after,
                              'new_thread': t is not parent_thread}).encode())
    os._exit(0)
os.close(wfd)
os.waitpid(pid, 0)
print(os.read(r, 1000).decode())
"""


@pytest.mark.skipif(not hasattr(os, 'fork'), reason='needs os.fork')
def test_forked_child_gets_its_own_worker_instead_of_a_dead_inherited_one():
    r = run_python('-c', FORK_PROBE)
    assert r.returncode == 0, r.stderr
    child = json.loads(r.stdout.strip().splitlines()[-1])
    assert child == {'inherited_alive': 0, 'running_before_start': False,
                     'after': 1, 'new_thread': True}
    assert len(set(launches(r.stderr))) == 2          # parent pid and child pid


# ═══ Supported start-up commands, really started ═══
def test_python_run_py_serves_and_starts_exactly_one_worker(tmp_path):
    port = free_port()
    with serve(['run.py'], port, tmp_path, ready='http',
               DEVGUARD_PORT=str(port), WEBHOOK_SECRET='x') as (proc, log):
        for _ in range(5):
            assert http_get(port) == 200
        text = log()
    assert len(launches(text)) == 1
    assert launches(text)[0] == proc.pid
    assert 'WEBHOOK_SECRET is not set' not in text


def test_python_run_py_banner_warns_when_the_webhook_secret_is_missing(tmp_path):
    port = free_port()
    with serve(['run.py'], port, tmp_path, ready='http',
               DEVGUARD_PORT=str(port)) as (proc, log):
        text = log()
    assert 'WARNING:    WEBHOOK_SECRET is not set' in text


def test_python_m_dashboard_app_serves_the_dashboard_without_a_worker(tmp_path):
    port = free_port()
    with serve(['-m', 'dashboard.app'], port, tmp_path, ready='tcp',
               DEVGUARD_PORT=str(port)) as (proc, log):
        assert http_get(port, '/login') == 200
        text = log()
    assert 'Worker thread launched' not in text


# Valid configurations really start, through every script start path.
@pytest.mark.parametrize('path', list(SCRIPT_PATHS))
@pytest.mark.parametrize('env', [
    {},
    {'DEVGUARD_DEBUG': 'true'},                 # loopback + debug: development only
    {'DEVGUARD_HOST': '127.0.0.1', 'DEVGUARD_MAX_REQUEST_BYTES': '2048'},
], ids=['defaults', 'debug-on-loopback', 'explicit-host-and-limit'])
def test_valid_config_starts_through_every_script_start_path(path, env, tmp_path):
    port = free_port()
    with serve(SCRIPT_PATHS[path], port, tmp_path, DEVGUARD_PORT=str(port),
               WEBHOOK_SECRET='x', **env) as (proc, log):
        assert http_get(port, '/login') == 200
        text = log()
    assert ('Worker thread launched' in text) == (path == 'run.py')


def test_dashboard_only_start_path_has_no_webhook(tmp_path):
    port = free_port()
    with serve(SCRIPT_PATHS['dashboard'], port, tmp_path, DEVGUARD_PORT=str(port)):
        with pytest.raises(urllib.error.HTTPError) as exc:
            http_get(port, '/webhook/status')
    assert exc.value.code == 404


def test_python_dashboard_app_py_really_is_unsupported():
    """Keeps the README statement true: this command cannot import `shared`."""
    r = run_python('dashboard/app.py', timeout=30)
    assert r.returncode != 0 and 'No module named' in r.stderr


# ═══ A webhook is never accepted when nothing can process the job ═══
WORKER_PROBE = """
import sys, json, time, hmac, hashlib, threading
if sys.argv[1] == 'no-worker':
    _real_start = threading.Thread.start
    def _start(self):
        if self.name == 'DevGuardWorker':
            raise RuntimeError("can't start new thread")
        return _real_start(self)
    threading.Thread.start = _start
import pipeline.worker as w
processed = []
w.process_job = lambda job, app: processed.append(job['repo_name'])   # no clone
import run
from shared.models import db
with run.app.app_context():
    db.create_all()
body = json.dumps({'ref': 'refs/heads/main', 'after': 'a' * 40, 'repository': {
    'name': 'hello', 'clone_url': 'https://github.com/octocat/hello.git'}}).encode()
sig = 'sha256=' + hmac.new(b'probe-secret', body, hashlib.sha256).hexdigest()
c = run.app.test_client()
r = c.post('/webhook', data=body, headers={'Content-Type': 'application/json',
           'X-GitHub-Event': 'push', 'X-Hub-Signature-256': sig})
time.sleep(1)
print(json.dumps({'status': r.status_code, 'body': r.get_json(), 'processed': processed,
                  'login': c.get('/login').status_code,
                  'queue': c.get('/webhook/status').get_json()['queue_size']}))
"""


def test_real_process_with_a_working_worker_accepts_and_processes_the_push():
    r = run_python('-c', WORKER_PROBE, 'ok', WEBHOOK_SECRET='probe-secret')
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out['status'] == 200 and out['processed'] == ['hello'] and out['queue'] == 0


def test_real_process_that_cannot_start_a_worker_refuses_the_push_and_keeps_the_dashboard():
    r = run_python('-c', WORKER_PROBE, 'no-worker', WEBHOOK_SECRET='probe-secret')
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out['status'] == 503
    assert out['body'] == {'error': 'Scan worker is not running'}
    assert out['processed'] == [] and out['queue'] == 0      # nothing queued
    assert out['login'] == 200                               # dashboard still works
    assert 'Could not start the scan worker' in r.stderr     # and it is logged


# ═══ Debug under a WSGI server ═══
@pytest.mark.parametrize('env', [{'DEVGUARD_DEBUG': 'true'}, {'FLASK_DEBUG': '1'}])
def test_wsgi_import_says_that_debug_requests_are_ignored(env):
    r = run_python('-c', IMPORT_PROBE, **env)
    assert r.returncode == 0, r.stderr
    assert 'are ignored when run.py is loaded by a WSGI server' in r.stderr
    assert json.loads(r.stdout.strip().splitlines()[-1])['debug'] is False


def test_wsgi_import_without_debug_requests_has_no_such_warning():
    r = run_python('-c', IMPORT_PROBE)
    assert 'are ignored when run.py is loaded' not in r.stderr


# ═══ Every start command in the README is really started ═══
README = ROOT / 'README.md'
START_PREFIXES = ('python run.py', 'python -m dashboard.app', 'gunicorn ', 'waitress-serve ')


def readme_fenced_lines():
    in_block, lines = False, []
    for line in README.read_text(encoding='utf-8').splitlines():
        if line.startswith('```'):
            in_block = not in_block
        elif in_block:
            lines.append(line.split('#')[0].strip())      # drop trailing comments
    return lines


def readme_start_commands():
    found = [l for l in readme_fenced_lines() if l.startswith(START_PREFIXES)]
    return list(dict.fromkeys(found))                       # unique, in order


README_COMMANDS = readme_start_commands()


def translate(command, port):
    """README command -> (python arguments). `gunicorn` and `waitress-serve`
    run as `python -m gunicorn` / `python -m waitress` (same entry points)."""
    parts = shlex.split(command.replace('127.0.0.1:5000', f'127.0.0.1:{port}'))
    exe, rest = parts[0], parts[1:]
    if exe == 'python':
        return rest
    return ['-m', {'gunicorn': 'gunicorn', 'waitress-serve': 'waitress'}[exe]] + rest


def test_readme_documents_every_supported_start_path():
    joined = '\n'.join(README_COMMANDS)
    assert 'python run.py' in README_COMMANDS
    assert 'python -m dashboard.app' in README_COMMANDS
    assert re.search(r'gunicorn .*run:app', joined)
    assert re.search(r'gunicorn .*--preload .*run:app', joined)
    assert re.search(r'waitress-serve .*run:app', joined)


def test_readme_does_not_present_unsupported_commands_as_usable():
    fenced = '\n'.join(readme_fenced_lines())
    for bad in ('dashboard/app.py', 'flask run', 'dashboard.app:app'):
        assert bad not in fenced


@pytest.mark.parametrize('command', README_COMMANDS, ids=lambda c: c[:70])
def test_every_documented_start_command_really_starts(command, tmp_path):
    exe = command.split()[0]
    if exe == 'gunicorn' and not _gunicorn_available():
        pytest.skip('gunicorn not installed (or Windows)')
    if exe == 'waitress-serve' and not _waitress_available():
        pytest.skip('waitress not installed')
    port = free_port()
    full_app = 'dashboard.app' not in command
    with serve(translate(command, port), port, tmp_path,
               DEVGUARD_PORT=str(port), WEBHOOK_SECRET='x') as (proc, log):
        assert http_get(port, '/login') == 200
        if full_app:
            assert http_get(port, '/webhook/status') == 200
        text = log()
    pids = launches(text)
    if full_app:
        assert pids and len(pids) == len(set(pids))        # a worker, never twice
        if exe == 'gunicorn':
            assert proc.pid not in pids                    # never in the master
    else:
        assert pids == []


# ═══ Real WSGI servers (skipped when not installed) ═══
def _gunicorn_available():
    if IS_WINDOWS:
        return False
    probe = subprocess.run([sys.executable, '-c', 'import gunicorn'],
                           env=clean_env(), capture_output=True)
    return probe.returncode == 0


def _waitress_available():
    probe = subprocess.run([sys.executable, '-c', 'import waitress'],
                           env=clean_env(), capture_output=True)
    return probe.returncode == 0


needs_gunicorn = pytest.mark.skipif(not _gunicorn_available(),
                                    reason='gunicorn not installed (or Windows)')
needs_waitress = pytest.mark.skipif(not _waitress_available(),
                                    reason='waitress not installed')


def _hammer(port, n=12):
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        assert all(s == 200 for s in pool.map(lambda _: http_get(port), range(n)))


@needs_gunicorn
def test_gunicorn_single_worker_process_runs_one_worker_thread(tmp_path):
    port = free_port()
    cmd = ['-m', 'gunicorn', '--bind', f'127.0.0.1:{port}', '--workers', '1',
           '--threads', '4', 'run:app']
    with serve(cmd, port, tmp_path, WEBHOOK_SECRET='x') as (proc, log):
        assert launches(log()) == []                   # nothing before a request
        _hammer(port)                                  # concurrent first requests
        pids = launches(log())
    assert len(pids) == 1 and proc.pid not in pids     # one worker, not in master


@needs_gunicorn
def test_gunicorn_preload_starts_no_thread_in_master_and_one_per_child(tmp_path):
    port = free_port()
    cmd = ['-m', 'gunicorn', '--bind', f'127.0.0.1:{port}', '--workers', '2',
           '--preload', 'run:app']
    with serve(cmd, port, tmp_path, WEBHOOK_SECRET='x') as (proc, log):
        assert launches(log()) == []                   # master imported the app
        _hammer(port, n=24)
        pids = launches(log())
    assert pids, 'no worker thread was started in any serving process'
    assert proc.pid not in pids                        # never in the master
    assert len(pids) == len(set(pids))                 # never twice in one process


@needs_gunicorn
def test_gunicorn_replaces_a_killed_worker_process_and_its_worker_thread(tmp_path):
    port = free_port()
    cmd = ['-m', 'gunicorn', '--bind', f'127.0.0.1:{port}', '--workers', '1', 'run:app']
    with serve(cmd, port, tmp_path, WEBHOOK_SECRET='x') as (proc, log):
        _hammer(port, n=4)
        first = launches(log())
        assert len(first) == 1
        os.kill(first[0], signal.SIGKILL)                  # simulate a crash
        deadline = time.time() + 30
        while time.time() < deadline and len(launches(log())) < 2:
            try:
                http_get(port)
            except OSError:
                pass                                       # respawning
            time.sleep(0.2)
        pids = launches(log())
    assert len(pids) == 2 and pids[0] != pids[1]
    assert proc.pid not in pids


@needs_gunicorn
@pytest.mark.parametrize('preload', [False, True])
def test_gunicorn_refuses_to_load_on_invalid_config(tmp_path, preload):
    port = free_port()
    cmd = ['-m', 'gunicorn', '--bind', f'127.0.0.1:{port}', '--workers', '1']
    if preload:
        cmd.append('--preload')
    cmd.append('run:app')
    log_path = tmp_path / 'g.log'
    with open(log_path, 'wb') as log:
        proc = subprocess.Popen([sys.executable, '-B', *cmd], cwd=ROOT,
                                env=clean_env(DEVGUARD_PORT='abc'),
                                stdout=log, stderr=log)
        try:
            code = proc.wait(30)
        except subprocess.TimeoutExpired:
            proc.kill()
            pytest.fail('gunicorn kept running with an invalid configuration')
    text = log_path.read_text(errors='replace')
    assert code != 0
    assert 'ConfigError' in text and 'DEVGUARD_PORT' in text
    assert launches(text) == []
    assert not tcp_ready(port)


@needs_waitress
def test_waitress_runs_one_worker_thread(tmp_path):
    port = free_port()
    cmd = ['-m', 'waitress', f'--listen=127.0.0.1:{port}', 'run:app']
    with serve(cmd, port, tmp_path, WEBHOOK_SECRET='x') as (proc, log):
        assert launches(log()) == []
        _hammer(port)
        pids = launches(log())
    assert pids == [proc.pid]
