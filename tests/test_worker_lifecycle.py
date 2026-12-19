"""
Phase 2A: worker health, dead-worker detection and recovery.

What is checked
  * States: not_started / running / dead, and the restart accounting.
  * /webhook/status reports a dead worker and never replaces it; an ordinary
    request replaces it.
  * Recovery is concurrency-safe: one worker thread, one restart counted.
  * A failed recovery gives webhook 503 (nothing queued) while the dashboard
    keeps working.
  * A worker that is alive but slow is only reported, never replaced.
  * Termination metadata is recorded for every way a worker thread can end.
  * fork / no os.register_at_fork handling.
  * One real server process, over HTTP, whose worker really dies.

Death is produced the way it can really happen: a BaseException
(SystemExit) escapes the job handler and ends only that thread.
"""
import concurrent.futures
import hashlib
import hmac
import json
import os
import pathlib
import sys
import threading
import time
import urllib.error
import urllib.request
import runpy

import pytest

from tests.conftest import TEST_SECRET, push_payload, sign
from tests.test_wsgi_lifecycle import ROOT, free_port, run_python, serve

WORKER_NAME = 'DevGuardWorker'


def live_workers():
    return [t for t in threading.enumerate()
            if t.name == WORKER_NAME and t.is_alive()]


def wait_until(predicate, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


class Loop:
    """
    A stand-in for worker_loop that waits until told to end, then ends the
    thread in the chosen way. Lets a test decide exactly when and how the
    worker dies.
    """
    def __init__(self):
        self.release = threading.Event()
        self.mode = 'return'          # return | exception | systemexit

    def __call__(self, app):
        self.release.wait()
        if self.mode == 'exception':
            raise RuntimeError('secret-detail-must-not-leak')
        if self.mode == 'systemexit':
            raise SystemExit('secret-detail-must-not-leak')

    def kill(self, mode='systemexit'):
        self.mode = mode
        self.release.set()


@pytest.fixture
def wk(monkeypatch):
    """Clean worker state and a controllable loop; cleaned up afterwards."""
    import pipeline.worker as w
    w._reset_state()
    loops = []

    def new_loop():
        loop = Loop()
        loops.append(loop)
        monkeypatch.setattr(w, 'worker_loop', loop)
        return loop

    first = new_loop()
    yield w, first, new_loop
    for loop in loops:
        loop.release.set()
    wait_until(lambda: not live_workers())
    w._reset_state()


@pytest.fixture
def app(wk, monkeypatch):
    """The real run.py application (hook included), webhook configured."""
    monkeypatch.setenv('WEBHOOK_SECRET', TEST_SECRET)
    module = runpy.run_path(str(ROOT / 'run.py'), run_name='run_phase2a')
    import pipeline.orchestrator as orch
    jobs = []
    monkeypatch.setattr(orch, 'get_repo_config',
                        lambda name, url, **kwargs: {})
    monkeypatch.setattr(orch, 'add_job', lambda **kw: jobs.append(kw) or kw)
    module['app'].jobs = jobs
    return module['app']


def post_push(client):
    body = json.dumps(push_payload()).encode()
    return client.post('/webhook', data=body, headers={
        'X-Hub-Signature-256': sign(body),
        'X-GitHub-Event': 'push',
        'Content-Type': 'application/json'})


def die(w, loop, mode='systemexit'):
    """End the current worker thread and wait until it is really gone."""
    thread = w._worker_thread
    loop.kill(mode)
    thread.join(5)
    assert not thread.is_alive()


# ── healthy and initial start ────────────────────────────────

def test_thresholds_are_the_approved_values(wk):
    w, _, _ = wk
    assert w.BUSY_LONG_SECONDS == 30 * 60
    assert w.LOOP_STALLED_SECONDS == 60


def test_healthy_worker_status_is_200(app, wk):
    w, loop, _ = wk
    c = app.test_client()
    assert c.get('/login').status_code == 200          # ordinary request starts it
    r = c.get('/webhook/status')
    assert r.status_code == 200
    assert r.get_json() == {'status': 'running', 'queue_size': 0,
                            'worker_restarts': 0, 'stuck_suspected': False}
    assert len(live_workers()) == 1


def test_status_may_start_the_very_first_worker_and_that_is_not_a_restart(app, wk):
    w, _, _ = wk
    assert w.get_worker_status()['state'] == 'not_started'
    r = app.test_client().get('/webhook/status')
    assert r.status_code == 200
    assert r.get_json()['worker_restarts'] == 0
    assert len(live_workers()) == 1
    assert w.get_worker_status()['restart_count'] == 0


def test_initial_start_with_allow_replace_false_still_starts(wk):
    w, _, _ = wk
    thread = w.start_worker(object(), allow_replace=False)
    assert thread is not None and thread.is_alive()
    assert w.get_worker_status()['restart_count'] == 0


def test_get_worker_status_never_starts_anything(wk):
    w, _, _ = wk
    for _ in range(5):
        assert w.get_worker_status()['state'] == 'not_started'
    assert live_workers() == []


# ── dead worker: detection, status, recovery ─────────────────

def test_dead_worker_is_detected(app, wk):
    w, loop, _ = wk
    c = app.test_client()
    c.get('/login')
    die(w, loop)
    info = w.get_worker_status()
    assert info['state'] == 'dead'
    assert info['last_exit']['kind'] == 'base_exception'
    assert info['last_exit']['type'] == 'SystemExit'
    assert not w.worker_is_running()


def test_status_reports_a_dead_worker_and_never_replaces_it(app, wk):
    w, loop, _ = wk
    c = app.test_client()
    c.get('/login')
    die(w, loop)
    for _ in range(6):
        r = c.get('/webhook/status')
        assert r.status_code == 503
        assert r.get_json() == {'status': 'unavailable', 'worker': 'dead',
                                'queue_size': 0, 'worker_restarts': 0}
    assert c.head('/webhook/status').status_code == 503
    assert live_workers() == []                        # nothing was started
    assert w.get_worker_status()['restart_count'] == 0


def test_status_responses_never_leak_internals(app, wk):
    w, loop, _ = wk
    c = app.test_client()
    c.get('/login')
    die(w, loop, 'exception')
    text = c.get('/webhook/status').get_data(as_text=True)
    for forbidden in ('secret-detail', 'Traceback', 'RuntimeError', str(os.getpid()),
                      '.py', 'pid'):
        assert forbidden not in text


def test_an_ordinary_request_replaces_a_dead_worker_and_is_served(app, wk):
    w, loop, new_loop = wk
    c = app.test_client()
    c.get('/login')
    die(w, loop)
    new_loop()
    assert c.get('/login').status_code == 200
    assert len(live_workers()) == 1
    info = w.get_worker_status()
    assert info['state'] == 'running' and info['restart_count'] == 1
    r = c.get('/webhook/status')
    assert r.status_code == 200 and r.get_json()['worker_restarts'] == 1


def test_the_push_that_discovers_a_dead_worker_is_served_normally(app, wk):
    w, loop, new_loop = wk
    c = app.test_client()
    c.get('/login')
    die(w, loop)
    new_loop()
    r = post_push(c)
    assert r.status_code == 200
    assert len(app.jobs) == 1
    assert w.get_worker_status()['restart_count'] == 1


def test_restart_count_goes_up_by_one_per_replacement(app, wk):
    w, loop, new_loop = wk
    c = app.test_client()
    c.get('/login')
    for expected in (1, 2, 3):
        die(w, loop)
        loop = new_loop()
        c.get('/login')
        c.get('/login')
        assert w.get_worker_status()['restart_count'] == expected
        assert len(live_workers()) == 1


# ── failed recovery ──────────────────────────────────────────

@pytest.fixture
def cannot_start_threads(monkeypatch):
    real_start = threading.Thread.start

    def start(self):
        if self.name == WORKER_NAME:
            raise RuntimeError("can't start new thread")
        return real_start(self)

    monkeypatch.setattr(threading.Thread, 'start', start)
    yield
    monkeypatch.setattr(threading.Thread, 'start', real_start)


def test_failed_recovery_rejects_webhooks_keeps_dashboard_and_counts_nothing(
        app, wk, monkeypatch):
    w, loop, _ = wk
    c = app.test_client()
    c.get('/login')
    die(w, loop)

    real_start = threading.Thread.start
    monkeypatch.setattr(
        threading.Thread, 'start',
        lambda self: (_ for _ in ()).throw(RuntimeError('no threads'))
        if self.name == WORKER_NAME else real_start(self))

    r = post_push(c)
    assert r.status_code == 503
    assert r.get_json() == {'error': 'Scan worker is not running'}
    assert app.jobs == []                              # nothing queued
    assert c.get('/login').status_code == 200          # dashboard still works
    info = w.get_worker_status()
    assert info['state'] == 'dead'
    assert info['restart_count'] == 0                  # failure is not a restart
    assert info['failed_attempts'] >= 1
    status = c.get('/webhook/status')
    assert status.status_code == 503
    assert status.get_json()['worker'] == 'dead'
    assert status.get_json()['worker_restarts'] == 0


def test_recovery_succeeds_after_an_earlier_failure(app, wk, monkeypatch):
    w, loop, new_loop = wk
    c = app.test_client()
    c.get('/login')
    die(w, loop)

    real_start = threading.Thread.start
    with monkeypatch.context() as m:
        m.setattr(threading.Thread, 'start',
                  lambda self: (_ for _ in ()).throw(RuntimeError('no threads'))
                  if self.name == WORKER_NAME else real_start(self))
        assert post_push(c).status_code == 503
    failed = w.get_worker_status()['failed_attempts']

    new_loop()
    assert post_push(c).status_code == 200
    info = w.get_worker_status()
    assert info['state'] == 'running'
    assert info['restart_count'] == 1
    assert info['failed_attempts'] == failed           # history is kept


def test_a_failed_first_start_is_not_a_restart_and_leaves_not_started(
        wk, cannot_start_threads):
    w, _, _ = wk
    with pytest.raises(RuntimeError):
        w.start_worker(object())
    info = w.get_worker_status()
    assert info['state'] == 'not_started'
    assert info['restart_count'] == 0 and info['failed_attempts'] == 1


# ── concurrency ──────────────────────────────────────────────

def test_concurrent_recovery_starts_one_thread_and_counts_one_restart(wk):
    w, loop, new_loop = wk
    w.start_worker(object())
    die(w, loop)
    new_loop()
    barrier = threading.Barrier(32)

    def go(_):
        barrier.wait()
        return w.start_worker(object())

    with concurrent.futures.ThreadPoolExecutor(32) as pool:
        threads = list(pool.map(go, range(32)))
    assert len({id(t) for t in threads}) == 1
    assert len(live_workers()) == 1
    assert w.get_worker_status()['restart_count'] == 1


def test_concurrent_failed_recovery_counts_no_restart(wk, monkeypatch):
    w, loop, new_loop = wk
    w.start_worker(object())
    die(w, loop)
    real_start = threading.Thread.start
    monkeypatch.setattr(
        threading.Thread, 'start',
        lambda self: (_ for _ in ()).throw(RuntimeError('no threads'))
        if self.name == WORKER_NAME else real_start(self))
    barrier = threading.Barrier(32)
    errors = []

    def go(_):
        barrier.wait()
        try:
            w.start_worker(object())
        except RuntimeError as e:
            errors.append(e)

    with concurrent.futures.ThreadPoolExecutor(32) as pool:
        list(pool.map(go, range(32)))
    assert len(errors) == 32
    assert live_workers() == []
    info = w.get_worker_status()
    assert info['restart_count'] == 0 and info['failed_attempts'] == 32


def test_concurrent_status_requests_cannot_replace_a_dead_worker(wk):
    w, loop, new_loop = wk
    w.start_worker(object())
    die(w, loop)
    new_loop()
    barrier = threading.Barrier(32)

    def go(_):
        barrier.wait()
        return w.start_worker(object(), allow_replace=False)

    with concurrent.futures.ThreadPoolExecutor(32) as pool:
        results = list(pool.map(go, range(32)))
    assert results == [None] * 32
    assert live_workers() == []
    assert w.get_worker_status()['restart_count'] == 0


def test_concurrent_first_requests_start_one_worker_and_no_restart(wk):
    w, _, _ = wk
    barrier = threading.Barrier(32)

    def go(_):
        barrier.wait()
        return w.start_worker(object())

    with concurrent.futures.ThreadPoolExecutor(32) as pool:
        threads = list(pool.map(go, range(32)))
    assert len({id(t) for t in threads}) == 1
    assert len(live_workers()) == 1
    assert w.get_worker_status()['restart_count'] == 0


# ── alive but slow: report only ──────────────────────────────

def test_a_long_running_job_is_reported_never_replaced(app, wk, monkeypatch):
    w, loop, _ = wk
    c = app.test_client()
    c.get('/login')
    thread = w._worker_thread
    monkeypatch.setattr(w, '_job_started_at', time.monotonic() - (w.BUSY_LONG_SECONDS + 5))

    info = w.get_worker_status()
    assert info['state'] == 'running' and info['busy_long'] and info['stuck_suspected']

    r = c.get('/webhook/status')
    assert r.status_code == 200                       # report only
    assert r.get_json()['stuck_suspected'] is True
    for _ in range(10):
        c.get('/login')
        c.get('/webhook/status')
        w.start_worker(object())
    assert w._worker_thread is thread                 # same thread
    assert len(live_workers()) == 1                   # never a second worker
    assert w.get_worker_status()['restart_count'] == 0
    assert post_push(c).status_code == 200            # still accepts and queues
    assert len(app.jobs) == 1


def test_a_stalled_idle_loop_is_reported_never_replaced(app, wk, monkeypatch):
    w, loop, _ = wk
    c = app.test_client()
    c.get('/login')
    thread = w._worker_thread
    monkeypatch.setattr(w, '_job_started_at', None)
    monkeypatch.setattr(w, '_loop_tick', time.monotonic() - (w.LOOP_STALLED_SECONDS + 5))
    info = w.get_worker_status()
    assert info['loop_stalled'] and not info['busy_long'] and info['stuck_suspected']
    assert c.get('/webhook/status').status_code == 200
    c.get('/login')
    assert w._worker_thread is thread and len(live_workers()) == 1


def test_a_normal_worker_is_not_flagged(app, wk, monkeypatch):
    w, loop, _ = wk
    app.test_client().get('/login')
    monkeypatch.setattr(w, '_job_started_at', time.monotonic() - 5)
    assert not w.get_worker_status()['stuck_suspected']
    monkeypatch.setattr(w, '_job_started_at', None)
    monkeypatch.setattr(w, '_loop_tick', time.monotonic() - 5)
    assert not w.get_worker_status()['stuck_suspected']


# ── termination metadata for every exit path ─────────────────

@pytest.mark.parametrize('mode, kind, exc_type', [
    ('return',     'returned',       None),
    ('exception',  'exception',      'RuntimeError'),
    ('systemexit', 'base_exception', 'SystemExit'),
])
def test_exit_metadata_is_recorded_for_every_termination_path(
        wk, mode, kind, exc_type):
    w, loop, _ = wk
    w.start_worker(object())
    before = time.time()
    die(w, loop, mode)
    info = w.get_worker_status()
    assert info['state'] == 'dead'
    assert info['last_exit']['kind'] == kind
    assert info['last_exit']['type'] == exc_type
    assert before - 1 <= info['last_exit']['at'] <= time.time() + 1
    assert 'secret-detail' not in json.dumps(info)     # type only, never the message


def test_a_thread_that_ends_without_recording_is_marked_unknown(wk):
    w, _, _ = wk
    plain = threading.Thread(target=lambda: None)
    plain.start()
    plain.join()
    w._worker_thread = plain
    w._worker_pid = os.getpid()
    info = w.get_worker_status()
    assert info['state'] == 'dead'
    assert info['last_exit'] == {'kind': 'unknown', 'type': None, 'at': None}


def test_exit_metadata_survives_replacement(wk):
    w, loop, new_loop = wk
    w.start_worker(object())
    die(w, loop, 'exception')
    new_loop()
    w.start_worker(object())
    info = w.get_worker_status()
    assert info['state'] == 'running'
    assert info['last_exit']['type'] == 'RuntimeError'


# ── real worker loop: queued jobs survive a dead thread ──────

def test_real_loop_death_keeps_queued_jobs_and_the_replacement_runs_them(
        monkeypatch):
    import pipeline.worker as w
    import pipeline.queue_manager as qm
    w._reset_state()
    # Make sure the real loop is in use and the queue is empty.
    while not qm.scan_queue.empty():
        qm.scan_queue.get_nowait()
        qm.scan_queue.task_done()

    handled = []
    state = {'die_next': True}

    def process_job(job, app):
        if state['die_next']:
            state['die_next'] = False
            raise SystemExit              # escapes `except Exception`
        handled.append(job['commit_hash'])

    monkeypatch.setattr(w, 'process_job', process_job)
    try:
        qm.add_job('r', 'https://github.com/o/r.git', 'a' * 40, {})
        qm.add_job('r', 'https://github.com/o/r.git', 'b' * 40, {})
        w.start_worker(object())
        thread = w._worker_thread
        assert wait_until(lambda: not thread.is_alive())
        info = w.get_worker_status()
        assert info['state'] == 'dead'
        assert info['last_exit']['type'] == 'SystemExit'
        assert qm.queue_size() == 1                    # the second job waits

        w.start_worker(object())                       # ordinary-request recovery
        assert wait_until(lambda: handled == ['b' * 40])
        assert w.get_worker_status()['restart_count'] == 1
        assert wait_until(lambda: qm.queue_size() == 0)
    finally:
        # Stop the real loop so it cannot take jobs from other tests.
        state['die_next'] = True
        qm.add_job('r', 'https://github.com/o/r.git', 'c' * 40, {})
        assert wait_until(lambda: not live_workers())
        w._reset_state()


# ── fork and platforms without os.register_at_fork ───────────

def test_after_fork_handler_gives_a_fresh_lock_and_state(wk):
    w, loop, new_loop = wk
    w.start_worker(object())
    die(w, loop)
    new_loop()
    w.start_worker(object())
    old_lock = w._worker_lock
    assert w.get_worker_status()['restart_count'] == 1
    w._after_fork_in_child()
    assert w._worker_lock is not old_lock
    info = w.get_worker_status()
    assert info['state'] == 'not_started'
    assert info['restart_count'] == 0 and info['last_exit'] is None


def test_a_lock_held_at_fork_time_does_not_block_the_child(wk):
    w, _, _ = wk
    w._worker_lock.acquire()               # as if another thread held it
    try:
        w._after_fork_in_child()
        assert w._worker_lock.acquire(timeout=1)       # child lock is free
        w._worker_lock.release()
    finally:
        pass


def test_a_worker_inherited_from_another_pid_is_not_ours(wk):
    """The pid check alone, without any at-fork hook."""
    w, loop, _ = wk
    w.start_worker(object())
    w._restart_count = 7
    w._worker_pid = os.getpid() + 1                    # pretend: another process
    info = w.get_worker_status()
    assert info['state'] == 'not_started'
    assert info['restart_count'] == 0 and info['last_exit'] is None
    assert not w.worker_is_running()
    w.start_worker(object())                           # starts its own, from zero
    assert w.get_worker_status()['restart_count'] == 0
    assert w.get_worker_status()['state'] == 'running'


NO_AT_FORK_PROBE = """
import importlib, os, json
import run                                  # imports everything else first:
import pipeline.worker as w                  # the standard library itself needs
del os.register_at_fork                      # the hook, so remove it afterwards
importlib.reload(w)                          # and re-execute the worker module
w.start_worker(run.app)
print(json.dumps({'state': w.get_worker_status()['state'],
                  'has_hook': hasattr(os, 'register_at_fork')}))
"""


def test_worker_module_imports_and_runs_without_os_register_at_fork():
    r = run_python('-c', NO_AT_FORK_PROBE)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout.strip().splitlines()[-1]) == {
        'state': 'running', 'has_hook': False}


FORK_STATE_PROBE = """
import os, json
import run
import pipeline.worker as w
w.start_worker(run.app)
r, wfd = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(r)
    before = w.get_worker_status()
    w.start_worker(run.app)
    after = w.get_worker_status()
    os.write(wfd, json.dumps({'before': before['state'],
                              'restarts_before': before['restart_count'],
                              'after': after['state'],
                              'restarts_after': after['restart_count']}).encode())
    os._exit(0)
os.close(wfd)
os.waitpid(pid, 0)
print(os.read(r, 1000).decode())
"""


@pytest.mark.skipif(not hasattr(os, 'fork'), reason='needs os.fork')
def test_forked_child_starts_not_started_with_fresh_counters():
    r = run_python('-c', FORK_STATE_PROBE)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout.strip().splitlines()[-1]) == {
        'before': 'not_started', 'restarts_before': 0,
        'after': 'running', 'restarts_after': 0}


FORK_LOCK_PROBE = """
import os, json, signal
import run
import pipeline.worker as w
w.start_worker(run.app)
w._worker_lock.acquire()                 # held at the moment of the fork
r, wfd = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(r)
    signal.alarm(10)                     # a stuck lock would hang here
    w.start_worker(run.app)
    os.write(wfd, json.dumps({'state': w.get_worker_status()['state']}).encode())
    os._exit(0)
os.close(wfd)
w._worker_lock.release()
os.waitpid(pid, 0)
print(os.read(r, 1000).decode())
"""


@pytest.mark.skipif(not hasattr(os, 'fork'), reason='needs os.fork')
def test_child_forked_while_the_lock_was_held_can_still_start_its_worker():
    r = run_python('-c', FORK_LOCK_PROBE)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout.strip().splitlines()[-1]) == {'state': 'running'}


# ── a real server process whose worker really dies ───────────

LAUNCHER = """
import pipeline.worker as w

def boom(job, app):
    raise SystemExit                 # ends only the worker thread

w.process_job = boom
import run
from shared.models import db
with run.app.app_context():
    db.create_all()
run.main()
"""


def _http(port, path, data=None, headers=None):
    req = urllib.request.Request(f'http://127.0.0.1:{port}{path}',
                                 data=data, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read() or b'null') \
                if 'json' in resp.headers.get('Content-Type', '') else None
    except urllib.error.HTTPError as e:
        body = e.read()
        return e.code, json.loads(body) if body.startswith(b'{') else None


def test_real_server_dead_worker_is_visible_to_a_monitor_and_recovered_by_traffic(
        tmp_path):
    port = free_port()
    secret = 'real-server-secret'
    body = json.dumps(push_payload()).encode()
    headers = {'X-Hub-Signature-256': 'sha256=' + hmac.new(
                   secret.encode(), body, hashlib.sha256).hexdigest(),
               'X-GitHub-Event': 'push', 'Content-Type': 'application/json'}

    with serve(('-c', LAUNCHER), port, tmp_path,
               DEVGUARD_PORT=str(port), WEBHOOK_SECRET=secret,
               DATABASE_URL=f'sqlite:///{tmp_path / "t.db"}') as (proc, log):
        # 1. healthy
        code, data = _http(port, '/webhook/status')
        assert code == 200 and data['status'] == 'running'
        assert data['worker_restarts'] == 0

        # 2. a push is accepted; its job ends the worker thread
        code, _ = _http(port, '/webhook', body, headers)
        assert code == 200

        # 3. a monitor now sees the failure, and keeps seeing it
        assert wait_until(lambda: _http(port, '/webhook/status')[0] == 503, 15)
        for _ in range(3):
            code, data = _http(port, '/webhook/status')
            assert code == 503
            assert data == {'status': 'unavailable', 'worker': 'dead',
                            'queue_size': 0, 'worker_restarts': 0}

        # 4. ordinary traffic recovers it
        assert _http(port, '/login')[0] == 200
        code, data = _http(port, '/webhook/status')
        assert code == 200 and data['worker_restarts'] == 1

        # 5. the next push is accepted by the replacement worker
        assert _http(port, '/webhook', body, headers)[0] == 200
        text = log()
    assert 'Replaced a dead worker (restart #1' in text
    assert 'terminated by SystemExit' in text
