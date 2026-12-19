"""DG-H07: interrupt finalisation and age-based stale-scan reaping.

Uses the existing in-memory SQLite worker fixtures; no network, no real
scanner and no real worker process. The reaper clock is pinned so boundary
checks are exact.
"""
import logging
import threading
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from reportlab import rl_config

import pipeline.reaper as reaper
import pipeline.worker as worker
from tests.test_dgc01_corrections import login
from tests.test_worker_integration import (  # noqa: F401  (fixtures)
    app, fake_clone, make_job,
)

FIXED_NOW = datetime(2026, 11, 23, 12, 0)
LIMIT = 120
SECRET = 'SUPER_SECRET_DB_VALUE_DO_NOT_LOG'


class Loop:
    """A worker_loop stand-in that stays alive until the test releases it."""

    def __init__(self):
        self.entered = threading.Event()
        self.release = threading.Event()

    def __call__(self, app):
        self.entered.set()
        self.release.wait(3)


@pytest.fixture(autouse=True)
def pinned_reaper_clock(monkeypatch):
    monkeypatch.setattr(reaper, '_utcnow', lambda: FIXED_NOW)


@pytest.fixture(autouse=True)
def clean_worker_state():
    worker._reset_state()
    yield
    worker._reset_state()


def seed_scan(app, status='running', minutes_ago=None, started_at=None,
              null_started=False, with_finding=False, with_run=False):
    from shared.models import (Repo, Scan, Finding, ScanScannerRun, db)
    if started_at is None and minutes_ago is not None:
        started_at = FIXED_NOW - timedelta(minutes=minutes_ago)
    with app.app_context():
        repo = Repo.query.filter_by(name='reaper-repo').first()
        if not repo:
            repo = Repo(name='reaper-repo',
                        github_url='https://github.com/o/reaper.git')
            db.session.add(repo)
            db.session.commit()
        scan = Scan(repo_id=repo.id, commit_hash='c' * 40, status=status,
                    started_at=started_at)
        db.session.add(scan)
        db.session.commit()
        if null_started:
            # The model has a Python default for started_at, so force NULL
            # only after the INSERT has applied that default.
            scan.started_at = None
            db.session.commit()
        if with_finding:
            db.session.add(Finding(
                scan_id=scan.id, tool='semgrep', rule_id='RULE-1',
                file_path='a.py', line_number=3, message='injection',
                raw_severity='ERROR', normalized_severity=8.5,
                confidence_label='Confirmed', confidence_score=9.0))
        if with_run:
            db.session.add(ScanScannerRun(
                scan_id=scan.id, scanner='semgrep', status='failed',
                error_message='tool missing', finding_count=0,
                raw_finding_count=None))
        db.session.commit()
        return scan.id


def scan_state(app, sid):
    from shared.models import Scan, db
    with app.app_context():
        db.session.expire_all()   # reaper uses its own app context/session
        scan = db.session.get(Scan, sid)
        return scan.status, scan.completed_at


def base_exception_from_scanner(exc_type):
    def boom(path, cfg):
        raise exc_type('repro-detail')
    return boom


# ── Fix A: BaseException during process_job ─────────────────────

@pytest.mark.parametrize('exc_type', [SystemExit, KeyboardInterrupt])
def test_base_exception_finalises_scan_cleans_clone_and_reraises(
        app, fake_clone, monkeypatch, exc_type):
    base, clones = fake_clone
    monkeypatch.setattr(worker, 'run_scanners_detailed',
                        base_exception_from_scanner(exc_type))

    with pytest.raises(exc_type):
        worker.process_job(make_job(), app)

    from shared.models import Scan
    with app.app_context():
        scan = Scan.query.one()
        assert scan.status == 'failed'
        assert scan.completed_at is not None
    assert len(clones) == 1
    assert list(base.iterdir()) == []      # cleanup_clone still ran


def test_ordinary_exception_behaviour_is_unchanged(
        app, fake_clone, monkeypatch):
    def boom(path, cfg):
        raise RuntimeError('ordinary failure')

    monkeypatch.setattr(worker, 'run_scanners_detailed', boom)
    worker.process_job(make_job(), app)    # still swallowed, as before

    from shared.models import Scan
    with app.app_context():
        assert Scan.query.one().status == 'failed'


def test_db_failure_while_marking_failed_reraises_without_secret_log(
        app, fake_clone, monkeypatch, caplog):
    import shared.models as models

    monkeypatch.setattr(worker, 'run_scanners_detailed',
                        base_exception_from_scanner(SystemExit))

    real_commit = models.db.session.commit
    calls = {'n': 0}

    def flaky_commit():
        calls['n'] += 1
        if calls['n'] == 3:               # the finalisation commit
            raise RuntimeError(SECRET)
        return real_commit()

    monkeypatch.setattr(models.db.session, 'commit', flaky_commit)
    with caplog.at_level(logging.ERROR):
        with pytest.raises(SystemExit):
            worker.process_job(make_job(), app)

    assert calls['n'] >= 3
    assert SECRET not in caplog.text       # only the exception type is logged
    assert 'Could not mark scan' in caplog.text


# ── Fix B: reaper selection, limits and safety ──────────────────

def test_reap_selects_only_old_running_rows_and_is_idempotent(
        app, caplog):
    old = seed_scan(app, 'running', minutes_ago=LIMIT + 1)
    young = seed_scan(app, 'running', minutes_ago=LIMIT - 1)
    untouched = {
        status: seed_scan(app, status, minutes_ago=LIMIT + 1)
        for status in ('completed', 'partial', 'failed', 'pending')
    }
    no_start = seed_scan(app, 'running', null_started=True)

    with caplog.at_level(logging.INFO):
        first = reaper.reap_stale_scans(app, max_age_minutes=LIMIT)
    assert first == 1
    assert reaper.reap_stale_scans(app, max_age_minutes=LIMIT) == 0

    assert scan_state(app, old)[0] == 'failed'
    assert scan_state(app, old)[1] == FIXED_NOW
    assert scan_state(app, young)[0] == 'running'
    assert scan_state(app, no_start)[0] == 'running'
    for status, sid in untouched.items():
        assert scan_state(app, sid)[0] == status

    lines = [r.message for r in caplog.records
             if 'Reaped stale scan' in r.message]
    assert len(lines) == 1
    assert str(old) in lines[0] and 'minutes' in lines[0]
    assert 'reaper-repo' not in lines[0]
    assert any('no start time' in r.message for r in caplog.records)


def test_reap_boundary_is_strictly_older_than_limit(app):
    just_inside = seed_scan(app, 'running', minutes_ago=LIMIT - 1)
    exact = seed_scan(app, 'running', minutes_ago=LIMIT)
    just_outside = seed_scan(app, 'running', minutes_ago=LIMIT + 1)

    assert reaper.reap_stale_scans(app, max_age_minutes=LIMIT) == 1

    assert scan_state(app, just_inside)[0] == 'running'
    assert scan_state(app, exact)[0] == 'running'
    assert scan_state(app, just_outside)[0] == 'failed'


def test_valid_env_limit_is_honoured(app, monkeypatch):
    monkeypatch.setenv(reaper.STALE_SCAN_ENV_VAR, '10')
    old = seed_scan(app, 'running', minutes_ago=15)
    young = seed_scan(app, 'running', minutes_ago=5)

    assert reaper.reap_stale_scans(app) == 1
    assert scan_state(app, old)[0] == 'failed'
    assert scan_state(app, young)[0] == 'running'


@pytest.mark.parametrize('bad', ['abc', '', '-5', '5', '99999999'])
def test_invalid_env_limit_falls_back_with_one_warning(app, monkeypatch,
                                                        caplog, bad):
    monkeypatch.setenv(reaper.STALE_SCAN_ENV_VAR, bad)
    old = seed_scan(app, 'running', minutes_ago=LIMIT + 1)
    young = seed_scan(app, 'running', minutes_ago=LIMIT - 1)

    with caplog.at_level(logging.WARNING):
        count = reaper.reap_stale_scans(app)

    assert count == 1
    assert scan_state(app, old)[0] == 'failed'
    assert scan_state(app, young)[0] == 'running'
    warnings = [r.message for r in caplog.records
                if 'Invalid scan age limit' in r.message]
    assert len(warnings) == 1
    assert repr(bad) not in repr(warnings[0])


def test_reaper_swallows_db_error_and_keeps_idle_loop_running(
        app, monkeypatch, caplog):
    import shared.models as models

    class BrokenQuery:
        def filter(self, *args, **kwargs):
            raise RuntimeError(SECRET)

    class BrokenScan:
        query = BrokenQuery()

    monkeypatch.setattr(models, 'Scan', BrokenScan)
    calls = []

    def get_job(timeout):
        calls.append(timeout)
        if len(calls) == 2:
            raise StopLoop
        return None

    class StopLoop(BaseException):
        pass

    monkeypatch.setattr(worker, 'get_job', get_job)
    with caplog.at_level(logging.ERROR):
        with pytest.raises(StopLoop):
            worker.worker_loop(app)

    assert len(calls) == 2           # loop survived the DB error
    assert reaper.reap_stale_scans(app) == 0
    assert SECRET not in caplog.text


# ── Fix B: worker lifecycle integration ─────────────────────────

def test_start_worker_reaps_once_on_first_start_and_replacement(monkeypatch):
    reaps = []
    loops = []
    monkeypatch.setattr(worker, 'reap_stale_scans',
                        lambda app: reaps.append(app) or 0)

    def new_loop():
        loop = Loop()
        loops.append(loop)
        monkeypatch.setattr(worker, 'worker_loop', loop)
        return loop

    first = new_loop()
    t1 = worker.start_worker(object())
    try:
        assert first.entered.wait(3)
        assert len(reaps) == 1
        first.release.set()
        t1.join(3)
        assert not t1.is_alive()

        second = new_loop()
        t2 = worker.start_worker(object())
        try:
            assert second.entered.wait(3)
            assert len(reaps) == 2
            assert worker.get_worker_status()['restart_count'] == 1
        finally:
            second.release.set()
            t2.join(3)
    finally:
        first.release.set()


def test_start_worker_with_non_flask_app_does_not_reap_real_rows(
        app, monkeypatch):
    sid = seed_scan(app, 'running', minutes_ago=LIMIT + 1)
    loop = Loop()
    monkeypatch.setattr(worker, 'worker_loop', loop)
    thread = worker.start_worker(object())
    try:
        assert loop.entered.wait(3)
        assert scan_state(app, sid)[0] == 'running'
    finally:
        loop.release.set()
        thread.join(3)


def test_idle_reap_is_throttled_and_uses_monotonic(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(worker, 'time',
                        SimpleNamespace(monotonic=lambda: now[0]))
    reaps = []
    monkeypatch.setattr(worker, 'reap_stale_scans',
                        lambda app: reaps.append(app) or 0)
    worker._last_idle_reap_at = None

    class StopLoop(BaseException):
        pass

    def run_two_idle_iterations():
        seq = iter([None, None])

        def get_job(timeout):
            try:
                return next(seq)
            except StopIteration:
                raise StopLoop

        monkeypatch.setattr(worker, 'get_job', get_job)
        with pytest.raises(StopLoop):
            worker.worker_loop(object())

    run_two_idle_iterations()
    assert len(reaps) == 1
    now[0] += worker.IDLE_REAP_INTERVAL_SECONDS + 1
    run_two_idle_iterations()
    assert len(reaps) == 2


# ── Reaped rows render correctly in the web UI and PDF ───────────

def test_reaped_failed_scan_renders_detail_and_pdf(app, monkeypatch):
    sid = seed_scan(app, 'running', minutes_ago=LIMIT + 1,
                    with_finding=True, with_run=True)
    assert reaper.reap_stale_scans(app, max_age_minutes=LIMIT) == 1

    monkeypatch.setattr(rl_config, 'pageCompression', 0)
    client = login(app)
    html = client.get(f'/scans/{sid}').get_data(as_text=True)
    assert 'scan-incomplete-warning' in html
    assert 'NOT a clean result' in html

    pdf_resp = client.get(f'/export/pdf/{sid}')
    assert pdf_resp.status_code == 200
    body = pdf_resp.get_data().decode('latin-1')
    assert body.startswith('%PDF-')
    assert 'FAILED - NOT A VALID ASSESSMENT' in body
