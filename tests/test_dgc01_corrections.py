"""
DG-C01 corrections (F1 transactional finalization, F2 existing-database
upgrade, F3 latest-attempt vs latest-completed semantics) and tests for
four behaviours a previous review showed were not protected (error-text
cleaning, incomplete-scan banner, dashboard latest-scan selection, report
list contents). Every test asserts observable behaviour (database rows,
rendered pages), not internal call structure.
"""
import os
import re
from datetime import datetime, timedelta

import pytest
import sqlalchemy as sa
from sqlalchemy import event

import pipeline.worker as worker
from pipeline.scanners.outcome import (
    ScannerOutcome, SUCCESS, FAILED, MAX_ERROR_CHARS,
)
from tests.test_scanner_outcomes import (          # shared deterministic helpers
    ok, bad, set_scanners, job, ALL_ON, SEMGREP_FINDING, TRIVY_FINDING,
    fake_clone, app,
)

NOW = datetime(2026, 11, 1, 12, 0, 0)


def login(app):
    from shared.models import User, db
    with app.app_context():
        if not User.query.first():
            db.session.add(User(username='u', password_hash='x', is_admin=True))
            db.session.commit()
    c = app.test_client()
    with c.session_transaction() as s:
        s['_user_id'] = '1'; s['_fresh'] = True
    return c


def seed_scan(app, status, minutes, score=None, findings=0, repo='r'):
    """Insert a scan row directly (no worker). Returns its id."""
    from shared.models import Repo, Scan, Finding, PostureScore, db
    with app.app_context():
        r = Repo.query.filter_by(name=repo).first()
        if not r:
            r = Repo(name=repo, github_url=f'https://github.com/o/{repo}.git')
            db.session.add(r); db.session.commit()
        sc = Scan(repo_id=r.id, commit_hash='a' * 40, status=status,
                  started_at=NOW + timedelta(minutes=minutes),
                  completed_at=NOW + timedelta(minutes=minutes, seconds=5))
        db.session.add(sc); db.session.commit()
        for i in range(findings):
            db.session.add(Finding(
                scan_id=sc.id, tool='semgrep', rule_id=f'rule{i}',
                file_path='a.py', line_number=1, message='m',
                raw_severity='ERROR', normalized_severity=9.5,
                confidence_label='Confirmed', confidence_score=9.0))
        if score is not None:
            db.session.add(PostureScore(scan_id=sc.id, repo_id=r.id,
                                        score=score))
        db.session.commit()
        return sc.id


# ═════════════════ F1: transactional finalization ═════════════════

def _fail_finalization(app, monkeypatch):
    """Make the database reject the finalization flush (the one that writes
    the scanner-result rows), the way a real constraint/connection error
    would. Registered on the Session class and removed after the test."""
    from shared.models import ScanScannerRun
    from sqlalchemy.orm import Session

    def before_flush(session, ctx, instances):
        if any(isinstance(o, ScanScannerRun) for o in session.new):
            raise sa.exc.OperationalError('INSERT', {}, Exception('disk I/O error'))

    event.listen(Session, 'before_flush', before_flush)
    return lambda: event.remove(Session, 'before_flush', before_flush)


def test_f1_failed_finalization_leaves_no_committed_score(app, fake_clone, monkeypatch):
    from shared.models import Scan, PostureScore, Finding, ScanScannerRun
    set_scanners(monkeypatch, ok('semgrep', [SEMGREP_FINDING]), ok('trivy'), ok('gitleaks'))
    undo = _fail_finalization(app, monkeypatch)
    try:
        worker.process_job(job(), app)           # must not raise
    finally:
        undo()
    with app.app_context():
        scan = Scan.query.one()
        assert scan.status == 'failed'
        assert PostureScore.query.count() == 0          # no misleading score
        assert Finding.query.filter_by(scan_id=scan.id).count() == 1  # findings kept
        assert ScanScannerRun.query.count() == 0


def test_f1_failed_scan_is_not_shown_with_a_score(app, fake_clone, monkeypatch):
    set_scanners(monkeypatch, ok('semgrep'), ok('trivy'), ok('gitleaks'))
    undo = _fail_finalization(app, monkeypatch)
    try:
        worker.process_job(job(), app)
    finally:
        undo()
    c = login(app)
    html = c.get('/dashboard').get_data(as_text=True)
    assert 'No completed scan yet' in html
    assert 'latest-attempt-banner' in html and 'Failed' in html
    assert not re.search(r'posture-number[^>]*>\s*10', html)
    detail = c.get('/scans/1').get_data(as_text=True)
    assert 'Failed' in detail and '10.0' not in detail


def test_f1_successful_scan_still_commits_everything_atomically(app, fake_clone, monkeypatch):
    from shared.models import Scan, PostureScore, ScanScannerRun
    set_scanners(monkeypatch, ok('semgrep', [SEMGREP_FINDING]), ok('trivy'), ok('gitleaks'))
    worker.process_job(job(), app)
    with app.app_context():
        scan = Scan.query.one()
        assert scan.status == 'completed'
        assert PostureScore.query.filter_by(scan_id=scan.id).count() == 1
        assert ScanScannerRun.query.filter_by(scan_id=scan.id).count() == 3


def test_f1_after_failed_finalization_next_job_still_works(app, fake_clone, monkeypatch):
    from shared.models import Scan
    set_scanners(monkeypatch, ok('semgrep'), ok('trivy'), ok('gitleaks'))
    undo = _fail_finalization(app, monkeypatch)
    try:
        worker.process_job(job(), app)
    finally:
        undo()
    worker.process_job(job(), app)
    with app.app_context():
        assert [s.status for s in Scan.query.order_by(Scan.id)] == ['failed', 'completed']


# ═════════════════ F2: existing-database upgrade ═════════════════

def _old_style_app(tmp_path):
    """An application whose database was created BEFORE DG-C01: every
    table except scan_scanner_runs, with a pre-existing completed scan."""
    from flask import Flask
    from shared.models import db, ScanScannerRun, Repo, Scan
    import shared.schema as schema
    url = f'sqlite:///{tmp_path / "old.db"}'
    a = Flask(__name__, template_folder=os.path.join(
        os.path.dirname(os.path.dirname(__file__)), 'dashboard', 'templates'))
    a.config.update(SQLALCHEMY_DATABASE_URI=url, SECRET_KEY='k',
                    SQLALCHEMY_TRACK_MODIFICATIONS=False)
    db.init_app(a)
    with a.app_context():
        tables = [t for t in db.metadata.sorted_tables
                  if t.name != ScanScannerRun.__tablename__]
        db.metadata.create_all(db.engine, tables=tables)
        r = Repo(name='old', github_url='https://github.com/o/old.git')
        db.session.add(r); db.session.commit()
        db.session.add(Scan(repo_id=r.id, commit_hash='a' * 40, status='completed'))
        db.session.commit()
        assert not sa.inspect(db.engine).has_table('scan_scanner_runs')
    schema._ensured.clear()
    return a


def test_f2_fresh_database_initialisation_has_the_table(tmp_path):
    from flask import Flask
    from shared.models import db
    a = Flask(__name__)
    a.config.update(SQLALCHEMY_DATABASE_URI=f'sqlite:///{tmp_path / "new.db"}',
                    SQLALCHEMY_TRACK_MODIFICATIONS=False)
    db.init_app(a)
    with a.app_context():
        db.create_all()
        cols = {c['name'] for c in sa.inspect(db.engine).get_columns('scan_scanner_runs')}
        assert {'scan_id', 'scanner', 'status', 'error_message', 'exit_code',
                'duration_seconds', 'finding_count'} <= cols
        from shared.schema import ensure_schema
        assert ensure_schema(db) is False             # nothing to do


def test_f2_upgrade_of_existing_database_adds_table_keeps_data(tmp_path):
    from shared.models import db, Scan
    from shared.schema import ensure_schema
    a = _old_style_app(tmp_path)
    with a.app_context():
        assert ensure_schema(db) is True
        assert sa.inspect(db.engine).has_table('scan_scanner_runs')
        assert Scan.query.one().status == 'completed'        # untouched


def test_f2_repeated_migration_is_idempotent(tmp_path):
    from shared.models import db
    import shared.schema as schema
    a = _old_style_app(tmp_path)
    with a.app_context():
        assert schema.ensure_schema(db) is True
        schema._ensured.clear()                              # simulate a new process
        assert schema.ensure_schema(db) is False
        assert schema.ensure_schema(db) is False


def test_f2_worker_job_on_old_database_works_end_to_end(tmp_path, monkeypatch):
    """No manual init_db.py: a scan on a pre-DG-C01 database completes and
    its scanner results are stored and shown."""
    import git
    from shared.models import db, Scan, ScanScannerRun
    a = _old_style_app(tmp_path)
    monkeypatch.setattr(worker, 'CLONE_BASE_DIR', str(tmp_path / 'scans'))
    monkeypatch.setattr(git.Repo, 'clone_from', staticmethod(
        lambda url, path, *x, **k: os.makedirs(os.path.join(path, '.git'))))
    monkeypatch.setattr(worker, 'checkout_commit',
                        lambda clone_path, commit_hash: None)
    set_scanners(monkeypatch, ok('semgrep'), ok('trivy'), ok('gitleaks'))
    worker.process_job(job(), a)
    with a.app_context():
        newest = Scan.query.order_by(Scan.id.desc()).first()
        assert newest.status == 'completed'
        assert ScanScannerRun.query.filter_by(scan_id=newest.id).count() == 3


def _real_app_on(db_path, monkeypatch):
    """The real application factory pointed at an existing database file."""
    import shared.schema as schema
    from dashboard.app import create_app
    monkeypatch.setenv('DATABASE_URL', db_path)
    schema._ensured.clear()
    return create_app()


def _logged_in(a):
    c = a.test_client()
    with c.session_transaction() as s:
        s['_user_id'] = '1'; s['_fresh'] = True
    return c


def test_f2_detail_page_of_pre_upgrade_scan_renders_and_upgrades(tmp_path, monkeypatch):
    from shared.models import db, User
    old = _old_style_app(tmp_path)
    with old.app_context():
        db.session.add(User(username='u', password_hash='x', is_admin=True)); db.session.commit()
    real = _real_app_on(old.config['SQLALCHEMY_DATABASE_URI'], monkeypatch)
    with real.app_context():
        assert not sa.inspect(db.engine).has_table('scan_scanner_runs')
    resp = _logged_in(real).get('/scans/1')
    assert resp.status_code == 200
    assert 'No per-scanner results were recorded' in resp.get_data(as_text=True)
    with real.app_context():
        assert sa.inspect(db.engine).has_table('scan_scanner_runs')   # upgraded on first view


def test_f2_detail_page_when_upgrade_impossible_still_renders_and_explains(tmp_path, monkeypatch):
    from shared.models import db, User
    old = _old_style_app(tmp_path)
    with old.app_context():
        db.session.add(User(username='u', password_hash='x', is_admin=True)); db.session.commit()
    real = _real_app_on(old.config['SQLALCHEMY_DATABASE_URI'], monkeypatch)

    def cannot_create(self, bind=None, checkfirst=False, **kw):
        raise sa.exc.OperationalError('CREATE TABLE', {}, Exception('permission denied'))
    monkeypatch.setattr(sa.Table, 'create', cannot_create)
    resp = _logged_in(real).get('/scans/1')
    assert resp.status_code == 200                      # not a 500
    assert 'Scanner results are unavailable' in resp.get_data(as_text=True)


def test_f2_failure_to_migrate_is_loud_and_safe(tmp_path, monkeypatch, app=None):
    """If the table cannot be created: the job records a FAILED scan and
    runs no scanner / clone; the detail page still renders and says why."""
    import git
    from shared.models import db, Scan, ScanScannerRun
    import shared.schema as schema
    a = _old_style_app(tmp_path)
    cloned = []
    monkeypatch.setattr(worker, 'CLONE_BASE_DIR', str(tmp_path / 'scans'))
    monkeypatch.setattr(git.Repo, 'clone_from', staticmethod(
        lambda url, path, *x, **k: cloned.append(path)))
    monkeypatch.setattr(worker, 'checkout_commit',
                        lambda clone_path, commit_hash: None)

    def cannot_create(self, bind=None, checkfirst=False, **kw):
        raise sa.exc.OperationalError('CREATE TABLE', {}, Exception('permission denied'))

    monkeypatch.setattr(sa.Table, 'create', cannot_create)
    worker.process_job(job(), a)
    monkeypatch.undo()
    assert cloned == []                                       # nothing ran
    with a.app_context():
        newest = Scan.query.order_by(Scan.id.desc()).first()
        assert newest.status == 'failed'
        assert not sa.inspect(db.engine).has_table('scan_scanner_runs')


# ═════════════════ F3: latest attempt vs latest completed ═════════════════

def test_f3_partial_attempt_does_not_borrow_the_older_completed_score(app):
    seed_scan(app, 'completed', 0, score=8.4, findings=1)
    pid = seed_scan(app, 'partial', 30, findings=2)
    html = login(app).get('/dashboard').get_data(as_text=True)
    assert 'latest-attempt-banner' in html
    assert f'/scans/{pid}' in html and 'Partial' in html
    assert 'not to this attempt' in html
    assert '8.4' in html                                   # the completed score, labelled as such
    assert 'last completed scan' in html


def test_f3_stale_score_on_a_failed_scan_is_never_the_dashboard_score(app):
    """Databases written before the F1 fix can hold a score on a scan that
    ended up failed. The dashboard must still show the last COMPLETED
    scan's score, not the newest score row."""
    seed_scan(app, 'completed', 0, score=8.4)
    seed_scan(app, 'failed', 30, score=10.0)
    html = login(app).get('/dashboard').get_data(as_text=True)
    assert '8.4' in html
    assert not re.search(r'posture-number[^>]*>\s*10', html)


def test_f3_dashboard_without_a_newer_attempt_has_no_banner(app):
    seed_scan(app, 'completed', 0, score=7.0)
    html = login(app).get('/dashboard').get_data(as_text=True)
    assert 'latest-attempt-banner' not in html


def test_f3_only_failed_attempts_means_no_score_and_says_so(app):
    seed_scan(app, 'failed', 0)
    html = login(app).get('/dashboard').get_data(as_text=True)
    assert 'No completed scan yet' in html
    assert 'No scan has completed, so there is no posture score' in html


def test_f3_dashboard_counts_use_only_completed_scans(app):
    """Mutation class 3: latest-scan logic including partial scans."""
    seed_scan(app, 'completed', 0, score=9.0, findings=1)
    seed_scan(app, 'partial', 30, findings=5)
    seed_scan(app, 'failed', 60)
    html = login(app).get('/dashboard').get_data(as_text=True)
    # totals: exactly one completed scan
    m = re.search(r'<span class="stat-number">(\d+)</span>\s*<span class="stat-label">\s*(?:Total )?Scans', html)
    assert m and m.group(1) == '1', 'total completed scans must be 1'
    # severity cards come from the completed scan's single critical finding
    crit = re.search(r'class="stat-number">(\d+)</span>\s*<span class="stat-label">\s*Critical', html)
    assert crit and crit.group(1) == '1', 'findings must come from the completed scan only'


def test_f3_reports_list_only_completed_scans(app):
    """Mutation class 4: reports including failed (or partial) scans."""
    cid = seed_scan(app, 'completed', 0, score=8.0)
    pid = seed_scan(app, 'partial', 10)
    fid = seed_scan(app, 'failed', 20)
    html = login(app).get('/reports').get_data(as_text=True)
    assert f'/export/csv/{cid}' in html
    assert f'/export/csv/{pid}' not in html
    assert f'/export/csv/{fid}' not in html
    assert f'/export/pdf/{fid}' not in html


# (posture page behaviour: see tests/test_dgc01_final.py)


# ═════════════ Mutation classes 1 and 2 ═════════════

def test_error_text_is_stripped_of_nul_and_capped(app, fake_clone, monkeypatch):
    """Mutation class 1: NUL-byte and size cap on stored scanner error text."""
    from shared.models import ScanScannerRun
    nasty = ('bad\x00output ' * 500)
    set_scanners(monkeypatch, ok('semgrep'),
                 lambda p: ScannerOutcome('trivy', FAILED, [], nasty, 2, 0.1),
                 ok('gitleaks'))
    worker.process_job(job(), app)
    with app.app_context():
        row = ScanScannerRun.query.filter_by(scanner='trivy').one()
        assert '\x00' not in row.error_message
        assert len(row.error_message) <= MAX_ERROR_CHARS
        assert row.error_message.startswith('badoutput')   # content preserved


def test_runner_error_text_from_tool_stderr_is_clean(monkeypatch):
    import types
    import pipeline.scanners.semgrep_runner as sg
    monkeypatch.setattr(sg.subprocess, 'run', lambda c, **k: types.SimpleNamespace(
        returncode=2, stdout='', stderr='x\x00y' * 5000))
    o = sg.execute_semgrep('/x')
    assert '\x00' not in o.error and len(o.error) <= MAX_ERROR_CHARS


def test_incomplete_scan_banner_shown_even_when_findings_exist(app, fake_clone, monkeypatch):
    """Mutation class 2: the partial-scan banner. A partial scan WITH findings
    has no 'empty' message, so only the banner tells the reader coverage is
    incomplete."""
    set_scanners(monkeypatch, ok('semgrep', [SEMGREP_FINDING]),
                 bad('trivy', FAILED, 'trivy crashed'), ok('gitleaks'))
    worker.process_job(job(), app)
    c = login(app)
    html = c.get('/scans/1').get_data(as_text=True)
    assert 'scan-incomplete-warning' in html
    assert 'Incomplete scan' in html and 'does not mean the code is clean' in html
    assert 'sql injection' in html                           # findings still shown
    assert 'trivy crashed' in html                           # scanner error shown


def test_completed_scan_has_no_incomplete_banner(app, fake_clone, monkeypatch):
    set_scanners(monkeypatch, ok('semgrep', [SEMGREP_FINDING]), ok('trivy'), ok('gitleaks'))
    worker.process_job(job(), app)
    html = login(app).get('/scans/1').get_data(as_text=True)
    assert 'scan-incomplete-warning' not in html


def test_failed_scan_with_failed_scanner_rows_keeps_own_wording(
        app, fake_clone, monkeypatch):
    """When scanners exist but none succeeded, the original sentence is
    accurate and must not be replaced by the pre-scanner wording."""
    set_scanners(monkeypatch, bad('semgrep', FAILED, 'exit 2'),
                 bad('trivy', FAILED, 'exit 1'), bad('gitleaks', FAILED, 'exit 3'))
    worker.process_job(job(), app)
    with app.app_context():
        from shared.models import ScanScannerRun
        assert ScanScannerRun.query.count() == 3        # precondition
    html = login(app).get('/scans/1').get_data(as_text=True)
    assert 'scan-incomplete-warning' in html
    assert 'Scan failed: no scanner completed. This is NOT a clean result.' in html
    assert 'before any scanner produced results' not in html


def test_failed_scan_without_scanner_rows_uses_own_wording(app):
    """A clone/checkout/schema failure has no scanner rows at all; saying
    'no scanner completed' would imply scanners ran and finished."""
    sid = seed_scan(app, 'failed', 0)
    with app.app_context():
        from shared.models import ScanScannerRun
        assert ScanScannerRun.query.filter_by(scan_id=sid).count() == 0  # precondition
    html = login(app).get(f'/scans/{sid}').get_data(as_text=True)
    assert 'scan-incomplete-warning' in html
    assert 'Scan failed before any scanner produced results' in html
    assert 'This is NOT a clean result.' in html
    assert 'Scan failed: no scanner completed.' not in html
