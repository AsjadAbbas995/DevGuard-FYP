"""
DG-C01 regression tests: a failed / missing / timed-out / unparseable scanner
must never be recorded as a clean scan.

Deterministic: subprocess.run is replaced by fakes, git clone is replaced,
the database is in-memory SQLite. No scanner binary and no network needed.
"""
import json
import os
import re
import subprocess
import tempfile
import types

import pytest

import pipeline.scan_engine as engine
import pipeline.worker as worker
import pipeline.scanners.semgrep_runner as sg
import pipeline.scanners.trivy_runner as tv
import pipeline.scanners.gitleaks_runner as gl
from pipeline.scanners.outcome import (
    ScannerOutcome, SUCCESS, FAILED, TIMEOUT, NOT_INSTALLED, SKIPPED,
    PARSE_FAILED,
)
from tests.conftest import VALID_SHA

ALL_ON = {'run_semgrep': True, 'run_trivy': True, 'run_gitleaks': True,
          'severity_threshold': 0.0}

SEMGREP_FINDING = {'check_id': 'py.sqli', 'path': 'app.py',
                   'start': {'line': 3},
                   'extra': {'message': 'sql injection', 'severity': 'ERROR'}}
TRIVY_FINDING = {'VulnerabilityID': 'CVE-2024-0001', 'Severity': 'HIGH',
                 'PkgName': 'flask', 'Title': 'bad'}
GITLEAKS_FINDING = {'RuleID': 'aws-key', 'File': '.env', 'StartLine': 1,
                    'Description': 'AWS key'}


def proc(rc=0, out='', err=''):
    return types.SimpleNamespace(returncode=rc, stdout=out, stderr=err)


def semgrep_json(results=(), errors=()):
    return json.dumps({'results': list(results), 'errors': list(errors)})


def fake_run_writing(flag, rc=0, content=None, err=''):
    """subprocess.run fake for tools that write a report to a path argument.
    content=None -> the tool writes nothing."""
    def run(cmd, **kw):
        if content is not None:
            path = cmd[cmd.index(flag) + 1]
            with open(path, 'w', encoding='utf-8') as fh:
                fh.write(content)
        return proc(rc, '', err)
    return run


def raising(exc):
    def run(cmd, **kw):
        raise exc
    return run


def ok(name, raw=()):
    return lambda repo_path: ScannerOutcome(name, SUCCESS, list(raw), None, 0, 0.1)


def bad(name, status=FAILED, msg='boom'):
    return lambda repo_path: ScannerOutcome(name, status, [], msg, 2, 0.1)


def set_scanners(monkeypatch, semgrep, trivy, gitleaks):
    monkeypatch.setattr(engine, '_SCANNERS', (
        ('semgrep',  'run_semgrep',  semgrep,  engine.normalize_semgrep),
        ('trivy',    'run_trivy',    trivy,    engine.normalize_trivy),
        ('gitleaks', 'run_gitleaks', gitleaks, engine.normalize_gitleaks),
    ))


# ───────────────────── runner level ─────────────────────

def test_semgrep_clean_and_findings(monkeypatch):
    monkeypatch.setattr(sg.subprocess, 'run',
                        lambda c, **k: proc(0, semgrep_json()))
    o = sg.execute_semgrep('/x')
    assert (o.status, o.findings, o.exit_code) == (SUCCESS, [], 0)
    monkeypatch.setattr(sg.subprocess, 'run',
                        lambda c, **k: proc(1, semgrep_json([SEMGREP_FINDING])))
    assert sg.execute_semgrep('/x').findings == [SEMGREP_FINDING]


@pytest.mark.parametrize('runner,mod,patchfn,expected', [
    ('execute_semgrep', sg, raising(subprocess.TimeoutExpired('semgrep', 1)), TIMEOUT),
    ('execute_trivy', tv, raising(subprocess.TimeoutExpired('trivy', 1)), TIMEOUT),
    ('execute_gitleaks', gl, raising(subprocess.TimeoutExpired('gitleaks', 1)), TIMEOUT),
    ('execute_semgrep', sg, raising(FileNotFoundError()), NOT_INSTALLED),
    ('execute_trivy', tv, raising(FileNotFoundError()), NOT_INSTALLED),
    ('execute_gitleaks', gl, raising(FileNotFoundError()), NOT_INSTALLED),
    ('execute_semgrep', sg, raising(PermissionError('denied')), FAILED),
])
def test_timeout_and_not_installed_are_explicit(monkeypatch, runner, mod,
                                                patchfn, expected):
    monkeypatch.setattr(mod.subprocess, 'run', patchfn)
    o = getattr(mod, runner)('/x')
    assert o.status == expected and o.findings == [] and o.error


def test_semgrep_failures_are_never_clean(monkeypatch):
    cases = [
        (proc(2, '', ''), PARSE_FAILED),                    # crash, no usable output
        (proc(2, semgrep_json(errors=[{'level': 'error', 'message': 'bad path'}])), FAILED),
        (proc(7, semgrep_json(errors=[{'level': 'error'}])), FAILED),
        (proc(0, semgrep_json(errors=[{'level': 'error', 'message': 'x'}])), FAILED),  # JSON error array, rc 0
        (proc(0, ''), PARSE_FAILED),                        # no output
        (proc(0, 'not json{'), PARSE_FAILED),               # malformed JSON
        (proc(0, '{"version": "1"}'), PARSE_FAILED),        # no results list
        (proc(0, '[]'), PARSE_FAILED),
    ]
    for completed, expected in cases:
        monkeypatch.setattr(sg.subprocess, 'run', lambda c, _p=completed, **k: _p)
        o = sg.execute_semgrep('/x')
        assert o.status == expected, (completed, o)
        assert o.findings == []


def test_semgrep_warn_level_errors_do_not_fail_the_scan(monkeypatch):
    monkeypatch.setattr(sg.subprocess, 'run', lambda c, **k: proc(
        0, semgrep_json([SEMGREP_FINDING], [{'level': 'warn', 'message': 'parse'}])))
    assert sg.execute_semgrep('/x').status == SUCCESS


def test_trivy_outcomes(monkeypatch):
    clean = json.dumps({'SchemaVersion': 2})
    findings = json.dumps({'Results': [{'Vulnerabilities': [TRIVY_FINDING]}]})
    for content, rc, expected, n in [
        (clean, 0, SUCCESS, 0),
        (findings, 0, SUCCESS, 1),
        (findings, 1, FAILED, 0),                  # non-zero exit with output
        (None, 0, PARSE_FAILED, 0),                # nothing written
        ('', 0, PARSE_FAILED, 0),                  # empty report
        ('{bad', 0, PARSE_FAILED, 0),              # malformed JSON
        ('[]', 0, PARSE_FAILED, 0),                # wrong JSON shape
        (json.dumps({'Results': 'x'}), 0, PARSE_FAILED, 0),
    ]:
        monkeypatch.setattr(tv.subprocess, 'run',
                            fake_run_writing('--output', rc, content, 'err'))
        o = tv.execute_trivy('/x')
        assert o.status == expected, (content, rc, o)
        assert len(o.findings) == n


def test_gitleaks_outcomes(monkeypatch):
    for content, rc, expected, n in [
        ('[]', 0, SUCCESS, 0),
        ('null', 0, SUCCESS, 0),
        (json.dumps([GITLEAKS_FINDING]), 0, SUCCESS, 1),
        (json.dumps([GITLEAKS_FINDING]), 1, FAILED, 0),
        (None, 0, PARSE_FAILED, 0),
        ('', 0, PARSE_FAILED, 0),
        ('{bad', 0, PARSE_FAILED, 0),
        ('{"a": 1}', 0, PARSE_FAILED, 0),
    ]:
        monkeypatch.setattr(gl.subprocess, 'run',
                            fake_run_writing('--report-path', rc, content))
        o = gl.execute_gitleaks('/x')
        assert o.status == expected, (content, rc, o)
        assert len(o.findings) == n


def test_stale_output_from_earlier_run_is_never_ingested(monkeypatch, tmp_path):
    monkeypatch.setattr(tempfile, 'tempdir', str(tmp_path))
    stale_trivy = tmp_path / 'trivy_output.json'
    stale_gl = tmp_path / 'gitleaks_output.json'
    stale_trivy.write_text(json.dumps({'Results': [{'Vulnerabilities': [TRIVY_FINDING]}]}))
    stale_gl.write_text(json.dumps([GITLEAKS_FINDING]))

    monkeypatch.setattr(tv.subprocess, 'run', fake_run_writing('--output', 0, None))
    monkeypatch.setattr(gl.subprocess, 'run', fake_run_writing('--report-path', 0, None))
    t, g = tv.execute_trivy('/x'), gl.execute_gitleaks('/x')

    assert (t.status, t.findings) == (PARSE_FAILED, [])
    assert (g.status, g.findings) == (PARSE_FAILED, [])
    assert stale_trivy.exists() and stale_gl.exists()      # not touched either


def test_report_paths_are_unique_and_removed(monkeypatch, tmp_path):
    monkeypatch.setattr(tempfile, 'tempdir', str(tmp_path))
    seen = []

    def run(cmd, **kw):
        path = cmd[cmd.index('--output') + 1]
        seen.append(path)
        open(path, 'w').write('{}')
        return proc(0)

    monkeypatch.setattr(tv.subprocess, 'run', run)
    tv.execute_trivy('/x'); tv.execute_trivy('/x')
    assert seen[0] != seen[1]
    assert not any(os.path.exists(p) for p in seen)
    assert list(tmp_path.iterdir()) == []


# ───────────────────── engine level ─────────────────────

def test_all_success_empty_is_completed(monkeypatch):
    set_scanners(monkeypatch, ok('semgrep'), ok('trivy'), ok('gitleaks'))
    r = engine.run_scanners_detailed('/x', ALL_ON)
    assert r.overall_status == 'completed' and r.findings == []


def test_all_success_with_findings(monkeypatch):
    set_scanners(monkeypatch, ok('semgrep', [SEMGREP_FINDING]),
                 ok('trivy', [TRIVY_FINDING]), ok('gitleaks', [GITLEAKS_FINDING]))
    r = engine.run_scanners_detailed('/x', ALL_ON)
    assert r.overall_status == 'completed'
    assert {f['tool'] for f in r.findings} == {'semgrep', 'trivy', 'gitleaks'}


@pytest.mark.parametrize('status', [FAILED, TIMEOUT, NOT_INSTALLED, PARSE_FAILED])
def test_one_scanner_not_successful_is_partial_and_findings_survive(monkeypatch, status):
    set_scanners(monkeypatch, ok('semgrep', [SEMGREP_FINDING]),
                 bad('trivy', status), ok('gitleaks', [GITLEAKS_FINDING]))
    r = engine.run_scanners_detailed('/x', ALL_ON)
    assert r.overall_status == 'partial'
    assert r.outcomes['trivy'].status == status
    assert {f['tool'] for f in r.findings} == {'semgrep', 'gitleaks'}


def test_all_fail_is_failed(monkeypatch):
    set_scanners(monkeypatch, bad('semgrep'), bad('trivy', TIMEOUT),
                 bad('gitleaks', NOT_INSTALLED))
    r = engine.run_scanners_detailed('/x', ALL_ON)
    assert r.overall_status == 'failed' and r.findings == []


def test_no_scanners_enabled_is_failed_never_clean(monkeypatch):
    called = []
    spy = lambda n: (lambda p: called.append(n))
    set_scanners(monkeypatch, spy('s'), spy('t'), spy('g'))
    cfg = {'run_semgrep': False, 'run_trivy': False, 'run_gitleaks': False}
    r = engine.run_scanners_detailed('/x', cfg)
    assert called == []
    assert r.overall_status == 'failed'
    assert all(o.status == SKIPPED for o in r.outcomes.values())


def test_disabled_scanner_is_skipped_not_failed(monkeypatch):
    set_scanners(monkeypatch, ok('semgrep'), bad('trivy'), ok('gitleaks'))
    r = engine.run_scanners_detailed('/x', dict(ALL_ON, run_trivy=False))
    assert r.outcomes['trivy'].status == SKIPPED
    assert r.overall_status == 'completed'


def test_scanner_exception_becomes_failed_outcome(monkeypatch):
    def boom(p):
        raise RuntimeError('crash')
    set_scanners(monkeypatch, boom, ok('trivy'), ok('gitleaks'))
    r = engine.run_scanners_detailed('/x', ALL_ON)
    assert r.outcomes['semgrep'].status == FAILED
    assert 'crash' in r.outcomes['semgrep'].error
    assert r.overall_status == 'partial'


def test_normalization_failure_is_parse_failed_and_isolated(monkeypatch):
    # semgrep raw entry that normalize_semgrep cannot handle (not a dict)
    set_scanners(monkeypatch, ok('semgrep', ['garbage']), ok('trivy', [TRIVY_FINDING]),
                 ok('gitleaks'))
    r = engine.run_scanners_detailed('/x', ALL_ON)
    assert r.outcomes['semgrep'].status == PARSE_FAILED
    assert r.overall_status == 'partial'
    assert [f['tool'] for f in r.findings] == ['trivy']


def test_failed_outcome_cannot_carry_findings():
    o = ScannerOutcome('trivy', FAILED, [TRIVY_FINDING], 'x')
    assert o.findings == []


# ───────────────────── worker / database level ─────────────────────

@pytest.fixture
def app():
    from dashboard.app import create_app
    from shared.models import db
    app = create_app()
    with app.app_context():
        db.create_all()
    return app


@pytest.fixture
def fake_clone(monkeypatch, tmp_path):
    import git
    monkeypatch.setattr(worker, 'CLONE_BASE_DIR', str(tmp_path / 'tmp_scans'))

    def fake_clone_from(url, path, *a, **kw):
        os.makedirs(os.path.join(path, '.git'))

    monkeypatch.setattr(git.Repo, 'clone_from', staticmethod(fake_clone_from))
    # The fake clone is an empty .git dir: a real checkout cannot work here.
    # New tests that exercise checkout use the real function explicitly.
    monkeypatch.setattr(worker, 'checkout_commit',
                        lambda clone_path, commit_hash: None)


def job(**cfg):
    return {'repo_name': 'my-project',
            'repo_url': 'https://github.com/octocat/my-project.git',
            'commit_hash': VALID_SHA, 'config': dict(ALL_ON, **cfg)}


def run_job(app, cfg=None):
    from shared.models import Scan, ScanScannerRun, Finding, PostureScore
    worker.process_job(job(**(cfg or {})), app)
    with app.app_context():
        scan = Scan.query.order_by(Scan.id.desc()).first()
        return (scan.status,
                {r.scanner: (r.status, r.finding_count, r.error_message)
                 for r in ScanScannerRun.query.filter_by(scan_id=scan.id)},
                Finding.query.filter_by(scan_id=scan.id).count(),
                PostureScore.query.filter_by(scan_id=scan.id).count())


def test_worker_completed_clean_scan_has_score_and_runs(app, fake_clone, monkeypatch):
    set_scanners(monkeypatch, ok('semgrep'), ok('trivy'), ok('gitleaks'))
    status, runs, nfind, nscore = run_job(app)
    assert status == 'completed' and nfind == 0 and nscore == 1
    assert {r[0] for r in runs.values()} == {SUCCESS}


def test_worker_completed_with_findings(app, fake_clone, monkeypatch):
    set_scanners(monkeypatch, ok('semgrep', [SEMGREP_FINDING]),
                 ok('trivy', [TRIVY_FINDING]), ok('gitleaks', [GITLEAKS_FINDING]))
    status, runs, nfind, nscore = run_job(app)
    assert status == 'completed' and nfind == 3 and nscore == 1
    assert runs['semgrep'][1] == 1


def test_worker_partial_keeps_findings_no_score_records_error(app, fake_clone, monkeypatch):
    set_scanners(monkeypatch, ok('semgrep', [SEMGREP_FINDING]),
                 bad('trivy', TIMEOUT, 'timed out after 300s'), ok('gitleaks'))
    status, runs, nfind, nscore = run_job(app)
    assert status == 'partial'
    assert nfind == 1                    # semgrep finding survived
    assert nscore == 0                   # no normal posture score
    assert runs['trivy'][0] == TIMEOUT and 'timed out' in runs['trivy'][2]


def test_worker_all_fail_is_failed_with_no_score(app, fake_clone, monkeypatch):
    set_scanners(monkeypatch, bad('semgrep'), bad('trivy', NOT_INSTALLED),
                 bad('gitleaks', PARSE_FAILED))
    status, runs, nfind, nscore = run_job(app)
    assert (status, nfind, nscore) == ('failed', 0, 0)
    assert {r[0] for r in runs.values()} == {FAILED, NOT_INSTALLED, PARSE_FAILED}


def test_worker_no_scanner_enabled_is_failed_never_10_of_10(app, fake_clone, monkeypatch):
    set_scanners(monkeypatch, ok('semgrep'), ok('trivy'), ok('gitleaks'))
    status, runs, nfind, nscore = run_job(
        app, {'run_semgrep': False, 'run_trivy': False, 'run_gitleaks': False})
    assert (status, nfind, nscore) == ('failed', 0, 0)
    assert {r[0] for r in runs.values()} == {SKIPPED}


def test_failed_and_partial_scans_never_look_clean_in_ui(app, fake_clone, monkeypatch):
    from shared.models import Scan, User, db
    set_scanners(monkeypatch, ok('semgrep'), bad('trivy'), ok('gitleaks'))
    run_job(app)
    set_scanners(monkeypatch, bad('semgrep'), bad('trivy'), bad('gitleaks'))
    run_job(app)
    with app.app_context():
        ids = {s.status: s.id for s in Scan.query}
        assert set(ids) == {'partial', 'failed'}
        # dashboard "latest completed scan" queries must not pick them up
        assert Scan.query.filter_by(status='completed').count() == 0

    client = app.test_client()
    with client.session_transaction() as sess:
        sess['_user_id'] = '1'
        sess['_fresh'] = True
    with app.app_context():
        u = User(username='u', password_hash='x', is_admin=True)
        db.session.add(u); db.session.commit()
    for status, sid in ids.items():
        html = client.get(f'/scans/{sid}').get_data(as_text=True)
        assert 'not a clean result' in html or 'NOT a clean result' in html
        assert 'No findings for this scan\n' not in html
        assert 'trivy'.upper() in html.upper()


def test_db_error_in_job_rolls_back_and_marks_scan_failed(app, fake_clone, monkeypatch):
    """Previously the handler committed on a poisoned session and the scan
    stayed 'running' forever."""
    from shared.models import Scan
    set_scanners(monkeypatch, ok('semgrep', [SEMGREP_FINDING]), ok('trivy'), ok('gitleaks'))

    def bad_save(db, scan_id, findings, threshold):
        # A genuine database error: NOT NULL violation raised by the
        # database itself at flush, leaving the session needing rollback.
        from shared.models import Finding
        db.session.add(Finding(scan_id=scan_id, tool=None))
        db.session.flush()

    monkeypatch.setattr(worker, 'save_findings_to_db', bad_save)
    worker.process_job(job(), app)
    with app.app_context():
        assert Scan.query.one().status == 'failed'


def test_worker_handles_failure_of_failure_handler(app, fake_clone, monkeypatch):
    from shared.models import Scan
    set_scanners(monkeypatch, ok('semgrep'), ok('trivy'), ok('gitleaks'))
    monkeypatch.setattr(worker, 'save_findings_to_db',
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError('x')))
    worker.process_job(job(), app)           # must not raise
    with app.app_context():
        assert Scan.query.one().status == 'failed'


def test_create_all_adds_runs_table_to_existing_database(tmp_path):
    """Upgrade path: an existing DB without scan_scanner_runs gains it via
    db.create_all() and existing tables are untouched."""
    from flask import Flask
    from shared.models import db, Scan
    import sqlalchemy as sa
    url = f'sqlite:///{tmp_path / "old.db"}'
    eng = sa.create_engine(url)
    with eng.begin() as c:
        c.execute(sa.text('CREATE TABLE marker (id INTEGER PRIMARY KEY)'))
    a = Flask(__name__)
    a.config.update(SQLALCHEMY_DATABASE_URI=url, SQLALCHEMY_TRACK_MODIFICATIONS=False)
    db.init_app(a)
    with a.app_context():
        db.create_all(); db.create_all()          # idempotent
        names = set(sa.inspect(db.engine).get_table_names())
        assert {'scans', 'scan_scanner_runs', 'marker'} <= names


def test_config_save_rejects_no_scanner(app):
    from shared.models import Repo, RepoConfig, User, db
    with app.app_context():
        r = Repo(name='r', github_url='https://github.com/o/r.git',
                 owner_id=1)
        db.session.add(r); db.session.commit()
        rid = r.id
        db.session.add(RepoConfig(repo_id=rid, run_semgrep=True,
                                  run_trivy=False, run_gitleaks=False))
        db.session.add(User(username='u', password_hash='x', is_admin=True))
        db.session.commit()
    client = app.test_client()
    with client.session_transaction() as sess:
        sess['_user_id'] = '1'; sess['_fresh'] = True
    config_page = client.get(f'/repositories/{rid}/config').get_data(as_text=True)
    csrf_match = re.search(r'name="csrf_token" value="([^"]+)"', config_page)
    assert csrf_match is not None
    csrf = csrf_match.group(1)

    resp = client.post(f'/repositories/{rid}/config/save',
                       data={'severity_threshold': '0', 'csrf_token': csrf})
    assert resp.status_code == 302
    with app.app_context():
        cfg = RepoConfig.query.filter_by(repo_id=rid).one()
        assert (cfg.run_semgrep, cfg.run_trivy, cfg.run_gitleaks) == (True, False, False)
    page = client.get(f'/repositories/{rid}/config').get_data(as_text=True)
    assert 'At least one scanner must be enabled' in page
    # a valid save still works
    client.post(f'/repositories/{rid}/config/save',
                data={'run_trivy': 'on', 'severity_threshold': '0',
                      'csrf_token': csrf})
    with app.app_context():
        cfg = RepoConfig.query.filter_by(repo_id=rid).one()
        assert (cfg.run_semgrep, cfg.run_trivy, cfg.run_gitleaks) == (False, True, False)
