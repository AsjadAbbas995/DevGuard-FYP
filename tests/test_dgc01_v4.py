"""
DG-C01 v4: retained/raw CSV columns and findings link (mutation gaps),
existing-schema column migration with an explicit UNKNOWN legacy state,
CSV scanner-error retention, CSV formula-injection neutralisation and
accurate schema notices. Assertions are on stored rows, rendered cells and
parsed CSV; migration is exercised against real SQLite files.
SQLite only: PostgreSQL is not available here and was NOT executed.
"""
import csv
import io
import logging
import os
import threading

import pytest
import sqlalchemy as sa

import pipeline.worker as worker
import shared.schema as schema
from pipeline.scanners.outcome import FAILED, TIMEOUT
from tests.test_scanner_outcomes import (
    ok, bad, set_scanners, job, fake_clone, app, SEMGREP_FINDING,
)
from tests.test_dgc01_corrections import login, seed_scan
from tests.test_dgc01_final import sg, table_cells, add_finding, row_for


def parse(resp):
    text = resp.get_data().decode('utf-8-sig')
    return list(csv.DictReader(io.StringIO(text))), text


def scanner_row(rows, tool):
    return [r for r in rows if r['Record Type'] == 'SCANNER' and r['Tool'] == tool.upper()][0]


# ═════════ mutation gap 1: CSV retained/raw must not be swappable ═════════

def test_csv_retained_and_raw_are_in_their_own_columns(app, fake_clone, monkeypatch):
    # raw 5 (ERROR, WARNING, 3x INFO); threshold 5.0 keeps ERROR+WARNING => retained 2
    set_scanners(monkeypatch,
                 ok('semgrep', [sg('a', 'ERROR'), sg('b', 'WARNING'),
                                sg('c', 'INFO'), sg('d', 'INFO'), sg('e', 'INFO')]),
                 ok('trivy'), ok('gitleaks'))
    worker.process_job(job(severity_threshold=5.0), app)
    rows, _ = parse(login(app).get('/export/csv/1'))
    r = scanner_row(rows, 'semgrep')
    assert r['Scanner Retained Findings'] == '2'
    assert r['Scanner Raw Findings'] == '5'
    assert r['Scanner Retained Findings'] != r['Scanner Raw Findings']
    for f in (x for x in rows if x['Record Type'] == 'FINDING'):    # same on finding rows
        assert (f['Scanner Retained Findings'], f['Scanner Raw Findings']) == ('2', '5')


# ═════════ mutation gap 2: findings link targets the SCAN id ═════════

def test_findings_link_uses_scan_id_not_finding_id(app):
    s1 = seed_scan(app, 'completed', 0, score=8.0)
    s2 = seed_scan(app, 'completed', 10, score=8.0)
    for i in range(3):                       # finding ids 1..3 belong to scan 1
        add_finding(app, s1, f'rule-a{i}')
    add_finding(app, s2, 'rule-target')      # finding id 4 belongs to scan 2
    from shared.models import Finding
    with app.app_context():
        fid = Finding.query.filter_by(rule_id='rule-target').one().id
    assert fid != s2 and fid != s1 and s2 != s1
    html = login(app).get('/findings').get_data(as_text=True)
    row = row_for(html, 'rule-target')
    assert f'href="/scans/{s2}"' in row
    assert f'/scans/{fid}"' not in row and f'/scans/{s1}"' not in row


# ═════════ schema migration ═════════

def legacy_app(tmp_path, with_table=True, name='legacy.db'):
    """DB created before raw_finding_count existed: scan_scanner_runs WITHOUT
    that column, holding rows."""
    from flask import Flask
    from shared.models import db, Repo, Scan, ScanScannerRun
    a = Flask(__name__, template_folder=os.path.join(
        os.path.dirname(os.path.dirname(__file__)), 'dashboard', 'templates'))
    a.config.update(SQLALCHEMY_DATABASE_URI=f'sqlite:///{tmp_path / name}',
                    SECRET_KEY='k', SQLALCHEMY_TRACK_MODIFICATIONS=False)
    db.init_app(a)
    a.config['DG_LEGACY'] = True
    with a.app_context():
        others = [t for t in db.metadata.sorted_tables if t.name != 'scan_scanner_runs']
        db.metadata.create_all(db.engine, tables=others)
        r = Repo(name='old', github_url='https://github.com/o/old.git')
        db.session.add(r); db.session.commit()
        db.session.add(Scan(repo_id=r.id, commit_hash='a' * 40, status='completed'))
        db.session.commit()
        if with_table:
            ScanScannerRun.__table__.create(bind=db.engine)
            with db.engine.begin() as c:
                c.execute(sa.text('ALTER TABLE scan_scanner_runs DROP COLUMN raw_finding_count'))
                c.execute(sa.text(
                    "INSERT INTO scan_scanner_runs (scan_id, scanner, status, error_message,"
                    " exit_code, duration_seconds, finding_count) VALUES "
                    "(1,'semgrep','success',NULL,0,1.5,7),"
                    "(1,'trivy','timeout','slow',NULL,300.0,0),"
                    "(1,'gitleaks','success',NULL,0,0.2,0)"))
            assert 'raw_finding_count' not in {
                c['name'] for c in sa.inspect(db.engine).get_columns('scan_scanner_runs')}
    schema._ensured.clear()
    return a


def legacy_dashboard(tmp_path, monkeypatch):
    """The real dashboard app pointed at the legacy database file."""
    legacy_app(tmp_path)
    monkeypatch.setenv('DATABASE_URL', f'sqlite:///{tmp_path / "legacy.db"}')
    monkeypatch.setenv('SECRET_KEY', 'k')
    from dashboard.app import create_app
    schema._ensured.clear()
    return create_app()


def dump(db):
    with db.engine.connect() as c:
        return [tuple(r) for r in c.execute(sa.text(
            'SELECT id, scan_id, scanner, status, error_message, exit_code,'
            ' duration_seconds, finding_count FROM scan_scanner_runs ORDER BY id'))]


def test_existing_table_missing_column_is_detected_and_added(tmp_path):
    from shared.models import db
    a = legacy_app(tmp_path)
    with a.app_context():
        before = dump(db)
        assert schema.ensure_schema(db) is True
        cols = {c['name'] for c in sa.inspect(db.engine).get_columns('scan_scanner_runs')}
        assert 'raw_finding_count' in cols
        assert dump(db) == before                            # every existing value preserved
        assert len(before) == 3


def test_legacy_rows_get_unknown_not_zero(tmp_path):
    from shared.models import db
    a = legacy_app(tmp_path)
    with a.app_context():
        schema.ensure_schema(db)
        with db.engine.connect() as c:
            vals = [r[0] for r in c.execute(sa.text(
                'SELECT raw_finding_count FROM scan_scanner_runs'))]
        assert vals == [None, None, None]                    # NULL = unknown


def test_migration_is_idempotent_and_never_rewrites_data(tmp_path):
    from shared.models import db
    a = legacy_app(tmp_path)
    with a.app_context():
        schema.ensure_schema(db)
        with db.engine.begin() as c:                         # a real raw count recorded later
            c.execute(sa.text('UPDATE scan_scanner_runs SET raw_finding_count=9 WHERE id=1'))
        before = dump(db)
        schema._ensured.clear()
        assert schema.ensure_schema(db) is False             # column exists: no-op
        schema._ensured.clear()
        assert schema.ensure_schema(db) is False
        assert dump(db) == before
        with db.engine.connect() as c:
            assert c.execute(sa.text(
                'SELECT raw_finding_count FROM scan_scanner_runs WHERE id=1')).scalar() == 9


def test_existing_complete_table_is_left_alone(tmp_path):
    from shared.models import db, ScanScannerRun
    a = legacy_app(tmp_path, with_table=False)
    with a.app_context():
        ScanScannerRun.__table__.create(bind=db.engine)
        db.session.add(ScanScannerRun(scan_id=1, scanner='semgrep', status='success',
                                      finding_count=2, raw_finding_count=4))
        db.session.commit()
        assert schema.ensure_schema(db) is False
        r = ScanScannerRun.query.one()
        assert (r.finding_count, r.raw_finding_count) == (2, 4)


def test_fresh_database_creates_complete_table(tmp_path):
    from shared.models import db
    a = legacy_app(tmp_path, with_table=False, name='fresh.db')
    with a.app_context():
        assert not sa.inspect(db.engine).has_table('scan_scanner_runs')
        assert schema.ensure_schema(db) is True
        cols = {c['name'] for c in sa.inspect(db.engine).get_columns('scan_scanner_runs')}
        assert {'finding_count', 'raw_finding_count', 'error_message'} <= cols
        assert schema.ensure_schema(db) is False


def test_concurrent_initialisation_of_legacy_table(tmp_path):
    from shared.models import db
    a = legacy_app(tmp_path)
    errors, results = [], []
    barrier = threading.Barrier(6)

    def run():
        try:
            with a.app_context():
                barrier.wait()
                results.append(schema.ensure_schema(db))
        except Exception as e:                               # pragma: no cover
            errors.append(e)

    ts = [threading.Thread(target=run) for _ in range(6)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert errors == []
    assert results.count(True) == 1                          # exactly one performed the upgrade
    with a.app_context():
        assert 'raw_finding_count' in {
            c['name'] for c in sa.inspect(db.engine).get_columns('scan_scanner_runs')}
        assert len(dump(db)) == 3


def test_two_processes_style_race_second_add_column_is_tolerated(tmp_path, monkeypatch):
    """Another process adds the column between our inspect and our ALTER."""
    from shared.models import db
    a = legacy_app(tmp_path)
    real_begin = sa.engine.Engine.begin

    def racing_begin(self, *x, **k):
        with real_begin(self) as c:                          # the "other process"
            c.execute(sa.text('ALTER TABLE scan_scanner_runs ADD COLUMN raw_finding_count INTEGER'))
        return real_begin(self, *x, **k)

    with a.app_context():
        monkeypatch.setattr(sa.engine.Engine, 'begin', racing_begin)
        schema.ensure_schema(db)                             # our ALTER fails; re-check passes
        monkeypatch.undo()
        assert len(dump(db)) == 3


def test_migration_failure_raises_schema_mismatch_and_changes_nothing(tmp_path, monkeypatch, caplog):
    from shared.models import db
    a = legacy_app(tmp_path)

    class Denied(sa.exc.OperationalError):
        pass

    real_begin = sa.engine.Engine.begin

    def deny(self, *x, **k):
        raise sa.exc.OperationalError(
            'ALTER', {}, Exception('permission denied for user dgadmin password=hunter2'))

    with a.app_context():
        before = dump(db)
        monkeypatch.setattr(sa.engine.Engine, 'begin', deny)
        with caplog.at_level(logging.ERROR):
            with pytest.raises(schema.SchemaUpgradeError) as ei:
                schema.ensure_schema(db)
        monkeypatch.undo()
        assert ei.value.kind == 'schema_mismatch'
        assert 'hunter2' not in str(ei.value) and 'dgadmin' not in str(ei.value)
        assert 'permission denied' in caplog.text               # detail kept in the log
        assert 'raw_finding_count' not in {
            c['name'] for c in sa.inspect(db.engine).get_columns('scan_scanner_runs')}
        assert dump(db) == before
        assert db.engine not in schema._ensured              # not cached as healthy; retried later
        assert schema.ensure_schema(db) is True              # and succeeds once permitted


def test_missing_table_failure_kind(tmp_path, monkeypatch):
    from shared.models import db
    a = legacy_app(tmp_path, with_table=False)
    monkeypatch.setattr(sa.Table, 'create', lambda self, bind=None, checkfirst=False, **k: (
        _ for _ in ()).throw(sa.exc.OperationalError('CREATE', {}, Exception('denied'))))
    with a.app_context():
        with pytest.raises(schema.SchemaUpgradeError) as ei:
            schema.ensure_schema(db)
        assert ei.value.kind == 'missing_table'


def test_general_database_failure_kind(tmp_path, monkeypatch):
    from shared.models import db
    a = legacy_app(tmp_path)

    def boom(*x, **k):
        raise sa.exc.OperationalError('PRAGMA', {}, Exception('disk I/O error'))

    with a.app_context():
        monkeypatch.setattr(sa, 'inspect', boom)
        with pytest.raises(schema.SchemaUpgradeError) as ei:
            schema.ensure_schema(db)
        assert ei.value.kind == 'database_error'


# ═════════ legacy unknown is never zero (UI + CSV) ═════════

def test_legacy_unknown_is_shown_as_unknown_not_zero(tmp_path, monkeypatch):
    a = legacy_dashboard(tmp_path, monkeypatch)      # page load performs the upgrade
    c = login(a)
    html = c.get('/scans/1').get_data(as_text=True)
    sem, gl = table_cells(html, 'SEMGREP'), table_cells(html, 'GITLEAKS')
    assert sem[2:4] == ['unknown', 'unknown']                # NOT '7' / '0'
    assert gl[2:4] == ['unknown', 'unknown']                 # a legacy "0" must not read as zero
    assert table_cells(html, 'TRIVY')[2:4] == ['—', '—']
    rows, _ = parse(c.get('/export/csv/1'))
    r = scanner_row(rows, 'semgrep')
    assert r['Scanner Retained Findings'] == 'unknown' and r['Scanner Raw Findings'] == 'unknown'


def test_new_runs_after_migration_record_real_raw_counts(tmp_path, monkeypatch):
    import git
    from shared.models import db, ScanScannerRun
    a = legacy_app(tmp_path)
    monkeypatch.setattr(worker, 'CLONE_BASE_DIR', str(tmp_path / 'scans'))
    monkeypatch.setattr(git.Repo, 'clone_from', staticmethod(
        lambda url, path, *x, **k: os.makedirs(os.path.join(path, '.git'))))
    monkeypatch.setattr(worker, 'checkout_commit',
                        lambda clone_path, commit_hash: None)
    set_scanners(monkeypatch, ok('semgrep', [sg('a'), sg('b', 'INFO')]),
                 bad('trivy', FAILED, 'x'), ok('gitleaks'))
    worker.process_job(job(severity_threshold=5.0), a)
    with a.app_context():
        new = {r.scanner: r for r in ScanScannerRun.query.filter(ScanScannerRun.id > 3)}
        assert (new['semgrep'].finding_count, new['semgrep'].raw_finding_count) == (1, 2)
        assert new['gitleaks'].raw_finding_count == 0        # a genuine zero, recorded
        assert new['trivy'].raw_finding_count is None        # failed scanner: unknown
        assert len(dump(db)) == 6                            # legacy rows still there
        assert dump(db)[:3][0][7] == 7                       # and unchanged


# ═════════ schema notices ═════════

@pytest.mark.parametrize('kind,needle', [
    ('missing_table', 'table is missing'),
    ('schema_mismatch', 'missing a required column'),
    ('database_error', 'database error'),
])
def test_notice_wording_matches_failure(app, monkeypatch, caplog, kind, needle):
    sid = seed_scan(app, 'completed', 0, score=8.0)

    def fail(db):
        try:
            raise sa.exc.OperationalError('X', {}, Exception(
                'FATAL password authentication failed postgresql://u:s3cret@db/x'))
        except Exception as cause:
            raise schema.SchemaUpgradeError(kind) from cause

    monkeypatch.setattr('shared.schema.ensure_schema', fail)
    with caplog.at_level(logging.ERROR):
        html = login(app).get(f'/scans/{sid}').get_data(as_text=True)
    assert needle in html
    assert 'database upgrade could not be completed' not in html   # old generic wording gone
    assert 's3cret' not in html and 'postgresql://' not in html
    assert 's3cret' in caplog.text                            # diagnostic detail stays in logs only


def test_unexpected_exception_gets_generic_database_notice(app, monkeypatch):
    sid = seed_scan(app, 'completed', 0, score=8.0)
    monkeypatch.setattr('shared.schema.ensure_schema',
                        lambda db: (_ for _ in ()).throw(RuntimeError('secret-internal')))
    html = login(app).get(f'/scans/{sid}').get_data(as_text=True)
    assert 'database error' in html and 'secret-internal' not in html


# ═════════ CSV scanner errors ═════════

def test_csv_successful_scanner_has_empty_error(app, fake_clone, monkeypatch):
    set_scanners(monkeypatch, ok('semgrep', [SEMGREP_FINDING]), ok('trivy'), ok('gitleaks'))
    worker.process_job(job(), app)
    rows, _ = parse(login(app).get('/export/csv/1'))
    for r in rows:
        assert r['Scanner Error'] == ''


def test_csv_failed_scanner_error_is_retained(app, fake_clone, monkeypatch):
    set_scanners(monkeypatch, ok('semgrep'), bad('trivy', TIMEOUT, 'timed out after 300s'), ok('gitleaks'))
    worker.process_job(job(), app)
    rows, _ = parse(login(app).get('/export/csv/1'))
    r = scanner_row(rows, 'trivy')
    assert r['Scanner Status'] == 'timeout' and r['Scanner Error'] == 'timed out after 300s'
    assert scanner_row(rows, 'semgrep')['Scanner Error'] == ''


def test_csv_partial_scan_errors_only_on_failed_scanners(app, fake_clone, monkeypatch):
    set_scanners(monkeypatch, ok('semgrep', [SEMGREP_FINDING]),
                 bad('trivy', FAILED, 'trivy exploded'), bad('gitleaks', FAILED, 'gitleaks exploded'))
    worker.process_job(job(), app)
    rows, _ = parse(login(app).get('/export/csv/1'))
    errs = {r['Tool']: r['Scanner Error'] for r in rows if r['Record Type'] == 'SCANNER'}
    assert errs == {'SEMGREP': '', 'TRIVY': 'trivy exploded', 'GITLEAKS': 'gitleaks exploded'}
    assert all(r['Scan Status'] == 'partial' for r in rows)


def test_csv_missing_scanner_record_for_a_finding(app):
    sid = seed_scan(app, 'completed', 0, score=8.0)
    add_finding(app, sid, 'orphan', 'semgrep')               # finding but no ScanScannerRun
    rows, _ = parse(login(app).get(f'/export/csv/{sid}'))
    assert rows[0]['Scanner Status'] == 'unknown (no scanner record)'
    assert [r['Record Type'] for r in rows] == ['FINDING', 'SCAN']
    assert rows[1]['Scanner Status'] == 'unknown (no scanner records)'


def test_csv_keeps_schema_notice_when_scanner_rows_unavailable(app, monkeypatch):
    sid = seed_scan(app, 'completed', 0, score=8.0)
    monkeypatch.setattr('shared.schema.ensure_schema', lambda db: (_ for _ in ()).throw(
        schema.SchemaUpgradeError('schema_mismatch')))
    rows, _ = parse(login(app).get(f'/export/csv/{sid}'))
    assert rows[-1]['Record Type'] == 'SCAN'
    assert 'missing a required column' in rows[-1]['Scanner Error']   # not silently dropped


def test_csv_error_with_commas_quotes_newlines_round_trips(app, fake_clone, monkeypatch):
    msg = 'bad, "quoted" value\nsecond line, with comma\r\nthird'
    set_scanners(monkeypatch, ok('semgrep'), bad('trivy', FAILED, msg), ok('gitleaks'))
    worker.process_job(job(), app)
    rows, text = parse(login(app).get('/export/csv/1'))
    assert scanner_row(rows, 'trivy')['Scanner Error'] == msg
    assert len(rows) == 3                                    # embedded newlines did not split rows
    assert '"bad, ""quoted"" value' in text                  # RFC 4180 quoting


# ═════════ CSV formula injection ═════════

from dashboard.exports import csv_safe

@pytest.mark.parametrize('raw', [
    '=1+1', '+1+1', '-1+1', '@SUM(A1)', "=cmd|' /C calc'!A0",
    ' =1+1', '   +x', '\t=1+1', '\r=1+1', '\n=1+1', '\x01=1', '\x1f@x', ' =1',
    '﻿=1', '　-1',
])
def test_csv_safe_neutralises_formula_prefixes(raw):
    out = csv_safe(raw)
    assert out == "'" + raw


@pytest.mark.parametrize('raw', [
    'ordinary', 'a=b', 'x+y', 'path/to/file.py', 'e-mail', '', ' ', 'semgrep', '12', 'unknown',
    "'=already text", 'line1\n=not first',
])
def test_csv_safe_leaves_ordinary_values_alone(raw):
    assert csv_safe(raw) == raw


@pytest.mark.parametrize('num', [0, 7, -3, 2.5, -0.5, None])
def test_csv_safe_does_not_touch_non_strings(num):
    assert csv_safe(num) is num or csv_safe(num) == num


def test_exported_csv_neutralises_untrusted_fields_and_keeps_numbers(app, fake_clone, monkeypatch):
    evil = {'check_id': '=HYPERLINK("http://evil")', 'path': '-rf/../x.py', 'start': {'line': 3},
            'extra': {'message': '@SUM(1+1)', 'severity': 'ERROR'}}
    set_scanners(monkeypatch, ok('semgrep', [evil]),
                 bad('trivy', FAILED, '=cmd|\' /C calc\'!A0'),
                 bad('gitleaks', FAILED, '  +1+1 failed'))
    worker.process_job(job(), app)
    resp = login(app).get('/export/csv/1')
    rows, text = parse(resp)
    f = [r for r in rows if r['Record Type'] == 'FINDING'][0]
    assert f['Rule ID'].startswith("'=")
    assert f['File Path'].startswith("'-")
    assert f['Message'] == "'@SUM(1+1)"
    assert scanner_row(rows, 'trivy')['Scanner Error'] == "'=cmd|' /C calc'!A0"
    assert scanner_row(rows, 'gitleaks')['Scanner Error'] == "'  +1+1 failed"
    # numbers untouched
    assert f['Line Number'] == '3' and f['Severity (0-10)'] == '8.5'
    assert f['Scanner Retained Findings'] == '1' and f['Scanner Raw Findings'] == '1'
    # no serialized cell anywhere starts with a formula trigger
    for line in csv.reader(io.StringIO(text)):
        for cell in line:
            assert not cell.lstrip(' \t\r\n\x01\x1f\xa0　﻿')[:1] in ('=', '+', '-', '@') or cell == ''


def test_exported_csv_unknown_legacy_values_not_mangled(tmp_path, monkeypatch):
    a = legacy_dashboard(tmp_path, monkeypatch)
    rows, _ = parse(login(a).get('/export/csv/1'))
    assert scanner_row(rows, 'trivy')['Scanner Error'] == 'slow'


def test_csv_finding_rows_carry_schema_notice_when_scanner_rows_unavailable(app, monkeypatch):
    sid = seed_scan(app, 'completed', 0, score=8.0)
    add_finding(app, sid, 'r1', 'semgrep')
    monkeypatch.setattr('shared.schema.ensure_schema', lambda db: (_ for _ in ()).throw(
        schema.SchemaUpgradeError('missing_table')))
    rows, _ = parse(login(app).get(f'/export/csv/{sid}'))
    f = [r for r in rows if r['Record Type'] == 'FINDING'][0]
    assert f['Scanner Status'] == 'unknown (no scanner record)'
    assert 'table is missing' in f['Scanner Error']
