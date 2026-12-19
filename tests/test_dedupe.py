"""Patch 21: cross-scanner duplicate linking and its user-visible effects.

All database work here is SQLite-only.  No scanner binary, network or real
repository is used.  Existing tests are deliberately left untouched.
"""
import csv
import io
import re
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from flask import Flask
from reportlab import rl_config

from dashboard.app import create_app
from dashboard.exports import generate_csv, generate_pdf
from pipeline import dedupe, worker
from pipeline.scanners import registry
from shared.cwe import normalize_cwe
from shared.models import Finding, Repo, Scan, User, db


# ─────────────────────────── normalize_cwe ───────────────────────────

def test_normalize_cwe_accepts_all_documented_shapes():
    assert normalize_cwe('CWE-78') == 'CWE-78'
    assert normalize_cwe('CWE-78: Improper Neutralization') == 'CWE-78'
    assert normalize_cwe(78) == 'CWE-78'
    assert normalize_cwe('78') == 'CWE-78'
    assert normalize_cwe({'id': 78}) == 'CWE-78'
    assert normalize_cwe({'id': 'CWE-89'}) == 'CWE-89'
    assert normalize_cwe(['CWE-89', 78, {'id': 78}]) == 'CWE-78,CWE-89'
    assert normalize_cwe(['CWE-100', 'CWE-78', 'CWE-100']) == 'CWE-78,CWE-100'


def test_normalize_cwe_is_total_for_malformed_input():
    class Hostile:
        def __str__(self):
            raise RuntimeError('no string for you')

    for value in (None, '', '   ', 'nonsense', 'CWE-', 'CWE-0', 'CWE--78',
                  -1, 0, 1_000_000, True, False, object(), Hostile(),
                  ['CWE-78', 'bad'], ['CWE-78', None], {}, {'name': 'CWE-78'},
                  {'id': ['78']}, {'id': Hostile()}):
        assert normalize_cwe(value) is None, value


# ─────────────────────────── pure dedupe ───────────────────────────

def f(fid, tool, rule='R', path='app.py', line=7, severity=5.0,
      cwe=None, duplicate_of_id=None):
    return SimpleNamespace(
        id=fid, tool=tool, rule_id=rule, file_path=path, line_number=line,
        normalized_severity=severity, cwe=cwe,
        duplicate_of_id=duplicate_of_id,
    )


def test_sast_requires_different_tools_same_location_and_cwe_overlap():
    a = f(1, 'semgrep', severity=8.5, cwe='CWE-78')
    b = f(2, 'bandit', severity=5.0, cwe='CWE-78,CWE-89')
    assert dedupe.plan_duplicates([a, b]) == {2: 1}

    # No CWE on either side: no conservative merge.
    assert dedupe.plan_duplicates([
        f(1, 'semgrep'), f(2, 'bandit')]) == {}
    # Disjoint CWE sets: no merge.
    assert dedupe.plan_duplicates([
        f(1, 'semgrep', cwe='CWE-78'),
        f(2, 'bandit', cwe='CWE-89')]) == {}
    # Different line: no merge.
    assert dedupe.plan_duplicates([
        f(1, 'semgrep', cwe='CWE-78'),
        f(2, 'bandit', line=8, cwe='CWE-78')]) == {}
    # Same tool: never merge.
    assert dedupe.plan_duplicates([
        f(1, 'semgrep', cwe='CWE-78'),
        f(2, 'semgrep', severity=2.0, cwe='CWE-78')]) == {}
    # Secrets: never merge.
    assert dedupe.plan_duplicates([
        f(1, 'gitleaks', cwe='CWE-78'),
        f(2, 'bandit', cwe='CWE-78')]) == {}


def test_sca_matches_package_and_upper_cased_rule_across_different_tools(monkeypatch):
    specs = (SimpleNamespace(id='trivy', category='sca'),
             SimpleNamespace(id='sca_other', category='sca'))
    monkeypatch.setattr(registry, 'list_scanners', lambda: specs)
    a = f(1, 'trivy', rule='cve-2026-0001', path='flask', line=None,
          cwe=None)
    b = f(2, 'sca_other', rule='CVE-2026-0001', path='flask', line=None,
          severity=2.0, cwe=None)
    assert dedupe.plan_duplicates([a, b]) == {2: 1}
    assert dedupe.plan_duplicates([
        a, f(2, 'sca_other', rule='CVE-2026-0002', path='flask',
             line=None)]) == {}


def test_survivor_is_highest_severity_then_registry_then_lowest_id(monkeypatch):
    specs = (SimpleNamespace(id='semgrep', category='sast'),
             SimpleNamespace(id='bandit', category='sast'))
    monkeypatch.setattr(registry, 'list_scanners', lambda: specs)

    high_id = f(9, 'bandit', severity=8.5, cwe='CWE-78')
    low_id = f(1, 'semgrep', severity=2.0, cwe='CWE-78')
    assert dedupe.plan_duplicates([high_id, low_id]) == {1: 9}

    # Severity tie: earlier registry entry wins, even with a higher id.
    a = f(20, 'semgrep', severity=5.0, cwe='CWE-78')
    b = f(2, 'bandit', severity=5.0, cwe='CWE-78')
    assert dedupe.plan_duplicates([a, b]) == {2: 20}

    # Same tool is never merged, even at equal severity.
    a = f(20, 'semgrep', severity=5.0, cwe='CWE-78')
    b = f(2, 'semgrep', severity=5.0, cwe='CWE-78')
    assert dedupe.plan_duplicates([a, b]) == {}


def test_group_of_three_distinct_tools_points_to_one_survivor(monkeypatch):
    specs = (SimpleNamespace(id='semgrep', category='sast'),
             SimpleNamespace(id='bandit', category='sast'),
             SimpleNamespace(id='third_sast', category='sast'))
    monkeypatch.setattr(registry, 'list_scanners', lambda: specs)
    rows = [
        f(1, 'semgrep', severity=5.0, cwe='CWE-78'),
        f(2, 'third_sast', severity=7.0, cwe='CWE-78'),
        f(3, 'bandit', severity=8.5, cwe='CWE-78'),
    ]
    assert dedupe.plan_duplicates(rows) == {1: 3, 2: 3}


def test_same_tool_extras_are_never_linked_indirectly(monkeypatch):
    specs = (SimpleNamespace(id='semgrep', category='sast'),
             SimpleNamespace(id='bandit', category='sast'))
    monkeypatch.setattr(registry, 'list_scanners', lambda: specs)
    rows = [
        f(1, 'semgrep', severity=8.5, cwe='CWE-78'),
        f(2, 'semgrep', severity=5.0, cwe='CWE-78'),
        f(3, 'bandit', severity=2.0, cwe='CWE-78'),
    ]
    links = dedupe.plan_duplicates(rows)
    assert links == {3: 1}
    survivors = {row.id for row in rows if row.id not in links}
    assert survivors == {1, 2}


def test_plan_duplicates_is_pure_idempotent_and_never_chains():
    rows = [f(1, 'semgrep', severity=8.5, cwe='CWE-78'),
            f(2, 'bandit', severity=5.0, cwe='CWE-78')]
    snapshot = [(row.id, row.duplicate_of_id) for row in rows]
    first = dedupe.plan_duplicates(rows)
    assert first == {2: 1}
    assert [(row.id, row.duplicate_of_id) for row in rows] == snapshot
    assert dedupe.plan_duplicates(rows) == first

    rows[1].duplicate_of_id = first[2]
    assert dedupe.plan_duplicates(rows) == {}
    assert rows[1].duplicate_of_id == 1


# ─────────────────────────── worker integration ───────────────────────────

def _tiny_app():
    application = Flask(__name__)
    application.config.update(
        SQLALCHEMY_DATABASE_URI='sqlite://',
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SECRET_KEY='test',
        WTF_CSRF_ENABLED=False,
    )
    db.init_app(application)
    return application


def _seed_scan(application, commit_hash='a' * 40):
    repo = Repo(name='r', github_url='https://github.com/o/r.git')
    scan = Scan(repo=repo, commit_hash=commit_hash, status='completed',
                started_at=datetime.utcnow() - timedelta(minutes=1),
                completed_at=datetime.utcnow())
    db.session.add_all([repo, scan])
    db.session.commit()
    return scan


def _normal_findings():
    return [
        dict(tool='semgrep', rule_id='python.lang.security.audit.subprocess',
             file_path='app.py', line_number=4, message='shell=True',
             raw_severity='ERROR', normalized_severity=8.5,
             confidence_label='Confirmed', confidence_score=9.0,
             cwe='CWE-78'),
        dict(tool='bandit', rule_id='B602', file_path='app.py', line_number=4,
             message='subprocess with shell', raw_severity='HIGH',
             normalized_severity=5.0, confidence_label='Confirmed',
             confidence_score=8.0, cwe='CWE-78'),
        dict(tool='gitleaks', rule_id='aws-token', file_path='config.py',
             line_number=9, message='secret', raw_severity='HIGH',
             normalized_severity=7.5, confidence_label='Confirmed',
             confidence_score=8.0),
    ]


def test_worker_saves_both_rows_sets_one_link_and_stores_cwe():
    application = _tiny_app()
    with application.app_context():
        db.create_all()
        scan = _seed_scan(application)
        saved = worker.save_findings_to_db(db, scan.id, _normal_findings(), 0.0)
        rows = Finding.query.filter_by(scan_id=scan.id).all()
        assert len(rows) == 3 == len(saved)
        links = [row for row in rows if row.duplicate_of_id is not None]
        assert len(links) == 1
        assert links[0].tool == 'bandit'
        survivor = db.session.get(Finding, links[0].duplicate_of_id)
        assert survivor.tool == 'semgrep'
        assert survivor.duplicate_of_id is None
        assert {row.cwe for row in rows if row.tool in ('semgrep', 'bandit')} \
            == {'CWE-78'}
        assert all(row.cwe is None for row in rows if row.tool == 'gitleaks')


def test_worker_dedupe_exception_is_logged_but_scan_succeeds(monkeypatch, caplog):
    def boom(*_args, **_kwargs):
        raise RuntimeError('dedupe exploded')

    monkeypatch.setattr(dedupe, 'apply_duplicate_links', boom)
    application = _tiny_app()
    with application.app_context():
        db.create_all()
        scan = _seed_scan(application)
        saved = worker.save_findings_to_db(db, scan.id, _normal_findings(), 0.0)
        rows = Finding.query.filter_by(scan_id=scan.id).all()
        assert len(saved) == len(rows) == 3
        assert all(row.duplicate_of_id is None for row in rows)
    assert 'dedupe exploded' in caplog.text


def test_re_running_save_step_never_creates_duplicate_chains():
    application = _tiny_app()
    with application.app_context():
        db.create_all()
        scan = _seed_scan(application)
        worker.save_findings_to_db(db, scan.id, _normal_findings(), 0.0)
        worker.save_findings_to_db(db, scan.id, _normal_findings(), 0.0)
        rows = Finding.query.filter_by(scan_id=scan.id).all()
        assert len(rows) == 6
        linked = [row for row in rows if row.duplicate_of_id is not None]
        assert len(linked) == 2
        survivor_ids = {row.id for row in rows if row.duplicate_of_id is None}
        assert all(row.duplicate_of_id in survivor_ids for row in linked)


# ─────────────────────────── UI / counts / exports ───────────────────────────

def _ui_app(duplicate_count=1):
    import os
    old = os.environ.get('DATABASE_URL')
    os.environ['DATABASE_URL'] = 'sqlite://'
    application = create_app()
    os.environ.pop('DATABASE_URL', None)
    if old is not None:
        os.environ['DATABASE_URL'] = old
    application.config.update(TESTING=True)
    with application.app_context():
        db.session.remove()
        db.engine.dispose()
        db.drop_all()
        db.create_all()
        users = [User(username='user_a'), User(username='user_b')]
        for user in users:
            user.set_password('unused')
        db.session.add_all(users)
        db.session.flush()
        repos = [Repo(name='repo_a',
                      github_url='https://github.com/o/repo_a.git',
                      owner_id=users[0].id),
                 Repo(name='repo_b',
                      github_url='https://github.com/o/repo_b.git',
                      owner_id=users[1].id)]
        db.session.add_all(repos)
        db.session.commit()

        scans = []
        for index, (user, repo) in enumerate(zip(users, repos)):
            scan = Scan(repo=repo, status='completed',
                        commit_hash=f'{index + 1}' * 40,
                        started_at=datetime(2026, 1, 1) + timedelta(minutes=index),
                        completed_at=datetime(2026, 1, 1, 0, 1) + timedelta(minutes=index),
                        triggered_by_user_id=user.id, trigger_source='webhook')
            db.session.add(scan)
            db.session.flush()
            scans.append(scan)

        # User A has one problem reported by two tools (plus extra duplicates).
        first = None
        for i in range(duplicate_count + 1):
            row = Finding(scan_id=scans[0].id,
                          tool='semgrep' if i == 0 else 'bandit',
                          rule_id='RULE-A' if i == 0 else 'B602',
                          file_path='app.py', line_number=4,
                          message=f'finding A{i}', raw_severity='ERROR',
                          normalized_severity=8.5 if i == 0 else 5.0,
                          confidence_label='Confirmed', confidence_score=9.0,
                          cwe='CWE-78')
            db.session.add(row)
            db.session.flush()
            if i == 0:
                first = row
            else:
                row.duplicate_of_id = first.id
        # User B has one unrelated finding and no duplicates.
        db.session.add(Finding(
            scan_id=scans[1].id, tool='semgrep', rule_id='RULE-B',
            file_path='other.py', line_number=2, message='finding B',
            raw_severity='ERROR', normalized_severity=8.5,
            confidence_label='Confirmed', confidence_score=9.0))
        db.session.commit()
        data = {'user_a': users[0].id, 'user_b': users[1].id,
                'scan_a': scans[0].id, 'scan_b': scans[1].id,
                'survivor': first.id}
    return application, data


def _client(application, user_id):
    client = application.test_client()
    with client.session_transaction() as sess:
        sess['_user_id'] = str(user_id)
        sess['_fresh'] = True
    return client


def _html(client, path, **query):
    response = client.get(path, query_string=query or None)
    assert response.status_code == 200, path
    return response.get_data(as_text=True)


def test_findings_page_hides_duplicates_and_validated_param_reveals_them():
    application, data = _ui_app(1)
    client = _client(application, data['user_a'])
    hidden = _html(client, '/findings')
    assert 'Duplicate of #' not in hidden
    assert 'Showing 1–1 of 1' in hidden
    assert 'Also found by BANDIT' in hidden

    shown = _html(client, '/findings', show_duplicates='1')
    assert 'Duplicate of #%d' % data['survivor'] in shown
    assert 'Showing 1–2 of 2' in shown

    invalid = _html(client, '/findings', show_duplicates='maybe')
    assert 'Duplicate of #' not in invalid
    assert 'Showing 1–1 of 1' in invalid


def test_scan_detail_hides_duplicates_and_tool_filter_uses_shown_rows():
    application, data = _ui_app(1)
    client = _client(application, data['user_a'])
    path = '/scans/%d' % data['scan_a']
    assert 'Showing 1–1 of 1' in _html(client, path)
    assert 'No results' in _html(client, path, tool='bandit')
    shown = _html(client, path, show_duplicates='true', tool='bandit')
    assert 'Duplicate of #%d' % data['survivor'] in shown


def test_user_as_duplicates_do_not_affect_user_b_counts():
    application, data = _ui_app(2)
    client_a = _client(application, data['user_a'])
    client_b = _client(application, data['user_b'])
    assert 'Showing 1–1 of 1' in _html(client_a, '/findings')
    html_b = _html(client_b, '/findings')
    assert 'Showing 1–1 of 1' in html_b
    assert 'RULE-B' in html_b
    assert 'Duplicate of #' not in html_b
    assert 'Also found by' not in html_b

    dashboard_b = _html(client_b, '/dashboard')
    assert 'criticalCount' in dashboard_b or 'Posture' in dashboard_b


def _select_statements(application, client, path, **query):
    statements = []

    def listener(_conn, _cursor, statement, _params, _context, _executemany):
        if statement.lstrip().upper().startswith('SELECT'):
            statements.append(statement)

    with application.app_context():
        engine = db.engine
        sa.event.listen(engine, 'before_cursor_execute', listener)
        try:
            assert client.get(path, query_string=query or None).status_code == 200
        finally:
            sa.event.remove(engine, 'before_cursor_execute', listener)
    return statements


def test_findings_query_count_is_flat_with_three_vs_thirty_duplicates():
    small_app, small_data = _ui_app(3)
    large_app, large_data = _ui_app(30)
    small = len(_select_statements(
        small_app, _client(small_app, small_data['user_a']), '/findings'))
    large = len(_select_statements(
        large_app, _client(large_app, large_data['user_a']), '/findings'))
    assert large <= small + 2, (small, large)

    statements = _select_statements(
        large_app, _client(large_app, large_data['user_a']), '/findings')
    grouped = [s for s in statements
               if 'GROUP BY' in s.upper() and 'duplicate_of_id' in s.lower()]
    assert len(grouped) == 1, statements


def test_exports_exclude_duplicate_rows_without_changing_columns(monkeypatch):
    monkeypatch.setattr(rl_config, 'pageCompression', 0)
    application, data = _ui_app(1)
    with application.app_context():
        scan = db.session.get(Scan, data['scan_a'])
        findings = Finding.query.filter_by(scan_id=scan.id).all()
        assert len(findings) == 2

        csv_data = generate_csv(scan, findings).getvalue().decode('utf-8-sig')
        rows = list(csv.DictReader(io.StringIO(csv_data)))
        finding_rows = [r for r in rows if r['Record Type'] == 'FINDING']
        assert len(finding_rows) == 1
        assert set(rows[0]) == {
            'Scan ID', 'Repository', 'Commit Hash', 'Scan Date', 'Tool',
            'Rule ID', 'File Path', 'Line Number', 'Severity (Raw)',
            'Severity (0-10)', 'Confidence Label', 'Confidence Score',
            'Message', 'Record Type', 'Scan Status', 'Coverage',
            'Scanner Status', 'Scanner Retained Findings',
            'Scanner Raw Findings', 'Scanner Error',
        }

        pdf_data = generate_pdf(scan, findings).getvalue().decode('latin-1')
        assert 'finding A0' in pdf_data
        assert 'finding A1' not in pdf_data
        assert 'Total Findings' in pdf_data


def test_normalized_parser_adds_cwe_only_when_reported():
    from pipeline.scanners.parser import normalize_bandit, normalize_semgrep

    semgrep = normalize_semgrep([{
        'check_id': 'rule', 'path': 'app.py', 'start': {'line': 4},
        'extra': {'message': 'x', 'severity': 'ERROR',
                  'metadata': {'cwe': 'CWE-78: Bad shell'}},
    }])
    assert semgrep[0]['cwe'] == 'CWE-78'
    plain = normalize_semgrep([{
        'check_id': 'rule', 'path': 'app.py', 'start': {'line': 4},
        'extra': {'message': 'x', 'severity': 'ERROR'},
    }])
    assert 'cwe' not in plain[0]

    bandit = normalize_bandit([{
        'test_id': 'B602', 'filename': 'app.py', 'line_number': 4,
        'issue_text': 'x', 'issue_severity': 'HIGH',
        'issue_cwe': {'id': 78, 'name': 'Improper Neutralization'},
    }])
    assert bandit[0]['cwe'] == 'CWE-78'
    assert set(bandit[0]) == {
        'tool', 'rule_id', 'file_path', 'line_number', 'message',
        'raw_severity', 'normalized_severity', 'cwe',
    }
