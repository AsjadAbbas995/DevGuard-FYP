"""Patch 21a: tests that close mutation/coverage gaps identified in Patch 21.

SQLite-only. No network. No scanner binaries. Does not modify existing tests.
"""
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from flask import Flask

from dashboard.app import create_app
from pipeline import worker
from pipeline.posture_score import calculate_posture_score
from shared.models import Finding, PostureScore, Repo, Scan, User, db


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
    # One duplicate pair: semgrep survivor (8.5), bandit duplicate (5.0), same CWE.
    # Plus one unrelated gitleaks finding.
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


def test_d_mutant_posture_uses_canonical_only_through_worker_process_job(monkeypatch, tmp_path):
    """Kills D/D2: posture score must use canonical survivors only."""
    import os
    from pipeline import git_ops, scan_engine

    old = os.environ.get('DATABASE_URL')
    os.environ['DATABASE_URL'] = 'sqlite://'
    try:
        application = create_app()
    finally:
        os.environ.pop('DATABASE_URL', None)
        if old is not None:
            os.environ['DATABASE_URL'] = old
    application.config.update(TESTING=True)

    findings = _normal_findings()
    canonical = [f for f in findings if f['tool'] != 'bandit']
    # calculate_posture_score expects Finding-like objects
    def as_obj(d):
        return SimpleNamespace(confidence_label=d.get('confidence_label'),
                               normalized_severity=d.get('normalized_severity'))
    canonical_score, _ = calculate_posture_score([as_obj(f) for f in canonical])
    all_score, _ = calculate_posture_score([as_obj(f) for f in findings])
    # Explicit expected numbers: high=8.5 deducts 1.0, high=7.5 deducts 1.0, medium=5.0 deducts 0.5
    assert canonical_score == 8.0
    assert all_score == 7.5
    assert canonical_score != all_score

    outcomes = {n: SimpleNamespace(status='success', error=None, exit_code=0, duration_seconds=0.1)
                for n in ['semgrep','bandit','gitleaks']}
    fake_scan_result = SimpleNamespace(
        findings=list(findings), overall_status='completed', outcomes=outcomes)

    monkeypatch.setattr(git_ops, 'checkout_commit', lambda *a, **k: None)
    monkeypatch.setattr(worker, 'checkout_commit', lambda *a, **k: None)
    monkeypatch.setattr(scan_engine, 'run_scanners_detailed', lambda *a, **k: fake_scan_result, raising=False)
    monkeypatch.setattr(worker, 'run_scanners_detailed', lambda *a, **k: fake_scan_result, raising=False)
    import git
    monkeypatch.setattr(git.Repo, 'clone_from', staticmethod(lambda *a, **k: SimpleNamespace()))
    import shared.validators as v
    monkeypatch.setattr(worker, 'validate_repo_name', lambda x: x, raising=False)
    monkeypatch.setattr(worker, 'validate_clone_url', lambda x: x, raising=False)
    monkeypatch.setattr(worker, 'validate_commit_hash', lambda x: x, raising=False)
    monkeypatch.setattr(v, 'validate_repo_name', lambda x: x, raising=False)
    monkeypatch.setattr(v, 'validate_clone_url', lambda x: x, raising=False)
    monkeypatch.setattr(v, 'validate_commit_hash', lambda x: x, raising=False)

    with application.app_context():
        db.session.remove(); db.engine.dispose(); db.drop_all(); db.create_all()
        user = User(username='u'); user.set_password('x')
        db.session.add(user); db.session.commit()
        repo = Repo(name='r', github_url='https://github.com/o/r.git', owner_id=user.id)
        db.session.add(repo); db.session.commit()
        scan = Scan(repo_id=repo.id, status='queued', commit_hash='a'*40,
                    triggered_by_user_id=user.id, trigger_source='manual')
        db.session.add(scan); db.session.commit()
        job = {'repo_id': repo.id, 'repo_name': repo.name,
               'repo_url': 'https://github.com/o/r.git', 'commit_hash': 'a'*40,
               'config': {'severity_threshold': 0.0},
               'triggered_by_user_id': user.id, 'trigger_source': 'manual'}
        worker.process_job(job, application)
        scan_row = Scan.query.filter_by(repo_id=repo.id).order_by(Scan.id.desc()).first()
        assert scan_row is not None
        assert scan_row.status == 'completed', scan_row.status
        ps = PostureScore.query.filter_by(scan_id=scan_row.id).first()
        assert ps is not None
        assert ps.score == canonical_score
        assert ps.score != all_score


def _ui_app_multi():
    """Build UI app with controlled duplicate layout for G and I."""
    import os
    old = os.environ.get('DATABASE_URL')
    os.environ['DATABASE_URL'] = 'sqlite://'
    try:
        application = create_app()
    finally:
        os.environ.pop('DATABASE_URL', None)
        if old is not None:
            os.environ['DATABASE_URL'] = old
    application.config.update(TESTING=True)
    with application.app_context():
        db.session.remove(); db.engine.dispose(); db.drop_all(); db.create_all()
        user = User(username='u'); user.set_password('x')
        db.session.add(user); db.session.flush()
        repo_a = Repo(name='repo_a', github_url='https://github.com/o/a.git', owner_id=user.id)
        repo_b = Repo(name='repo_b', github_url='https://github.com/o/b.git', owner_id=user.id)
        db.session.add_all([repo_a, repo_b]); db.session.flush()
        scan_a = Scan(repo=repo_a, status='completed', commit_hash='1'*40,
                      started_at=datetime(2026,1,1), completed_at=datetime(2026,1,1,0,1),
                      triggered_by_user_id=user.id, trigger_source='webhook')
        scan_b = Scan(repo=repo_b, status='completed', commit_hash='2'*40,
                      started_at=datetime(2026,1,2), completed_at=datetime(2026,1,2,0,1),
                      triggered_by_user_id=user.id, trigger_source='webhook')
        db.session.add_all([scan_a, scan_b]); db.session.flush()

        # Scan A: 2 canonical survivors, each with 3 duplicates => 8 raw rows, 2 canonical.
        for i in range(2):
            surv = Finding(scan_id=scan_a.id, tool='semgrep', rule_id=f'A{i}',
                           file_path=f'a{i}.py', line_number=1, message='m',
                           raw_severity='ERROR', normalized_severity=8.5,
                           confidence_label='Confirmed', confidence_score=9.0,
                           cwe='CWE-78')
            db.session.add(surv); db.session.flush()
            for j in range(3):
                db.session.add(Finding(scan_id=scan_a.id, tool='bandit', rule_id=f'B{i}{j}',
                                       file_path=f'a{i}.py', line_number=1, message='m',
                                       raw_severity='HIGH', normalized_severity=5.0,
                                       confidence_label='Confirmed', confidence_score=8.0,
                                       cwe='CWE-78', duplicate_of_id=surv.id))
        # Scan B: 5 canonical rows, no duplicates => 5 raw, 5 canonical.
        for i in range(5):
            db.session.add(Finding(scan_id=scan_b.id, tool='semgrep', rule_id=f'C{i}',
                                   file_path=f'b{i}.py', line_number=1, message='m',
                                   raw_severity='ERROR', normalized_severity=8.5,
                                   confidence_label='Confirmed', confidence_score=9.0))
        # Scan C (zero-canonical except? no - should have zero-canonical?):
        # create scan_c where all rows are duplicates of scan_a? impossible cross-scan.
        # instead create scan_c with 1 canonical row so it appears; and also create scan_d with no findings.
        scan_c = Scan(repo=repo_a, status='completed', commit_hash='3'*40,
                      started_at=datetime(2026,1,3), completed_at=datetime(2026,1,3,0,1),
                      triggered_by_user_id=user.id, trigger_source='webhook')
        scan_d = Scan(repo=repo_b, status='completed', commit_hash='4'*40,
                      started_at=datetime(2026,1,4), completed_at=datetime(2026,1,4,0,1),
                      triggered_by_user_id=user.id, trigger_source='webhook')
        db.session.add_all([scan_c, scan_d]); db.session.flush()
        db.session.add(Finding(scan_id=scan_c.id, tool='semgrep', rule_id='D0',
                               file_path='d.py', line_number=1, message='m',
                               raw_severity='ERROR', normalized_severity=8.5,
                               confidence_label='Confirmed', confidence_score=9.0))
        # scan_d has no findings at all - must still appear in scans list.
        db.session.commit()
        data = {'user': user.id, 'scan_a': scan_a.id, 'scan_b': scan_b.id, 'scan_c': scan_c.id, 'scan_d': scan_d.id}
    return application, data


def _client(application, user_id):
    client = application.test_client()
    with client.session_transaction() as sess:
        sess['_user_id'] = str(user_id)
        sess['_fresh'] = True
    return client


def _html(client, path, **query):
    response = client.get(path, query_string=query or None)
    assert response.status_code == 200, (path, response.status_code)
    return response.get_data(as_text=True)


def test_g_mutant_scans_most_findings_and_totals_use_canonical_only():
    application, data = _ui_app_multi()
    client = _client(application, data['user'])
    page = _html(client, '/scans', sort='most_findings')
    # Scan B has 5 canonical, Scan A has 2 canonical but 8 raw. B must rank above A.
    pos_b = page.find('2222222')
    pos_a = page.find('1111111')
    assert pos_b != -1 and pos_a != -1
    assert pos_b < pos_a, 'scan B (5 canonical) should rank before scan A (2 canonical, 8 raw)'
    # scan_d has zero findings and must still appear.
    assert '4444444' in page


def test_dashboard_kpi_totals_use_canonical_counts_not_raw():
    """Dashboard donut/KPI numbers must reflect canonical counts, differ from raw."""
    application, data = _ui_app_multi()
    # Make scan_a the latest completed scan by started_at so dashboard shows its findings.
    with application.app_context():
        from shared.finding_queries import canonical_findings
        scan_a = db.session.get(Scan, data['scan_a'])
        scan_a.started_at = datetime(2026, 1, 5)
        scan_a.completed_at = datetime(2026, 1, 5, 0, 1)
        db.session.commit()
        raw = Finding.query.filter_by(scan_id=data['scan_a']).count()
        canon = canonical_findings(Finding.query.filter_by(scan_id=data['scan_a'])).count()
        assert raw == 8
        assert canon == 2
    client = _client(application, data['user'])
    dash = _html(client, '/dashboard')
    # Real dashboard.html elements:
    # <span class="donut-total">{{ total_findings }}</span>
    # <span class="stat-number">{{ critical_count }}</span> (KPI card)
    # severity legend <strong>{{ critical_count }}</strong>
    # real elements: donut total and severity legend strongs
    assert '<span class="donut-total">2</span>' in dash
    assert '<span class="donut-total">8</span>' not in dash
    assert '<li><span class="legend-sq critical"></span><span>Critical</span><strong>0</strong></li>' in dash
    assert '<li><span class="legend-sq high"></span><span>High</span><strong>2</strong></li>' in dash
    assert '<li><span class="legend-sq medium"></span><span>Medium</span><strong>0</strong></li>' in dash
    assert '<li><span class="legend-sq low"></span><span>Low</span><strong>0</strong></li>' in dash
    # KPI cards: critical 0, high 2
    assert '<span class="kpi-dot critical" aria-hidden="true"></span>\n        <span class="stat-number">0</span>' in dash
    assert '<span class="kpi-dot high" aria-hidden="true"></span>\n        <span class="stat-number">2</span>' in dash


def _ui_app_survivors(survivor_count, dups_per_survivor=1):
    import os
    old = os.environ.get('DATABASE_URL')
    os.environ['DATABASE_URL'] = 'sqlite://'
    try:
        application = create_app()
    finally:
        os.environ.pop('DATABASE_URL', None)
        if old is not None:
            os.environ['DATABASE_URL'] = old
    application.config.update(TESTING=True)
    with application.app_context():
        db.session.remove(); db.engine.dispose(); db.drop_all(); db.create_all()
        user = User(username='u'); user.set_password('x')
        db.session.add(user); db.session.flush()
        repo = Repo(name='r', github_url='https://github.com/o/r.git', owner_id=user.id)
        db.session.add(repo); db.session.flush()
        scan = Scan(repo=repo, status='completed', commit_hash='1'*40,
                    started_at=datetime(2026,1,1), completed_at=datetime(2026,1,1,0,1),
                    triggered_by_user_id=user.id, trigger_source='webhook')
        db.session.add(scan); db.session.flush()
        for i in range(survivor_count):
            surv = Finding(scan_id=scan.id, tool='semgrep', rule_id=f'R{i}',
                           file_path=f'f{i}.py', line_number=1, message='m',
                           raw_severity=8.5, confidence_label='Confirmed',
                           confidence_score=9.0, cwe='CWE-78')
            db.session.add(surv); db.session.flush()
            for j in range(dups_per_survivor):
                db.session.add(Finding(scan_id=scan.id, tool='bandit', rule_id=f'B{i}{j}',
                                       file_path=f'f{i}.py', line_number=1, message='m',
                                       raw_severity=5.0, confidence_label='Confirmed',
                                       confidence_score=8.0, cwe='CWE-78',
                                       duplicate_of_id=surv.id))
        db.session.commit()
        return application, user.id


def _select_statements(application, client, path, **query):
    statements = []
    def before(conn, cursor, statement, parameters, context, executemany):
        if statement.lstrip().upper().startswith('SELECT'):
            statements.append(statement)
    with application.app_context():
        sa.event.listen(db.engine, 'before_cursor_execute', before)
        try:
            resp = client.get(path, query_string=query or None)
            assert resp.status_code == 200
        finally:
            sa.event.remove(db.engine, 'before_cursor_execute', before)
    return statements


def test_i_mutant_also_found_by_is_one_grouped_query_across_many_survivors():
    small_app, small_user = _ui_app_survivors(3, dups_per_survivor=2)
    large_app, large_user = _ui_app_survivors(10, dups_per_survivor=2)
    small_stmts = _select_statements(small_app, _client(small_app, small_user), '/findings')
    large_stmts = _select_statements(large_app, _client(large_app, large_user), '/findings')
    assert len(large_stmts) <= len(small_stmts) + 2, (len(small_stmts), len(large_stmts))
    dup_lookup = [s for s in large_stmts if 'duplicate_of_id' in s.lower() and 'group by' in s.lower()]
    assert len(dup_lookup) == 1, f'expected 1 grouped duplicate lookup, got {len(dup_lookup)}: {dup_lookup}'


def test_a2_same_tool_extras_stay_canonical_no_same_tool_link(monkeypatch):
    """Kills A2: only Bandit-vs-best-Semgrep link exists; second Semgrep stays canonical."""
    from pipeline import dedupe
    from pipeline.scanners import registry

    specs = (SimpleNamespace(id='semgrep', category='sast'),
             SimpleNamespace(id='bandit', category='sast'))
    monkeypatch.setattr(registry, 'list_scanners', lambda: specs)

    rows = [
        SimpleNamespace(id=1, tool='semgrep', rule_id='S1', file_path='app.py',
                        line_number=7, normalized_severity=8.5, cwe='CWE-78', duplicate_of_id=None),
        SimpleNamespace(id=2, tool='semgrep', rule_id='S2', file_path='app.py',
                        line_number=7, normalized_severity=5.0, cwe='CWE-78', duplicate_of_id=None),
        SimpleNamespace(id=3, tool='bandit', rule_id='B602', file_path='app.py',
                        line_number=7, normalized_severity=7.0, cwe='CWE-78', duplicate_of_id=None),
    ]
    links = dedupe.plan_duplicates(rows)
    # Bandit should link to best Semgrep (id 1, higher severity than id2? 8.5 vs 5.0; bandit 7.0).
    # Survivor among representatives (best per tool): semgrep rep is id1 (8.5), bandit rep is id3 (7.0) -> survivor id1.
    assert links == {3: 1}
    # Second semgrep must remain canonical - no same-tool link.
    assert 2 not in links
    assert 2 not in links.values()
    survivors = {r.id for r in rows if r.id not in links}
    assert survivors == {1, 2}
