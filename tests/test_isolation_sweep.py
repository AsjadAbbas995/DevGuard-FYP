"""Patch 15a: exhaustive SQLite isolation sweep.

No network, no real clone and no PostgreSQL are used. Every id-bearing Flask
rule must hide another user's data from a non-owner while an administrator
can read everything but still cannot write another owner's repository.
"""
import json
import re
from datetime import datetime, timedelta
from urllib.parse import urlparse

import pytest
import sqlalchemy as sa

from dashboard.app import create_app
from shared.models import (
    Finding, PostureScore, Repo, RepoConfig, Scan, ScanScannerRun, User, db,
)

A_USER = 'alice_sweep'
B_USER = 'bob_sweep'
X_USER = 'admin_sweep'
A_REPO_MARKER = 'ALPHA_REPO_MARKER'
A_COMMIT_MARKER = 'AC0FFEE'          # deliberately seven chars: listing shows [:7]
A_COMMIT = A_COMMIT_MARKER + '0' * (40 - len(A_COMMIT_MARKER))
A_FINDING_MARKER = 'ALPHA_FINDING_MARKER'
A_RULE_MARKER = 'ALPHA_RULE_MARKER'
A_PATH_MARKER = 'alpha/MARKER_PATH.py'
B_REPO_MARKER = 'beta-repo-marker'
B_COMMIT = 'BEEFCAFE' + '0' * 32
B_FINDING_MARKER = 'BETA_FINDING_MARKER'
B_RULE_MARKER = 'BETA_RULE_MARKER'
B_PATH_MARKER = 'beta/path.py'

A_MARKERS = (A_USER, A_REPO_MARKER, A_COMMIT_MARKER, A_FINDING_MARKER,
             A_RULE_MARKER, A_PATH_MARKER)

# Every rule with an id parameter MUST appear here. Adding a new id route
# without adding it to this table is an intentional test failure.
ID_ACCESS_RULES = {
    'scan_repository': {'param': 'repo_id', 'methods': {'POST'}},
    'repo_config': {'param': 'repo_id', 'methods': {'GET'}},
    'save_repo_config': {'param': 'repo_id', 'methods': {'POST'}},
    'set_repo_group': {'param': 'repo_id', 'methods': {'POST'}},
    'remove_repo_group': {'param': 'repo_id', 'methods': {'POST'}},
    'export_csv': {'param': 'scan_id', 'methods': {'GET'}},
    'export_pdf': {'param': 'scan_id', 'methods': {'GET'}},
    'scan_detail': {'param': 'scan_id', 'methods': {'GET'}},
}

# Patch 15 deliberately keeps /webhook/status public as a worker health
# probe; it has no user data and is listed here as an explicit exception.
PUBLIC_ENDPOINTS = {
    'login', 'signup', 'static', 'pipeline.webhook',
    'pipeline.webhook_status', 'pipeline.blocked_push',
}

CSRF_RE = re.compile(r'name=["\']csrf_token["\']\s+value="([^"]+)"')
SHOWING_RE = re.compile(r'Showing\s+(\d+)[–-](\d+)\s+of\s+(\d+)')


@pytest.fixture(autouse=True)
def clean_queue():
    import pipeline.queue_manager as qm
    with qm.scan_queue.mutex:
        qm.scan_queue.queue.clear()
    yield
    with qm.scan_queue.mutex:
        qm.scan_queue.queue.clear()


def _client(app, user_id):
    client = app.test_client()
    with client.session_transaction() as sess:
        sess['_user_id'] = str(user_id)
        sess['_fresh'] = True
    return client


def _token(client, path='/repositories'):
    html = client.get(path).get_data(as_text=True)
    match = CSRF_RE.search(html)
    assert match is not None, f'no CSRF token on {path}'
    return match.group(1)


def _snapshot(app):
    """Deterministic dump of every table, for the unchanged-DB assertion."""
    with app.app_context():
        names = sorted(sa.inspect(db.engine).get_table_names())
        return {
            name: sorted(tuple(str(value) for value in row) for row in
                         db.session.execute(sa.text(
                             'SELECT * FROM "' + name + '"')).fetchall())
            for name in names
        }


def _queue_snapshot():
    import pipeline.queue_manager as qm
    with qm.scan_queue.mutex:
        return list(qm.scan_queue.queue)


def _add_repo(app, name, url, owner_id):
    repo = Repo(name=name, github_url=url, owner_id=owner_id)
    db.session.add(repo)
    db.session.flush()
    db.session.add(RepoConfig(repo_id=repo.id, run_semgrep=True,
                              run_trivy=True, run_gitleaks=True,
                              severity_threshold=0.0))
    return repo


def _add_scan(app, repo, commit, started_at, score, message, rule, path,
              severity):
    scan = Scan(repo_id=repo.id, commit_hash=commit, status='completed',
                started_at=started_at, completed_at=started_at +
                timedelta(minutes=1))
    db.session.add(scan)
    db.session.flush()
    db.session.add(Finding(
        scan_id=scan.id, tool='semgrep', message=message, rule_id=rule,
        file_path=path, line_number=7, raw_severity='HIGH',
        normalized_severity=severity, confidence_label='Confirmed',
        confidence_score=9.0))
    db.session.add(ScanScannerRun(
        scan_id=scan.id, scanner='semgrep', status='success', finding_count=1,
        raw_finding_count=1, exit_code=0, duration_seconds=1.0))
    db.session.add(PostureScore(scan_id=scan.id, repo_id=repo.id, score=score,
                                previous_score=None, created_at=started_at))
    return scan


@pytest.fixture
def sweep():
    import pipeline.orchestrator as orch

    application = create_app()
    application.register_blueprint(orch.pipeline_bp)
    with application.app_context():
        db.create_all()
        alice = User(username=A_USER, password_hash='x')
        bob = User(username=B_USER, password_hash='x')
        admin = User(username=X_USER, password_hash='x', is_admin=True)
        db.session.add_all([alice, bob, admin])
        db.session.flush()

        a_repo = _add_repo(
            application, A_REPO_MARKER,
            'https://github.com/alpha/alpha-repo-marker.git', alice.id)
        b_repo = _add_repo(
            application, B_REPO_MARKER,
            'https://github.com/beta/beta-repo-marker.git', bob.id)
        base = datetime(2026, 7, 1, 12, 0)
        # A's scan is later so an admin's "latest scan" numbers cover A's
        # critical finding; B's numbers still cover only B's own scan.
        b_scan = _add_scan(
            application, b_repo, B_COMMIT, base, 5.0,
            B_FINDING_MARKER, B_RULE_MARKER, B_PATH_MARKER, 5.0)
        a_scan = _add_scan(
            application, a_repo, A_COMMIT, base + timedelta(minutes=5), 9.0,
            A_FINDING_MARKER, A_RULE_MARKER, A_PATH_MARKER, 9.5)
        db.session.add(Finding(
            scan_id=a_scan.id, tool='semgrep', message='alpha-second-finding',
            rule_id='ALPHA-SECOND-RULE', file_path='alpha/second.py',
            raw_severity='MEDIUM', normalized_severity=5.0,
            confidence_label='Confirmed', confidence_score=8.0))
        db.session.commit()
        ids = {
            'a_user': alice.id, 'b_user': bob.id, 'x_user': admin.id,
            'a_repo': a_repo.id, 'b_repo': b_repo.id,
            'a_scan': a_scan.id, 'b_scan': b_scan.id,
        }
        db.session.remove()
    return application, ids


def _id_rules(app):
    seen = {}
    for rule in app.url_map.iter_rules():
        params = re.findall(r'<(?:int:)?(\w+)>', rule.rule)
        id_params = [param for param in params
                     if param in ('repo_id', 'scan_id')]
        if not id_params:
            continue
        expected = ID_ACCESS_RULES.get(rule.endpoint)
        assert expected is not None, (
            f'id-parameter rule {rule.endpoint!r} ({rule.rule}) is missing '
            'from ID_ACCESS_RULES')
        assert expected['param'] == id_params[0], (rule.endpoint, params)
        seen[rule.endpoint] = rule
    assert set(seen) == set(ID_ACCESS_RULES), (
        'stale ID_ACCESS_RULES entries', set(ID_ACCESS_RULES) - set(seen))
    return seen


def _path(rule, ids):
    param = ID_ACCESS_RULES[rule.endpoint]['param']
    value = ids['a_repo'] if param == 'repo_id' else ids['a_scan']
    return re.sub(r'<(?:int:)?\w+>', str(value), rule.rule, count=1)


def test_id_rule_table_is_complete(sweep):
    app, _ids = sweep
    rules = _id_rules(app)
    assert set(rules) == {
        'scan_repository', 'repo_config', 'save_repo_config',
        'set_repo_group', 'remove_repo_group',
        'export_csv', 'export_pdf', 'scan_detail',
    }


def test_non_owner_gets_404_on_every_id_route_with_no_side_effects(sweep):
    app, ids = sweep
    other = _client(app, ids['b_user'])
    token = _token(other)
    before_db = _snapshot(app)
    before_queue = _queue_snapshot()

    for endpoint, rule in sorted(_id_rules(app).items()):
        path = _path(rule, ids)
        for method in ('GET', 'POST'):
            if method not in rule.methods:
                continue
            kwargs = {'data': {'csrf_token': token}} if method == 'POST' else {}
            response = other.open(path, method=method, **kwargs)
            assert response.status_code == 404, (
                endpoint, method, path, response.status_code)

    assert _snapshot(app) == before_db
    assert _queue_snapshot() == before_queue


def test_admin_can_read_all_id_routes_and_sees_owner(sweep):
    app, ids = sweep
    admin = _client(app, ids['x_user'])
    paths = []
    for rule in _id_rules(app).values():
        path = _path(rule, ids)
        if 'GET' in rule.methods:
            paths.append(path)
    paths.extend(['/repositories', '/scans', '/findings', '/dashboard',
                  '/posture', '/reports'])

    for path in paths:
        response = admin.get(path)
        assert response.status_code == 200, (path, response.status_code)

    repos_html = admin.get('/repositories').get_data(as_text=True)
    scans_html = admin.get('/scans').get_data(as_text=True)
    for html in (repos_html, scans_html):
        assert '<th scope="col">Owner</th>' in html
        assert A_USER in html
    assert '<span>Owner</span>' in admin.get(
        f'/scans/{ids["a_scan"]}').get_data(as_text=True)


def test_non_admin_owner_query_parameter_is_ignored(sweep):
    """The admin-only owner filter must not even appear as an active chip."""
    app, ids = sweep
    other = _client(app, ids['b_user'])
    for owner_id in (ids['b_user'], ids['a_user']):
        for route in ('/scans', '/findings'):
            html = other.get(route, query_string={
                'owner': str(owner_id)}).get_data(as_text=True)
            assert 'filter-chips' not in html, (route, owner_id)
            assert 'Owner:' not in html, (route, owner_id)
            assert A_USER not in html, (route, owner_id)


def test_non_owner_gets_no_owner_column_or_owner_username(sweep):
    app, ids = sweep
    other = _client(app, ids['b_user'])
    for route in ('/repositories', '/scans', '/dashboard'):
        html = other.get(route).get_data(as_text=True)
        assert '<th scope="col">Owner</th>' not in html, route
        assert A_USER not in html, route


def test_admin_gets_403_on_every_write_route_for_a_foreign_repo(sweep):
    app, ids = sweep
    admin = _client(app, ids['x_user'])
    token = _token(admin)
    for rule in _id_rules(app).values():
        if 'POST' not in rule.methods:
            continue
        path = _path(rule, ids)
        response = admin.post(path, data={'csrf_token': token})
        assert response.status_code == 403, (
            rule.endpoint, path, response.status_code)


def test_public_exceptions_are_explicit(sweep):
    """Patch 16: sign-up joins login as an intentional public exception."""
    app, _ids = sweep
    assert {'login', 'signup'} <= PUBLIC_ENDPOINTS
    client = app.test_client()
    assert client.get('/login').status_code == 200
    assert client.get('/signup').status_code == 200


def test_anonymous_requests_redirect_to_login(sweep):
    app, ids = sweep
    anonymous = app.test_client()
    token = _token(anonymous, '/login')

    checked = 0
    for rule in app.url_map.iter_rules():
        if rule.endpoint in PUBLIC_ENDPOINTS:
            continue
        def substitute(match):
            name = match.group(1)
            if name == 'repo_id':
                return str(ids['a_repo'])
            if name == 'scan_id':
                return str(ids['a_scan'])
            # Group, invitation and member ids need only be numeric here:
            # login_required redirects before any resource is loaded.
            return '1'

        path = re.sub(r'<(?:int:)?(\w+)>', substitute, rule.rule)
        for method in ('GET', 'POST'):
            if method not in rule.methods:
                continue
            kwargs = {'data': {'csrf_token': token}} if method == 'POST' else {}
            response = anonymous.open(path, method=method, **kwargs)
            assert response.status_code in (301, 302), (
                rule.endpoint, method, path, response.status_code)
            assert urlparse(response.headers['Location']).path == '/login', (
                rule.endpoint, method, response.headers['Location'])
            checked += 1
    assert checked >= 12


def test_non_owner_never_sees_a_markers_even_with_crafted_query_strings(sweep):
    app, ids = sweep
    other = _client(app, ids['b_user'])
    routes = ['/dashboard', '/scans', '/findings', '/repositories',
              '/posture', '/reports']
    queries = [
        None,
        {'repository': str(ids['a_repo'])},
        {'scan': str(ids['a_scan'])},
        {'q': A_COMMIT_MARKER},
        {'owner': str(ids['a_user'])},
        {'page': '2', 'per_page': '100'},
    ]
    for route in routes:
        for query in queries:
            html = other.get(route, query_string=query).get_data(as_text=True)
            html = _without_reflected_query(html)
            for marker in A_MARKERS:
                assert marker not in html, (route, query, marker)


def _without_reflected_query(html):
    """Drop the caller's own q filter value before checking for A's data.

    The filter form echoes the submitted search term; that is user input,
    not another user's stored data. All other HTML is checked verbatim.
    """
    html = re.sub(r'<input[^>]*name="q"[^>]*>', '', html)
    return re.sub(r'<div class="filter-chips".*?</div>', '', html,
                  flags=re.DOTALL)


def _stat(html, label):
    pattern = (r'<span class="stat-number[^"]*">\s*([^<]+?)\s*</span>\s*'
               r'<span class="stat-label">' + re.escape(label) +
               r'</span>')
    match = re.search(pattern, html)
    assert match is not None, label
    return match.group(1).strip()


def _showing(html):
    match = SHOWING_RE.search(html)
    assert match is not None
    return match.groups()


def _chart_data(html):
    match = re.search(r'data:\s*(\[[^\]]*\])', html)
    assert match is not None
    return json.loads(match.group(1))


def test_counts_are_scoped_for_b_and_complete_for_x(sweep):
    app, ids = sweep
    other = _client(app, ids['b_user'])
    admin = _client(app, ids['x_user'])

    expectations = [
        # client, total scans, critical, medium, scan showing, finding showing,
        # posture series. Patch 27: /posture is scoped to one repository, so
        # the admin default is A's later 9.0 series, not the old combined one.
        (other, '1', '0', '1', ('1', '1', '1'), ('1', '1', '1'), [5.0]),
        (admin, '2', '1', '1', ('1', '2', '2'), ('1', '3', '3'),
         [9.0]),
    ]
    for (client, total_scans, critical, medium, scan_showing,
         finding_showing, scores) in expectations:
        dashboard = client.get('/dashboard').get_data(as_text=True)
        assert _stat(dashboard, 'Total Scans') == total_scans
        assert _stat(dashboard, 'Critical') == critical
        assert _stat(dashboard, 'Medium') == medium
        assert _showing(client.get('/scans').get_data(as_text=True)) == (
            scan_showing)
        assert _showing(client.get('/findings').get_data(as_text=True)) == (
            finding_showing)
        assert _chart_data(client.get('/posture').get_data(as_text=True)) == (
            scores)


def _query_app(scan_count):
    application = create_app()
    with application.app_context():
        db.create_all()
        users = [User(username=f'owner{i}', password_hash='x',
                      is_admin=(i == 0)) for i in range(10)]
        db.session.add_all(users)
        db.session.flush()
        repos = [_add_repo(application, f'repo-{i}',
                           f'https://github.com/q/repo-{i}.git',
                           user.id) for i, user in enumerate(users)]
        base = datetime(2026, 8, 1)
        for index in range(scan_count):
            repo = repos[index % len(repos)]
            started = base + timedelta(minutes=index)
            _add_scan(application, repo, f'{index + 1:040x}', started,
                      5.0, f'finding-{index}', f'RULE-{index}',
                      f'src/{index}.py', 5.0)
        db.session.commit()
        db.session.remove()
    return application


def _select_statements(application, client, path):
    statements = []

    def listener(_conn, _cursor, statement, _params, _context,
                 _executemany):
        if statement.lstrip().upper().startswith('SELECT'):
            statements.append(statement)

    with application.app_context():
        engine = db.engine
        sa.event.listen(engine, 'before_cursor_execute', listener)
        try:
            response = client.get(path, query_string={'per_page': '25'})
            assert response.status_code == 200, path
        finally:
            sa.event.remove(engine, 'before_cursor_execute', listener)
    return statements


@pytest.mark.parametrize('user_id', [2, 1], ids=['normal', 'admin'])
# Patch 18: the two newly styled pages join the flat-query contract. The
# ten-group variant is covered in tests/test_groups_patch18_ui.py.
@pytest.mark.parametrize('path', [
    '/scans', '/findings', '/dashboard', '/groups', '/repositories',
])
def test_query_counts_stay_flat_for_normal_user_and_admin(user_id, path):
    small, large = _query_app(5), _query_app(60)
    small_client, large_client = _client(small, user_id), _client(large, user_id)
    small_count = len(_select_statements(small, small_client, path))
    large_count = len(_select_statements(large, large_client, path))
    assert large_count <= small_count + 2, (user_id, path, small_count,
                                           large_count)


def test_group_list_query_count_stays_flat_with_many_groups(monkeypatch):
    """Patch 18a: 3 vs 30 groups must not multiply /groups SELECTs."""
    from tests.groups_support import make_client
    from tests.test_groups_patch18_ui import _select_statements, _volume_app

    small, _small_ids, _ = _volume_app(monkeypatch, 3, 3)
    large, _large_ids, _ = _volume_app(monkeypatch, 30, 3)
    for user_id in (2, 1):
        small_count = len(_select_statements(
            small, make_client(small, user_id), '/groups'))
        large_count = len(_select_statements(
            large, make_client(large, user_id), '/groups'))
        assert large_count <= small_count + 2, (user_id, small_count,
                                               large_count)
