"""Patch 12: read-only Scans, Scan detail and Findings listing behaviour.

SQLite only. Every write in this module is fixture setup; the routes under
test only read query-string values and the database.
"""
import html as html_lib
import re
from datetime import datetime, timedelta
from pathlib import Path

import pytest
import sqlalchemy as sa

from dashboard.app import create_app
from shared.models import (
    Finding, PostureScore, Repo, Scan, ScanScannerRun, User, db,
)

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / 'dashboard' / 'templates'
CSS = ROOT / 'dashboard' / 'static' / 'css' / 'main.css'
LONG_MESSAGE = 'L' * 400
LONG_PATH = 'p' * 200
HOSTILE_MESSAGE = '<script>alert(1)</script>'
HOSTILE_RULE = '<b>RULE</b>'
HOSTILE_FILE = '<i>file</i>.py'
HOSTILE_REPO = '<b>evil</b>'


@pytest.fixture
def app():
    application = create_app()
    with application.app_context():
        db.create_all()
        user = User(username='tester', is_admin=True)
        user.set_password('unused')
        db.session.add(user)

        alpha = Repo(name='alpha', github_url='https://github.com/o/alpha.git')
        beta = Repo(name='beta', github_url='https://github.com/o/beta.git')
        evil = Repo(name=HOSTILE_REPO,
                    github_url='https://github.com/o/evil.git')
        db.session.add_all([alpha, beta, evil])
        db.session.commit()

        definitions = [
            ('completed', alpha, 'a' * 40),
            ('partial', beta, 'b' * 40),
            ('failed', alpha, 'c' * 40),
            ('completed', beta, 'd' * 40),
            ('running', evil, 'e' * 40),
        ]
        scans = []
        for index, (status, repo, commit) in enumerate(definitions):
            started = datetime(2026, 1, 1) + timedelta(minutes=index)
            scan = Scan(
                repo_id=repo.id, status=status, commit_hash=commit,
                started_at=started,
                completed_at=started + timedelta(minutes=1)
                if status in ('completed', 'partial', 'failed') else None,
            )
            db.session.add(scan)
            scans.append(scan)
        db.session.commit()

        for scan in (scans[0], scans[3]):
            db.session.add(PostureScore(
                scan_id=scan.id, repo_id=scan.repo_id, score=8.4))
        # A stale posture row on a partial scan must still render as N/A.
        db.session.add(PostureScore(
            scan_id=scans[1].id, repo_id=scans[1].repo_id, score=7.7))

        runs = [
            (scans[0], 'semgrep', 'success', 7, 8),
            (scans[0], 'trivy', 'timeout', 0, None),
            (scans[1], 'semgrep', 'success', 1, 2),
            (scans[1], 'trivy', 'timeout', 0, None),
            (scans[2], 'trivy', 'timeout', 0, None),
            (scans[3], 'semgrep', 'success', 0, 0),
            (scans[3], 'trivy', 'success', 0, 0),
        ]
        for scan, tool, status, retained, raw in runs:
            db.session.add(ScanScannerRun(
                scan_id=scan.id, scanner=tool, status=status,
                finding_count=retained, raw_finding_count=raw,
                error_message='timed out after 300s'
                if status == 'timeout' else None,
                duration_seconds=1.5))

        finding_defs = [
            (scans[0], 'semgrep', 9.5, 'ERROR', 'Confirmed', 9.0,
             'SQL injection 100% literal', 'RULE-A', 'src/a.py', 10),
            (scans[0], 'trivy', 7.5, 'HIGH', 'Review Needed', 6.0,
             'a_b literal', 'TRIVY-A', 'pkg/flask', None),
            (scans[0], 'gitleaks', 5.0, 'MEDIUM', 'Low Confidence', 2.0,
             'low finding', 'GITLEAKS-A', 'config/secrets.env', 3),
            (scans[1], 'semgrep', 3.5, 'WARNING', 'Confirmed', 8.0,
             'partial finding', 'PARTIAL-A', 'src/partial.py', 4),
            (scans[0], 'trivy', None, None, 'Low Confidence', 1.0,
             'null severity finding', 'NULL-A', 'src/null.py', 5),
            (scans[3], 'semgrep', 4.2, 'WARNING', 'Confirmed', 9.0,
             '100X decoy', 'DECOY-A', 'src/decoy.py', 6),
            (scans[3], 'trivy', 2.0, 'LOW', 'Review Needed', 6.0,
             'axb decoy', 'DECOY-B', 'other.txt', 7),
            (scans[0], 'semgrep', 6.0, 'ERROR', 'Confirmed', 9.0,
             LONG_MESSAGE, 'LONG-RULE', LONG_PATH, 8),
            (scans[0], 'semgrep', 8.0, 'ERROR', 'Confirmed', 9.0,
             HOSTILE_MESSAGE, HOSTILE_RULE, HOSTILE_FILE, 9),
            (scans[0], 'semgrep', 1.0, 'INFO', 'Low Confidence', 2.0,
             'windows\\path', 'BACKSLASH-A', 'src/backslash.py', 10),
        ]
        for index, (scan, tool, score, raw, confidence, confidence_score,
                    message, rule, path, line) in enumerate(finding_defs):
            db.session.add(Finding(
                scan_id=scan.id, tool=tool, normalized_severity=score,
                raw_severity=raw, confidence_label=confidence,
                confidence_score=confidence_score, message=message,
                rule_id=rule, file_path=path, line_number=line,
                created_at=datetime(2026, 2, 1) + timedelta(minutes=index)))

        db.session.commit()
        data = {
            'scan_ids': [scan.id for scan in scans],
            'repo_ids': [alpha.id, beta.id, evil.id],
            'finding_ids': {
                rule: Finding.query.filter_by(rule_id=rule).one().id
                for *_, rule, _path, _line in []
            },
        }
        data['finding_ids'] = {
            row.rule_id: row.id for row in Finding.query.all()
        }
        data['alpha'] = alpha.id
        data['beta'] = beta.id
        data['evil'] = evil.id
    return application, data


@pytest.fixture
def client(app):
    application, _data = app
    test_client = application.test_client()
    with test_client.session_transaction() as sess:
        sess['_user_id'] = '1'
        sess['_fresh'] = True
    return test_client


def _get(client, path, **query):
    response = client.get(path, query_string=query or None)
    assert response.status_code == 200, path
    return response.get_data(as_text=True)


def _finding_rows(html):
    blocks = re.findall(
        r'<tr class="finding-row[^"]*">.*?</tr>', html, re.S | re.I)
    result = []
    for block in blocks:
        match = re.search(r'<td class="finding-rule"><code>(.*?)</code>',
                          block, re.S | re.I)
        result.append(html_lib.unescape(match.group(1)) if match else '')
    return result


def _scan_numbers(html):
    return [int(value) for value in re.findall(
        r'<td>\s*<a href="/scans/\d+">#(\d+)</a>', html, re.S | re.I)]


def _showing(html):
    match = re.search(r'Showing (\d+)[–-](\d+) of (\d+)', html)
    assert match is not None
    return tuple(int(value) for value in match.groups())


def _assert_findings(html, expected_rules):
    assert set(_finding_rows(html)) == set(expected_rules)
    if expected_rules:
        assert 'Showing 1–%d of %d' % (
            len(expected_rules), len(expected_rules)) in html
    else:
        assert 'No results' in html


def _assert_scans(html, expected_ids):
    assert set(_scan_numbers(html)) == set(expected_ids)
    if expected_ids:
        assert 'Showing 1–%d of %d' % (
            len(expected_ids), len(expected_ids)) in html
    else:
        assert 'No results' in html


def _add_findings(application, scan_id, count, severity=1.0,
                  confidence='Low Confidence'):
    with application.app_context():
        db.session.add_all([
            Finding(scan_id=scan_id, tool='semgrep',
                    normalized_severity=severity,
                    confidence_label=confidence, confidence_score=1.0,
                    message=f'bulk finding {index}', rule_id=f'BULK-{index}',
                    file_path=f'src/bulk/{index}.py')
            for index in range(count)
        ])
        db.session.commit()


# ── 1. Filters, counts and combined filters ─────────────────────────

@pytest.mark.parametrize('filters, expected', [
    ({'severity': 'critical'}, ['RULE-A']),
    ({'severity': 'high'}, ['TRIVY-A', HOSTILE_RULE]),
    ({'severity': 'medium'}, ['GITLEAKS-A', 'LONG-RULE', 'DECOY-A']),
    ({'severity': 'low'}, ['PARTIAL-A', 'NULL-A', 'DECOY-B',
                          'BACKSLASH-A']),
    ({'tool': 'semgrep'}, ['RULE-A', 'PARTIAL-A', 'DECOY-A', 'LONG-RULE',
                          HOSTILE_RULE, 'BACKSLASH-A']),
    ({'tool': 'trivy'}, ['TRIVY-A', 'NULL-A', 'DECOY-B']),
    ({'tool': 'gitleaks'}, ['GITLEAKS-A']),
    ({'confidence': 'Confirmed'}, ['RULE-A', 'PARTIAL-A', 'DECOY-A',
                                  'LONG-RULE', HOSTILE_RULE]),
    ({'confidence': 'Review Needed'}, ['TRIVY-A', 'DECOY-B']),
    ({'confidence': 'Low Confidence'},
     ['GITLEAKS-A', 'NULL-A', 'BACKSLASH-A']),
    ({'scan_status': 'partial'}, ['PARTIAL-A']),
    ({'scan_status': 'failed'}, []),
    ({'q': 'RULE-A'}, ['RULE-A']),
    ({'sort': 'newest'}, ['BACKSLASH-A', HOSTILE_RULE, 'LONG-RULE',
                          'NULL-A', 'PARTIAL-A', 'GITLEAKS-A', 'TRIVY-A',
                          'RULE-A', 'DECOY-B', 'DECOY-A']),
    ({'sort': 'file'}, ['DECOY-A', 'DECOY-B', 'GITLEAKS-A', HOSTILE_RULE,
                        'LONG-RULE', 'NULL-A', 'PARTIAL-A', 'BACKSLASH-A',
                        'RULE-A', 'TRIVY-A']),
])
def test_each_findings_filter_returns_exact_rows(client, filters, expected):
    _assert_findings(_get(client, '/findings', **filters), expected)


def test_findings_repository_and_scan_filters(client, app):
    _data = app[1]
    html = _get(client, '/findings', repository=str(_data['beta']))
    _assert_findings(html, ['PARTIAL-A', 'DECOY-A', 'DECOY-B'])
    html = _get(client, '/findings', scan=str(_data['scan_ids'][0]))
    _assert_findings(html, ['RULE-A', 'TRIVY-A', 'GITLEAKS-A', 'NULL-A',
                            'LONG-RULE', HOSTILE_RULE, 'BACKSLASH-A'])


def test_combined_findings_filters_return_exact_rows(client):
    html = _get(client, '/findings', severity='high', tool='semgrep',
                confidence='Confirmed', scan_status='completed',
                sort='severity', q='script')
    _assert_findings(html, [HOSTILE_RULE])
    assert 'Showing 1–1 of 1' in html


def test_each_scans_filter_returns_exact_rows(client, app):
    _application, data = app
    ids = data['scan_ids']
    cases = [
        ({'status': 'completed'}, [ids[0], ids[3]]),
        ({'status': 'partial'}, [ids[1]]),
        ({'status': 'failed'}, [ids[2]]),
        ({'status': 'running'}, [ids[4]]),
        ({'repository': str(data['alpha'])}, [ids[0], ids[2]]),
        ({'repository': str(data['beta'])}, [ids[1], ids[3]]),
        ({'q': 'aaa'}, [ids[0]]),
        ({'status': 'completed', 'repository': str(data['beta'])}, [ids[3]]),
        ({'sort': 'oldest'}, ids),
        ({'sort': 'newest'}, list(reversed(ids))),
    ]
    for filters, expected in cases:
        _assert_scans(_get(client, '/scans', **filters), expected)


def test_scan_detail_filters_return_exact_rows(client, app):
    scan_id = app[1]['scan_ids'][0]
    html = _get(client, f'/scans/{scan_id}', severity='high', tool='semgrep')
    _assert_findings(html, [HOSTILE_RULE])
    html = _get(client, f'/scans/{scan_id}', confidence='Low Confidence')
    _assert_findings(html, ['GITLEAKS-A', 'NULL-A', 'BACKSLASH-A'])


def test_scan_sort_most_findings_is_deterministic(client, app):
    ids = app[1]['scan_ids']
    assert _scan_numbers(_get(client, '/scans', sort='most_findings'))[0] == ids[0]


# ── 2. Pagination ───────────────────────────────────────────────────

@pytest.mark.parametrize('value', ['0', '-3', 'abc', '9999', '1e9',
                                   '<script>alert(1)</script>'])
def test_bad_page_values_never_error(client, value):
    for path in ('/findings', '/scans', '/scans/1'):
        html = _get(client, path, page=value)
        assert 'Showing ' in html or 'No results' in html


def test_out_of_range_page_clamps_to_last_page(client, app):
    application, data = app
    _add_findings(application, data['scan_ids'][0], 45)
    last = _get(client, '/findings', page='9999', per_page='25')
    assert 'Showing 51–55 of 55' in last
    scans_last = _get(client, '/scans', page='9999', per_page='25')
    assert 'Showing 1–5 of 5' in scans_last


def test_invalid_per_page_falls_back_to_default(client, app):
    application, data = app
    _add_findings(application, data['scan_ids'][0], 45)
    assert 'Showing 1–50 of 55' in _get(
        client, '/findings', per_page='7')
    assert 'Showing 1–50 of 55' in _get(
        client, '/findings', per_page='1000000')
    assert 'Showing 1–5 of 5' in _get(client, '/scans', per_page='7')


def test_pagination_links_preserve_filters(client, app):
    application, data = app
    _add_findings(application, data['scan_ids'][0], 45,
                  severity=7.5, confidence='Confirmed')
    with application.app_context():
        db.session.add_all([
            Scan(repo_id=data['alpha'], status='completed',
                 commit_hash=f'{index + 100:040x}',
                 started_at=datetime(2026, 4, 1) + timedelta(minutes=index))
            for index in range(30)
        ])
        db.session.commit()

    html = _get(client, '/findings', severity='high', page='1', per_page='25')
    hrefs = re.findall(r'href="([^"]+)"', html)
    assert any('severity=high' in href and 'page=2' in href
               and 'per_page=25' in href for href in hrefs)

    scans_html = _get(client, '/scans', status='completed', page='1',
                      per_page='25')
    scans_hrefs = re.findall(r'href="([^"]+)"', scans_html)
    assert any('status=completed' in href and 'page=2' in href
               and 'per_page=25' in href for href in scans_hrefs)


# ── 3. Search ───────────────────────────────────────────────────────

def test_search_matches_message_rule_and_file(client):
    assert _finding_rows(_get(client, '/findings', q='SQL injection')) == ['RULE-A']
    assert _finding_rows(_get(client, '/findings', q='rule-a')) == ['RULE-A']
    assert _finding_rows(_get(client, '/findings', q='SRC/NULL.PY')) == ['NULL-A']


def test_search_escapes_like_wildcards(client):
    assert _finding_rows(_get(client, '/findings', q='100%')) == ['RULE-A']
    assert _finding_rows(_get(client, '/findings', q='a_b')) == ['TRIVY-A']
    assert _finding_rows(_get(client, '/findings', q='\\')) == ['BACKSLASH-A']


def test_long_search_is_truncated_safely(client):
    tail = 'z' * 500
    html = _get(client, '/findings', q='SQL injection 100%' + tail)
    # The query is capped before it reaches the ORM or any reflected value.
    assert tail not in html
    assert 'value="SQL injection 100%' + 'z' * 82 + '"' in html
    assert 'No results' in html


@pytest.mark.parametrize('q', ["' OR 1=1 --", "'; DROP TABLE findings;--"])
def test_sql_looking_search_changes_nothing(client, app, q):
    application, _data = app
    with application.app_context():
        before = Finding.query.count()
    html = _get(client, '/findings', q=q)
    assert 'No results' in html
    with application.app_context():
        assert Finding.query.count() == before


# ── 4. Sorting ──────────────────────────────────────────────────────

def test_sort_whitelist_and_valid_orders(client):
    default = _finding_rows(_get(client, '/findings'))
    assert _finding_rows(_get(client, '/findings', sort='bogus')) == default
    assert default[:2] == ['RULE-A', HOSTILE_RULE]
    # NULL normalizes to the lowest bucket and still sorts last.
    assert default[-2:] == ['BACKSLASH-A', 'NULL-A']

    assert _finding_rows(_get(
        client, '/findings', sort='confidence'))[:5] == [
            HOSTILE_RULE, 'LONG-RULE', 'DECOY-A', 'RULE-A', 'PARTIAL-A']
    assert _finding_rows(_get(client, '/findings', sort='file')) == [
        HOSTILE_RULE, 'GITLEAKS-A', 'DECOY-B', 'TRIVY-A', 'LONG-RULE',
        'RULE-A', 'BACKSLASH-A', 'DECOY-A', 'NULL-A', 'PARTIAL-A']


# ── 5. Expandable rows ──────────────────────────────────────────────

def test_long_message_is_not_sliced_in_collapsed_row(client):
    for path in ('/findings', '/scans/1'):
        html = _get(client, path)
        rows = re.findall(r'<tr class="finding-row[^"]*">.*?</tr>', html,
                          re.S | re.I)
        row = next(row for row in rows if 'LONG-RULE' in row)
        assert LONG_MESSAGE in row
        assert LONG_MESSAGE in html


def test_expandable_rows_have_aria_and_hidden_detail(client):
    for path in ('/findings', '/scans/1'):
        html = _get(client, path)
        assert 'aria-expanded="false"' in html
        assert '<noscript><style>.detail-row[hidden]' in html
        assert 'Expand all' in html
        for match in re.finditer(
                r'aria-controls="(finding-detail-\d+)"', html):
            control = match.group(1)
            assert re.search(
                r'<tr class="detail-row" id="%s" hidden>' % control, html), path


# ── 6. NULL severity ────────────────────────────────────────────────

def test_null_severity_renders_on_all_pages(client, app):
    application, data = app
    for path in ('/findings', f"/scans/{data['scan_ids'][0]}"):
        html = _get(client, path)
        assert 'null severity finding' in html
        assert 'sev-none' in html

    # The dashboard uses the latest completed scan, so add a NULL-scored
    # finding there too and verify it is bucketed as Low without an error.
    with application.app_context():
        db.session.add(Finding(
            scan_id=data['scan_ids'][3], tool='semgrep',
            normalized_severity=None, raw_severity=None,
            confidence_label='Confirmed', confidence_score=9.0,
            message='dashboard null severity finding', rule_id='DASH-NULL',
            file_path='src/dashboard_null.py'))
        db.session.commit()
    dashboard = _get(client, '/dashboard')
    assert 'dashboard null severity finding' in dashboard
    assert 'sev-low' in dashboard

    html = _get(client, '/findings', severity='low')
    assert 'NULL-A' in _finding_rows(html)
    assert '—' in html


# ── 7. Honest scanner reporting ─────────────────────────────────────

def test_non_success_runs_never_show_zero_findings(client, app):
    scans_html = _get(client, '/scans')
    assert 'Trivy Timed out; no score' in scans_html
    assert '0 findings' not in scans_html

    completed = _get(client, '/scans/1')
    assert 'Timed out' in completed
    assert '0 findings' not in completed
    assert '8.4 / 10' in completed and 'N/A' not in completed

    partial_id, failed_id = app[1]['scan_ids'][1], app[1]['scan_ids'][2]
    partial = _get(client, f'/scans/{partial_id}')
    assert 'Incomplete scan' in partial
    assert 'N/A' in partial
    assert '0 findings' not in partial
    assert 'not a clean result' in partial.lower()

    failed = _get(client, f'/scans/{failed_id}')
    assert 'N/A' in failed
    assert '0 findings' not in failed
    assert 'NOT a clean result' in failed
    assert 'Partial scan — incomplete assessment' in _get(
        client, '/findings', scan_status='partial')


# ── 8. Bounded queries ──────────────────────────────────────────────

def _wide_app(scan_count, findings_per_scan=1):
    """Fresh SQLite app with many repos and a cleared identity map."""
    application = create_app()
    with application.app_context():
        db.create_all()
        user = User(username='wide', is_admin=True)
        user.set_password('unused')
        db.session.add(user)
        repos = [Repo(name=f'repo-{index:02d}',
                      github_url=f'https://github.com/wide/repo-{index}.git')
                 for index in range(10)]
        db.session.add_all(repos)
        db.session.commit()
        base = datetime(2026, 6, 1)
        for index in range(scan_count):
            started = base + timedelta(minutes=index)
            scan = Scan(
                repo_id=repos[index % len(repos)].id, status='completed',
                commit_hash=f'{index + 1:040x}', started_at=started,
                completed_at=started + timedelta(minutes=1))
            db.session.add(scan)
            db.session.flush()
            for offset in range(findings_per_scan):
                db.session.add(Finding(
                    scan_id=scan.id, tool='semgrep',
                    normalized_severity=2.0, raw_severity='LOW',
                    confidence_label='Confirmed', confidence_score=9.0,
                    message=f'wide finding {index}-{offset}',
                    rule_id=f'WIDE-{index}-{offset}',
                    file_path=f'src/wide/{offset}.py',
                    created_at=started + timedelta(seconds=offset)))
            db.session.add(ScanScannerRun(
                scan_id=scan.id, scanner='semgrep', status='success',
                finding_count=findings_per_scan,
                raw_finding_count=findings_per_scan,
                exit_code=0, duration_seconds=1.0))
        db.session.commit()
        # Clear the identity map: any later relationship access must query.
        db.session.remove()
    return application


def _wide_client(application):
    client = application.test_client()
    with client.session_transaction() as sess:
        sess['_user_id'] = '1'
        sess['_fresh'] = True
    return client


def _detail_scan_ids(html):
    return {int(value) for value in re.findall(
        r'href="/scans/(\d+)">#\d+', html)}


def _select_statements(application, client, path, **query):
    """SELECTs emitted by one request, scoped to that app's engine."""
    statements = []

    def listener(_conn, _cursor, statement, _params, _context,
                 _executemany):
        if statement.lstrip().upper().startswith('SELECT'):
            statements.append(statement)

    with application.app_context():
        engine = db.engine
        sa.event.listen(engine, 'before_cursor_execute', listener)
        try:
            response = client.get(path, query_string=query or None)
            assert response.status_code == 200, path
        finally:
            sa.event.remove(engine, 'before_cursor_execute', listener)
    return statements


def test_findings_query_count_stays_flat_with_more_scans():
    small_app, large_app = _wide_app(5), _wide_app(60)
    small_client = _wide_client(small_app)
    large_client = _wide_client(large_app)
    small = len(_select_statements(
        small_app, small_client, '/findings', per_page='50'))
    large = len(_select_statements(
        large_app, large_client, '/findings', per_page='50'))
    assert large <= small + 2, (small, large)

    html = large_client.get(
        '/findings', query_string={'per_page': '50'}).get_data(as_text=True)
    scan_ids = _detail_scan_ids(html)
    assert len(scan_ids) >= 40
    with large_app.app_context():
        repo_ids = {row.repo_id for row in Scan.query.filter(
            Scan.id.in_(list(scan_ids))).all()}
        assert len(repo_ids) >= 10


def test_scans_query_count_stays_flat_with_more_scans():
    small_app, large_app = _wide_app(5), _wide_app(60)
    small_client = _wide_client(small_app)
    large_client = _wide_client(large_app)
    small = len(_select_statements(
        small_app, small_client, '/scans', per_page='25'))
    large = len(_select_statements(
        large_app, large_client, '/scans', per_page='25'))
    assert large <= small + 2, (small, large)
    html = large_client.get(
        '/scans', query_string={'per_page': '25'}).get_data(as_text=True)
    assert len(_detail_scan_ids(html)) == 25


def test_scans_eager_loads_repo():
    application = _wide_app(60)
    statements = _select_statements(
        application, _wide_client(application), '/scans', per_page='25')
    scan_queries = [item for item in statements
                    if re.search(r'\bFROM scans\b', item)
                    and 'count(*)' not in item.lower()]
    assert scan_queries, statements
    assert any('repos.name' in item.lower() for item in scan_queries), (
        statements)


def test_scans_finding_counts_use_one_grouped_query():
    application = _wide_app(60)
    statements = _select_statements(
        application, _wide_client(application), '/scans', per_page='25')
    grouped = [item for item in statements
               if 'GROUP BY' in item.upper() and 'findings' in item.lower()]
    assert len(grouped) == 1, statements


def test_scans_scanner_runs_use_one_batched_query():
    application = _wide_app(60)
    statements = _select_statements(
        application, _wide_client(application), '/scans', per_page='25')
    runs = [item for item in statements if 'scan_scanner_runs' in item.lower()]
    assert len(runs) == 1 and ' IN ' in runs[0].upper(), statements


def test_scan_detail_query_count_stays_flat_with_more_findings():
    small_app, large_app = _wide_app(1, 5), _wide_app(1, 60)
    small_client = _wide_client(small_app)
    large_client = _wide_client(large_app)
    small = len(_select_statements(
        small_app, small_client, '/scans/1',
        severity='low', tool='semgrep', per_page='50'))
    large = len(_select_statements(
        large_app, large_client, '/scans/1',
        severity='low', tool='semgrep', per_page='50'))
    assert large <= small + 2, (small, large)


# ── 9. Escaping ─────────────────────────────────────────────────────

def test_hostile_data_and_query_values_are_escaped(client, app):
    evil_scan = app[1]['scan_ids'][4]
    hostile_q = HOSTILE_MESSAGE
    for path in ('/findings', '/scans', f'/scans/{evil_scan}'):
        html = _get(client, path, q=hostile_q)
        assert HOSTILE_MESSAGE not in html, path
    assert '&lt;script&gt;alert(1)&lt;/script&gt;' in _get(
        client, '/findings', q=hostile_q)

    for path in ('/scans', '/findings', f'/scans/{evil_scan}'):
        html = _get(client, path)
        assert HOSTILE_REPO not in html, path
        assert '&lt;b&gt;evil&lt;/b&gt;' in html, path

    for path in ('/findings', '/scans/1'):
        html = _get(client, path)
        assert HOSTILE_MESSAGE not in html and HOSTILE_RULE not in html
        assert HOSTILE_FILE not in html
        assert '&lt;script&gt;alert(1)&lt;/script&gt;' in html
        assert '&lt;i&gt;file&lt;/i&gt;.py' in html


def test_chips_contain_only_validated_values(client):
    html = _get(client, '/findings', severity='bogus', sort='bogus',
                q=HOSTILE_MESSAGE, page='abc', per_page='7')
    assert 'severity=bogus' not in html
    assert 'sort=bogus' not in html
    assert HOSTILE_MESSAGE not in html
    assert 'per_page=50' in html
    assert 'class="filter-chip"' in html


# ── 10. Auth, exports and 404 ───────────────────────────────────────

def test_anonymous_pages_redirect_to_login(app):
    application, _data = app
    client = application.test_client()
    for path in ('/scans', '/findings', '/scans/1'):
        response = client.get(path)
        assert response.status_code == 302
        assert '/login' in response.headers['Location']


def test_exports_links_and_unknown_scan_id(client, app):
    for path in ('/scans', '/scans/1'):
        html = _get(client, path)
        assert 'href="/export/csv/1"' in html
        assert 'href="/export/pdf/1"' in html
    assert client.get('/scans/999999').status_code == 404


# ── 11. Static contracts ───────────────────────────────────────────

def test_no_pills_unsafe_filters_or_hard_coded_colours():
    css = CSS.read_text(encoding='utf-8')
    pill_radius = re.compile(
        r'border(?:-[a-z]+)*-radius\s*:\s*[^;}"\']*'
        r'\b(?:999px|9999px|50px)\b', re.I)
    assert not re.search(r'9999?px', css)
    assert not pill_radius.search(css)
    for path in sorted(TEMPLATES.glob('*.html')):
        text = path.read_text(encoding='utf-8')
        assert not re.search(r'9999?px', text), path
        assert not pill_radius.search(text), path
    for name in ('scans.html', 'findings.html', 'scan_detail.html',
                 '_macros.html'):
        text = (TEMPLATES / name).read_text(encoding='utf-8')
        assert '|safe' not in text, name
        assert not re.search(r'#[0-9a-fA-F]{3,8}\b', text), name


def test_theme_tokens_are_available():
    css = CSS.read_text(encoding='utf-8')
    for token in ('bg-base', 'bg-surface', 'text', 'text-2',
                  'border', 'radius-sm'):
        assert re.search(r'--' + re.escape(token) + r'\s*:', css), token


# ── 12. README contract ────────────────────────────────────────────

def test_readmes_no_longer_claim_a_csrf_gap():
    statement = ('all dashboard write routes (login, logout, config save, '
                 'add repository, scan now) require a CSRF token; only the '
                 'HMAC-signed webhook endpoints /webhook and '
                 '/webhook/blocked-push are exempt.')
    for name in ('README.md', 'WORKING_COPY_README.md'):
        text = (ROOT / name).read_text(encoding='utf-8')
        assert 'known gap' not in text and 'still do not' not in text
        assert statement in text
    readme = (ROOT / 'README.md').read_text(encoding='utf-8')
    for parameter in ('severity', 'tool', 'confidence', 'repository',
                      'scan_status', 'sort', 'per_page', 'most_findings'):
        assert parameter in readme
