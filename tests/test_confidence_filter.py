"""DG-H06: the confidence filter must not demote or hide real findings.

Covers the P1-P8 audit probes, the preserved true-positive deductions, the
dashboard's "hidden low-confidence" notice, and an end-to-end worker run.
No real scanner, network or real database is used.
"""
import re

import pytest

import pipeline.confidence_filter as cf
from tests.test_dgc01_corrections import login
from tests.test_scanner_outcomes import (  # noqa: F401  (fixtures)
    ok, set_scanners, job as worker_job,
)
from tests.test_scanner_outcomes import fake_clone as real_scanner_clone
from tests.test_worker_integration import app  # noqa: F401  (fixture)
import pipeline.worker as worker

# ── P1: paths that used to be substring-matched as test files ──────
P1_FALSE = [
    'pytest', 'contest', 'latest/app.py', 'inspector.py', 'attestation',
    'src/specification/auth.py', 'devguard-scan-test/app.py',
    'mockingbird/x.py', 'demolition/y.py',
]

# ── P2-P8: expected NEW (score, label) for direct scoring ──────────
# (probe id, path, tool, severity, message, expected score, expected label)
SCORE_CASES = [
    ('P2', 'templates/profile.html', 'semgrep', 5.0,
     'Unsafe SQL construction detected', 8.0, 'Confirmed'),
    ('P3', '.github/workflows/ci.yml', 'semgrep', 8.5,
     'Hardcoded credential in workflow', 8.0, 'Confirmed'),
    ('P4', 'devguard-scan-test/app.py', 'semgrep', 5.0,
     'Detected possible formatted SQL query', 7.0, 'Review Needed'),
    ('P5', 'pytest', 'trivy', 5.3,
     'CVE-2024-0001: flask could allow RCE', 8.0, 'Confirmed'),
    ('P5', 'flask', 'trivy', 5.3,
     'CVE-2024-0002: flask could allow RCE', 8.0, 'Confirmed'),
    ('P6', 'config/secrets.yaml', 'gitleaks', 5.0,
     'Hardcoded API key detected', 9.0, 'Confirmed'),
    ('P6', 'app/settings.json', 'gitleaks', 5.0,
     'Hardcoded API key detected', 9.0, 'Confirmed'),
    ('P7', 'src/app.py', 'semgrep', 5.0,
     'Dynamically builds a query', 8.0, 'Confirmed'),
    ('P7', 'src/app.py', 'semgrep', 5.0,
     'Mayor should review this', 8.0, 'Confirmed'),
    ('P7', 'src/app.py', 'semgrep', 5.0, 'Maybe unsafe', 8.0, 'Confirmed'),
    # P8 true positives — unchanged from before the fix
    ('P8', 'tests/test_auth.py', 'semgrep', 5.0,
     'Unsafe SQL construction detected', 5.0, 'Review Needed'),
    ('P8', 'src/__tests__/a.js', 'semgrep', 5.0,
     'Unsafe SQL construction detected', 5.0, 'Review Needed'),
    ('P8', 'spec/helpers.py', 'semgrep', 5.0,
     'Unsafe SQL construction detected', 5.0, 'Review Needed'),
    ('P8', 'fixtures/data.py', 'semgrep', 5.0,
     'Unsafe SQL construction detected', 5.0, 'Review Needed'),
    ('P8', 'examples/demo/app.py', 'semgrep', 5.0,
     'Unsafe SQL construction detected', 5.0, 'Review Needed'),
    ('P8', 'docs/README.md', 'semgrep', 5.0,
     'Unsafe SQL construction detected', 4.0, 'Low Confidence'),
    ('P8', 'notes.txt', 'semgrep', 5.0,
     'Unsafe SQL construction detected', 4.0, 'Low Confidence'),
    ('P8', 'src/app.py', 'semgrep', 2.0,
     'Advisory rule triggered', 6.5, 'Review Needed'),
]


def finding(path, tool='semgrep', severity=5.0,
            message='Unsafe SQL construction detected', rule='RULE-1'):
    return {'tool': tool, 'file_path': path, 'message': message,
            'normalized_severity': severity, 'rule_id': rule,
            'line_number': 3}


# ── Probe tables ───────────────────────────────────────────────────

@pytest.mark.parametrize('path', P1_FALSE)
def test_p1_substring_paths_are_not_test_files(path):
    assert cf.is_test_file(path) is False


@pytest.mark.parametrize(
    'probe,path,tool,severity,message,expected_score,expected_label',
    SCORE_CASES)
def test_p2_to_p8_scores_and_labels(probe, path, tool, severity, message,
                                    expected_score, expected_label):
    f = finding(path, tool, severity, message)
    score = cf.score_finding(f, [])
    assert score == expected_score
    assert cf.get_confidence_label(score) == expected_label


def test_p8_duplicate_still_penalised():
    pair = [finding('src/app.py', rule='DUP-1'),
            finding('src/app.py', rule='DUP-1')]
    results = cf.apply_confidence_filter(pair)
    assert results[0]['confidence_score'] == 8.0
    assert results[1]['confidence_score'] == 6.0
    assert results[1]['confidence_label'] == 'Review Needed'


# ── Rules that must be preserved exactly ──────────────────────────

def test_thresholds_and_base_score_are_unchanged():
    assert cf.BASE_SCORE == 8.0
    assert cf.get_confidence_label(8.0) == 'Confirmed'
    assert cf.get_confidence_label(7.9) == 'Review Needed'
    assert cf.get_confidence_label(5.0) == 'Review Needed'
    assert cf.get_confidence_label(4.9) == 'Low Confidence'
    assert cf.get_confidence_label(2.0) == 'Low Confidence'


def test_severity_floor_still_protects_high_findings_in_test_dirs():
    f = finding('tests/test_auth.py', severity=8.5,
                message='Could allow SQL injection')
    score = cf.score_finding(f, [])
    assert score == 5.0
    assert cf.get_confidence_label(score) == 'Review Needed'


def test_doc_extensions_are_only_md_txt_rst():
    assert cf.DOC_EXTENSIONS == ['.md', '.txt', '.rst']
    assert cf.is_doc_file('docs/README.md') is True
    for path in ('templates/profile.html', 'config/secrets.yaml',
                 'workflow.yml', 'data.json', 'style.css', 'a.csv',
                 'deps.lock'):
        assert cf.is_doc_file(path) is False


def test_true_positive_test_paths_still_match():
    for path in ('tests/test_auth.py', 'src/__tests__/a.js',
                 'spec/helpers.py', 'fixtures/data.py',
                 'examples/demo/app.py', 'a.test.js', 'b.spec.ts',
                 'foo_test.go', 'bar_test.py', 'conftest.py'):
        assert cf.is_test_file(path) is True, path


def test_substring_lookalikes_do_not_match_filename_patterns():
    for path in ('pytest.py', 'contest.py', 'inspector_testable.py',
                 'testable.py', 'mytest_file.py'):
        assert cf.is_test_file(path) is False, path


# ── Fix 3/4: Trivy and vague language ─────────────────────────────

@pytest.mark.parametrize('package', ['pytest', 'mock', 'flask', 'urllib3'])
def test_trivy_packages_never_get_path_or_vague_deductions(package):
    f = finding(package, tool='trivy', severity=5.3,
                message='CVE-2024-0001: could allow remote code execution')
    assert cf.score_finding(f, []) == 8.0


@pytest.mark.parametrize('path', ['tests/test_x.py', 'docs/README.md',
                                  'pytest', 'fixtures/data.py'])
def test_trivy_is_exempt_from_path_deductions_even_for_path_shaped_names(path):
    # The parser currently supplies package names, but the exemption is a
    # deliberate rule: path-based deductions must never apply to Trivy.
    f = finding(path, tool='trivy', severity=5.3,
                message='CVE-2024-0001: issue in dependency')
    assert cf.score_finding(f, []) == 8.0


def test_semgrep_could_still_deduct_but_dynamically_does_not():
    assert cf.score_finding(
        finding('src/app.py', message='Could allow SQL injection'), []) == 7.0
    assert cf.score_finding(
        finding('src/app.py', message='Dynamically builds a query'), []) == 8.0


def test_gitleaks_keeps_bonus_without_doc_deduction():
    for path in ('config/secrets.yaml', 'app/settings.json'):
        assert cf.score_finding(
            finding(path, tool='gitleaks',
                    message='Hardcoded API key detected'), []) == 9.0


# ── Robustness ────────────────────────────────────────────────────

def test_windows_paths_are_normalised():
    assert cf.is_test_file('tests\\unit\\a.py') is True
    assert cf.is_test_file('src\\app.py') is False
    assert cf.is_test_file('fixtures\\data.py') is True


@pytest.mark.parametrize('path', [None, '', 0])
def test_missing_path_does_not_crash(path):
    assert cf.is_test_file(path) is False
    assert cf.is_doc_file(path) is False
    assert cf.score_finding(finding(path), []) == 8.0


@pytest.mark.parametrize('message', [None, '', 0])
def test_missing_message_does_not_crash(message):
    f = finding('src/app.py', message=message)
    assert cf.score_finding(f, []) == 8.0


# ── Fix 5: dashboard makes hidden Low Confidence findings visible ─

def seed_dashboard_scan(app, messages=None):
    from datetime import datetime
    from shared.models import Repo, Scan, Finding, PostureScore, db
    if messages is None:
        messages = ['hidden'] * 3
    with app.app_context():
        repo = Repo(name='dash-repo', github_url='https://github.com/o/r.git')
        db.session.add(repo)
        db.session.commit()
        scan = Scan(repo_id=repo.id, commit_hash='a' * 40,
                    status='completed', started_at=datetime(2026, 11, 2, 12))
        db.session.add(scan)
        db.session.commit()
        for i in range(2):                       # counted, critical
            db.session.add(Finding(
                scan_id=scan.id, tool='semgrep', rule_id=f'COUNT-{i}',
                file_path='app.py', line_number=1, message='real finding',
                raw_severity='ERROR', normalized_severity=9.5,
                confidence_label='Confirmed', confidence_score=9.0))
        for i, message in enumerate(messages):   # excluded from counts
            db.session.add(Finding(
                scan_id=scan.id, tool='semgrep', rule_id=f'LOW-{i}',
                file_path='src/app.py', line_number=2, message=message,
                raw_severity='WARNING', normalized_severity=9.5,
                confidence_label='Low Confidence', confidence_score=2.0))
        db.session.add(PostureScore(scan_id=scan.id, repo_id=repo.id,
                                    score=6.0))
        db.session.commit()
        return scan.id


def test_dashboard_shows_excluded_low_confidence_count(app):
    seed_dashboard_scan(app)
    html = login(app).get('/dashboard').get_data(as_text=True)
    assert '3 low-confidence findings are not included in these counts' in html
    assert '/findings' in html
    # severity counts themselves are unchanged: only the two counted rows
    assert 'critical' in html


def test_dashboard_shows_no_line_when_no_low_confidence(app):
    seed_dashboard_scan(app, messages=[])
    html = login(app).get('/dashboard').get_data(as_text=True)
    assert 'low-confidence findings are not included' not in html


def test_dashboard_excluded_count_is_for_latest_scan_only(app):
    from datetime import datetime
    from shared.models import Repo, Scan, Finding, PostureScore, db
    with app.app_context():
        repo = Repo.query.filter_by(name='multi-repo').first()
        if not repo:
            repo = Repo(name='multi-repo',
                        github_url='https://github.com/o/multi.git')
            db.session.add(repo)
            db.session.commit()
        scans = []
        for when, low_count in ((datetime(2026, 11, 1, 12), 5),
                                (datetime(2026, 11, 3, 12), 2)):
            scan = Scan(repo_id=repo.id, commit_hash='b' * 40,
                        status='completed', started_at=when)
            db.session.add(scan)
            db.session.commit()
            for i in range(low_count):
                db.session.add(Finding(
                    scan_id=scan.id, tool='semgrep', rule_id=f'LOW-{i}',
                    file_path='src/app.py', line_number=1, message='hidden',
                    raw_severity='WARNING', normalized_severity=5.0,
                    confidence_label='Low Confidence', confidence_score=2.0))
            db.session.add(PostureScore(scan_id=scan.id, repo_id=repo.id,
                                        score=9.0))
            scans.append(scan.id)
        db.session.commit()
        newest = scans[-1]

    html = login(app).get('/dashboard').get_data(as_text=True)
    assert '2 low-confidence findings are not included in these counts' in html
    assert '5 low-confidence findings are not included in these counts' not in html


def test_dashboard_counts_are_unchanged_by_the_new_notice(app):
    sid = seed_dashboard_scan(app, messages=['x', 'y', 'z'])
    html = login(app).get('/dashboard').get_data(as_text=True)
    from shared.models import Finding
    with app.app_context():
        counted = Finding.query.filter(
            Finding.scan_id == sid,
            Finding.confidence_label != 'Low Confidence').count()
    assert counted == 2
    assert re.search(r'data:\s*\[\s*2,\s*0,\s*0,\s*0\s*\]', html)
    assert '3 low-confidence findings are not included in these counts' in html


def test_hostile_low_confidence_text_is_never_rendered_unescaped(app):
    seed_dashboard_scan(app, messages=['<b>evil</b> <script>x</script>'])
    html = login(app).get('/dashboard').get_data(as_text=True)
    assert '<b>evil</b>' not in html
    assert '<script>x</script>' not in html
    assert '1 low-confidence finding is not included in these counts' in html
    findings_html = login(app).get('/findings').get_data(as_text=True)
    assert '&lt;b&gt;evil&lt;/b&gt;' in findings_html
    assert '<b>evil</b>' not in findings_html


# ── End-to-end through the worker fixture ─────────────────────────

def test_worker_stores_template_finding_as_counted_confidence(
        app, real_scanner_clone, monkeypatch):
    from shared.models import Scan, Finding, PostureScore
    raw = {'check_id': 'py.sqli', 'path': 'templates/profile.html',
           'start': {'line': 3},
           'extra': {'message': 'Unsafe SQL construction detected',
                     'severity': 'WARNING'}}
    set_scanners(monkeypatch, ok('semgrep', [raw]), ok('trivy'),
                 ok('gitleaks'))
    worker.process_job(worker_job(), app)

    with app.app_context():
        scan = Scan.query.one()
        assert scan.status == 'completed'
        f = Finding.query.filter_by(scan_id=scan.id).one()
        assert f.confidence_label in ('Review Needed', 'Confirmed')
        assert f.confidence_score >= 5.0
        posture = PostureScore.query.filter_by(scan_id=scan.id).one()
        assert posture.score < 10.0      # it now counts toward the score


def test_worker_still_penalises_findings_in_real_test_files(
        app, real_scanner_clone, monkeypatch):
    from shared.models import Scan, Finding
    raw = {'check_id': 'py.sqli', 'path': 'tests/test_x.py',
           'start': {'line': 7},
           'extra': {'message': 'Unsafe SQL construction detected',
                     'severity': 'WARNING'}}
    set_scanners(monkeypatch, ok('semgrep', [raw]), ok('trivy'),
                 ok('gitleaks'))
    worker.process_job(worker_job(), app)

    with app.app_context():
        scan = Scan.query.one()
        f = Finding.query.filter_by(scan_id=scan.id).one()
        assert f.confidence_score == 5.0
        assert f.confidence_label == 'Review Needed'
