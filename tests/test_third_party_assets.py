"""Patch 14: Chart.js is local and chart-free pages load no third-party script.

SQLite only. The tests exercise rendered pages and the static file route;
no route, model, CSRF or scanner logic is changed by the patch.
"""
import hashlib
import re
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from dashboard.app import create_app
from shared.models import PostureScore, Repo, RepoConfig, Scan, User, db

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / 'dashboard' / 'templates'
VENDOR = ROOT / 'dashboard' / 'static' / 'vendor'
CHART_FILE = VENDOR / 'chart.umd.min.js'
VENDOR_DOC = VENDOR / 'VENDOR.md'
CHART_URL = '/static/vendor/chart.umd.min.js'
CHART_PAGES = {'/dashboard', '/posture'}
ALL_PAGES = CHART_PAGES | {
    '/scans', '/findings', '/repositories', '/reports',
    '/repositories/1/config', '/scans/1',
}
FA_INTEGRITY = (
    'sha512-Avb2QiuDEEvB4bZJYdft2mNjVShBftLdPG8FJ0V7irTLQ8Uo0qcPxh4Plq7'
    'G5tGm0rU+1SPhVotteLpBERwTkw=='
)


@pytest.fixture
def application():
    application = create_app()
    with application.app_context():
        db.create_all()
        user = User(username='tester', is_admin=True)
        user.set_password('correct')
        db.session.add(user)
        repo = Repo(name='r', github_url='https://github.com/o/r.git')
        db.session.add(repo)
        db.session.commit()
        db.session.add(RepoConfig(
            repo_id=repo.id, run_semgrep=True, run_trivy=True,
            run_gitleaks=True, severity_threshold=0.0))
        started = datetime(2026, 1, 1)
        scan = Scan(
            repo_id=repo.id, commit_hash='a' * 40, status='completed',
            started_at=started,
            completed_at=started + timedelta(minutes=1))
        db.session.add(scan)
        db.session.commit()
        db.session.add(PostureScore(
            scan_id=scan.id, repo_id=repo.id, score=8.0,
            created_at=started + timedelta(minutes=2)))
        db.session.commit()
    return application


def _anonymous(application):
    return application.test_client()


def _authenticated(application):
    client = application.test_client()
    with client.session_transaction() as sess:
        sess['_user_id'] = '1'
        sess['_fresh'] = True
    return client


def _html(response):
    assert response.status_code == 200
    return response.get_data(as_text=True)


def _script_sources(html):
    return re.findall(
        r'<script\b[^>]*\bsrc\s*=\s*["\']([^"\']+)["\']', html, re.I)


# ── a. Public pages load no external script and never mention Chart.js ──

def test_public_pages_have_no_external_script_or_chart_reference(application):
    client = _anonymous(application)
    pages = {'login': _html(client.get('/login'))}
    csrf = client.post('/logout', data={})
    assert csrf.status_code == 400
    pages['csrf_error'] = csrf.get_data(as_text=True)

    for name, html in pages.items():
        for source in _script_sources(html):
            assert not source.lower().startswith(('http://', 'https://', '//')), (
                name, source)
        assert 'chart.js' not in html.lower(), name
        assert 'chart.umd.min.js' not in html.lower(), name
        assert 'cdn.jsdelivr.net' not in html, name


# ── b. Only the two chart pages load the local vendor script ─────────

@pytest.mark.parametrize('path', sorted(CHART_PAGES))
def test_chart_pages_load_local_vendor_before_inline_chart_code(
        application, path):
    html = _html(_authenticated(application).get(path))
    assert html.count(CHART_URL) == 1, path
    script_at = html.index(CHART_URL)
    chart_at = html.index('new Chart(')
    assert script_at < chart_at, path
    assert 'window.dgThemeColors' in html, path


def test_other_pages_do_not_load_the_vendor_script(application):
    client = _authenticated(application)
    for path in sorted(ALL_PAGES - CHART_PAGES):
        html = _html(client.get(path))
        assert CHART_URL not in html, path
        assert 'chart.umd.min.js' not in html, path


# ── c. Vendored bytes and documented version agree ──────────────────

def test_vendored_chart_file_matches_vendor_documentation():
    assert CHART_FILE.is_file()
    header = CHART_FILE.read_text(encoding='utf-8')[:500]
    match = re.search(r'Chart\.js v(\d+\.\d+\.\d+)', header)
    assert match is not None
    version = match.group(1)

    doc = VENDOR_DOC.read_text(encoding='utf-8')
    doc_version = re.search(r'\*\*Exact version:\*\*\s*`([^`]+)`', doc)
    doc_sha = re.search(r'\*\*SHA-256:\*\*\s*`([0-9a-f]{64})`', doc)
    assert doc_version is not None and doc_sha is not None
    assert doc_version.group(1) == version

    digest = hashlib.sha256(CHART_FILE.read_bytes()).hexdigest()
    assert digest == doc_sha.group(1)


# ── d. Font Awesome stylesheet has published SRI ────────────────────

def test_font_awesome_link_has_published_sri():
    head = (TEMPLATES / '_head.html').read_text(encoding='utf-8')
    link = re.search(
        r'<link\b[^>]*cdnjs\.cloudflare\.com/ajax/libs/font-awesome/'
        r'6\.5\.0/css/all\.min\.css[^>]*>', head)
    assert link is not None
    assert 'integrity="{}"'.format(FA_INTEGRITY) in link.group(0)
    assert 'crossorigin="anonymous"' in link.group(0)


# ── e. No template uses the old CDN ─────────────────────────────────

def test_no_template_references_the_old_chart_cdn():
    for path in sorted(TEMPLATES.glob('*.html')):
        assert 'cdn.jsdelivr.net' not in path.read_text(encoding='utf-8'), path


# ── f. Static vendor file is served ─────────────────────────────────

def test_vendor_script_is_served_as_javascript(application):
    response = _anonymous(application).get(CHART_URL)
    assert response.status_code == 200
    assert 'javascript' in response.content_type.lower()
    assert response.data == CHART_FILE.read_bytes()


# ── g. Chart page rendering and theme hooks are intact ──────────────

@pytest.mark.parametrize('path', sorted(CHART_PAGES))
def test_chart_pages_still_render_with_theme_hooks(application, path):
    html = _html(_authenticated(application).get(path))
    assert 'window.dgThemeColors' in html
    assert "dg-theme-change" in html
