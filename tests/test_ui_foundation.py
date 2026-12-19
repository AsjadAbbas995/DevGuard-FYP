"""Patch 9 / 9B: UI foundation and dashboard structure contracts.

These tests read the shipped templates/CSS and render pages through the
existing SQLite test app. No backend behaviour is exercised here beyond the
read-only dashboard route that supplies the page data.
"""
import html as html_lib
import re
from datetime import datetime
from pathlib import Path

import pytest

from tests.test_confidence_filter import seed_dashboard_scan
from tests.test_dgc01_corrections import login, seed_scan
from tests.test_worker_integration import app  # noqa: F401  (fixture)


ROOT = Path(__file__).resolve().parents[1]
DASHBOARD = ROOT / 'dashboard'
CSS = DASHBOARD / 'static' / 'css' / 'main.css'
BASE = DASHBOARD / 'templates' / 'base.html'
BASE_PUBLIC = DASHBOARD / 'templates' / 'base_public.html'
HEAD = DASHBOARD / 'templates' / '_head.html'
THEME_SCRIPT = DASHBOARD / 'templates' / '_theme_script.html'
THEME_CONTROLS = DASHBOARD / 'templates' / '_theme_controls.html'
THEME_CONTROLS_SCRIPT = DASHBOARD / 'templates' / '_theme_controls_script.html'
DASHBOARD_TEMPLATE = DASHBOARD / 'templates' / 'dashboard.html'
LOGIN_TEMPLATE = DASHBOARD / 'templates' / 'login.html'
POSTURE_TEMPLATE = DASHBOARD / 'templates' / 'posture.html'


def _read(path):
    return path.read_text(encoding='utf-8')


def _block(source, selector):
    match = re.search(re.escape(selector) + r'\s*\{(.*?)\}', source, re.S)
    assert match, selector
    return match.group(1)


def _rule_blocks(source, selector):
    """Find CSS rule bodies whose selector list contains the selector."""
    matches = re.finditer(
        r'(?m)^([^{}]*' + re.escape(selector) + r'[^{}]*)\{(.*?)\}',
        source,
        re.S,
    )
    blocks = [match.group(2) for match in matches]
    assert blocks, selector
    return blocks


def _token(block, name):
    match = re.search(r'--' + re.escape(name) + r'\s*:\s*([^;]+);', block)
    assert match, name
    return match.group(1).strip()


def _visible_text(fragment):
    return html_lib.unescape(re.sub(r'<[^>]+>', ' ', fragment))


def _scanner_row_text(fragment, scanner):
    for row in re.findall(r'<li class="scanner-row">.*?</li>', fragment, re.S):
        if '>' + scanner.upper() + '<' in row:
            return _visible_text(row)
    return ''


def _seed_rich_scan(app, rows, scanner_runs=None):
    """Insert one completed scan with explicit findings and scanner runs."""
    from shared.models import (
        Repo, Scan, Finding, PostureScore, ScanScannerRun, db,
    )
    with app.app_context():
        repo = Repo.query.filter_by(name='rich-repo').first()
        if not repo:
            repo = Repo(name='rich-repo',
                        github_url='https://github.com/o/rich.git')
            db.session.add(repo)
            db.session.commit()
        scan = Scan(repo_id=repo.id, commit_hash='abcdef1234567890',
                    status='completed',
                    started_at=datetime(2026, 11, 5, 9, 30))
        db.session.add(scan)
        db.session.commit()
        for message, severity, confidence, label, tool, path, line in rows:
            db.session.add(Finding(
                scan_id=scan.id, tool=tool, rule_id='R-1',
                file_path=path, line_number=line, message=message,
                raw_severity='ERROR', normalized_severity=severity,
                confidence_label=label, confidence_score=confidence))
        db.session.add(PostureScore(scan_id=scan.id, repo_id=repo.id,
                                    score=7.5))
        for scanner, status, count, seconds in (scanner_runs or []):
            db.session.add(ScanScannerRun(
                scan_id=scan.id, scanner=scanner, status=status,
                finding_count=count, duration_seconds=seconds))
        db.session.commit()
        return scan.id


# ── TOKENS / CSS ────────────────────────────────────────────────────

def test_dark_tokens_and_light_override_are_exact():
    css = _read(CSS)
    dark = _block(css, ':root')
    light = _block(css, '[data-theme="light"]')

    dark_expected = {
        'bg-base': '#0a0f12',
        'bg-nav': '#0d1317',
        'bg-surface': '#11181d',
        'border': '#1e2a31',
        'border-subtle': '#161f26',
        'text': '#e6edf1',
        'text-strong': '#f3f7f9',
        'text-2': '#c3cdd4',
        'muted': '#98a6b0',
        'accent': '#2dd4bf',
        'critical': '#f87171',
        'high': '#fb923c',
        'medium': '#facc15',
        'low': '#4ade80',
        'ok': '#4ade80',
    }
    light_expected = {
        'bg-base': '#f4f6f8',
        'bg-nav': '#ffffff',
        'bg-surface': '#ffffff',
        'border': '#dfe5ea',
        'border-subtle': '#edf1f4',
        'text': '#14202a',
        'text-strong': '#0b141b',
        'text-2': '#35444f',
        'muted': '#5b6b77',
        'accent': '#0f766e',
        'critical': '#dc2626',
        'high': '#ea580c',
        'medium': '#ca8a04',
        'low': '#16a34a',
        'ok': '#16a34a',
    }
    for name, value in dark_expected.items():
        assert _token(dark, name) == value
    for name, value in light_expected.items():
        assert _token(light, name) == value

    for name, value in {
        'badge-critical-text': '#b91c1c',
        'badge-high-text': '#c2410c',
        'badge-medium-text': '#a16207',
        'badge-ok-text': '#15803d',
    }.items():
        assert _token(light, name) == value

    assert _token(dark, 'radius-sm') == '4px'
    assert _token(dark, 'radius-md') == '6px'
    assert _token(dark, 'radius-lg') == '8px'
    assert 'rgba(248, 113, 113, 0.14)' in dark
    assert 'rgba(220, 38, 38, 0.10)' in light
    assert 'rgba(45, 212, 191, 0.13)' in dark
    assert 'rgba(15, 118, 110, 0.13)' in light

    # Old variable names still resolve, so untouched pages follow the theme.
    for alias in ('bg-base', 'bg-card', 'text-primary', 'text-secondary',
                  'text-muted', 'border-light', 'accent-glow'):
        assert re.search(r'--' + re.escape(alias) + r'\s*:', dark)


def test_no_pill_radii_or_glow():
    css = _read(CSS)
    for path in DASHBOARD.rglob('*'):
        if path.is_file() and path.suffix in ('.css', '.html'):
            text = _read(path)
            assert not re.search(r'9999?px', text), path
            assert not re.search(r'border-radius\s*:\s*50px', text), path

    assert 'box-shadow' not in css
    assert 'text-shadow' not in css
    assert 'drop-shadow' not in css

    for selector in ('.status-badge', '.severity-badge', '.confidence-badge',
                     '.theme-btn', '.toggle-slider', '.input-wrapper input'):
        blocks = _rule_blocks(css, selector)
        assert any('border-radius: var(--radius-sm)' in block
                   for block in blocks), selector


def test_no_legacy_markers_remain():
    for path in DASHBOARD.rglob('*'):
        if path.is_file() and path.suffix in ('.css', '.html'):
            text = _read(path)
            assert 'MAIN MENU' not in text, path
            assert 'ANALYTICS' not in text, path
            assert 'data-legacy-notice' not in text, path


def test_icon_sidebar_and_card_css_contract():
    css = _read(CSS)
    assert 'grid-template-columns: 96px minmax(0, 1fr)' in css
    assert 'padding: 28px 36px 48px' in css
    assert 'width: 96px' in css
    assert 'font-size: 11px' in css
    assert 'var(--accent-active)' in css
    assert '@media (max-width: 760px)' in css
    assert ':focus-visible' in css
    assert 'outline: 2px solid var(--accent)' in css
    assert '@media (prefers-reduced-motion: reduce)' in css
    assert '.table-wrapper' in css
    assert 'overflow-x: auto' in css
    assert 'minmax(210px, 1fr)' in css
    assert 'repeat(auto-fit' in css
    assert 'padding: var(--space-4)' in css
    assert not re.search(r'\.stat-card::before', css)
    assert 'padding: 20px 22px' in css


# ── TEMPLATE CONTRACTS ──────────────────────────────────────────────

def test_base_bootstraps_theme_before_stylesheet_and_keeps_cdns():
    base = _read(BASE)
    # The head and scripts now live in shared includes used by both shells.
    assert '{% include "_theme_script.html" %}' in base
    assert '{% include "_head.html" %}' in base
    assert '{% include "_theme_controls.html" %}' in base
    assert '{% include "_theme_controls_script.html" %}' in base
    assert base.index('{% include "_theme_script.html" %}') < base.index(
        '{% include "_head.html" %}')

    source = (_read(THEME_SCRIPT) + _read(HEAD)
              + _read(THEME_CONTROLS) + _read(THEME_CONTROLS_SCRIPT))
    assert "'dg-theme'" in source
    assert 'localStorage.getItem(key)' in source
    assert "prefers-color-scheme: light" in source
    assert "setAttribute('data-theme', theme)" in source
    assert re.search(r'try\s*\{\s*localStorage\.setItem', source)
    assert "new CustomEvent('dg-theme-change'" in source
    assert 'data-theme-choice="light"' in source
    assert 'data-theme-choice="dark"' in source
    assert source.count('aria-pressed="') >= 2

    assert 'family=Inter' in source
    assert 'font-awesome/6.5.0' in source
    # Chart.js is now local and only loaded by pages that draw charts.
    assert 'chart.js' not in _read(HEAD)
    assert 'cdn.jsdelivr.net' not in source

    for endpoint in ('logout', 'dashboard', 'scans', 'findings',
                     'repositories', 'posture', 'reports'):
        assert "url_for('{}'".format(endpoint) in base


def test_login_keeps_form_contract_and_adds_theme_controls():
    login_html = _read(LOGIN_TEMPLATE)
    public = _read(BASE_PUBLIC)
    # login extends the public shell; the head comes from shared includes.
    assert '{% extends "base_public.html" %}' in login_html
    assert '{% include "_theme_script.html" %}' in public
    assert '{% include "_head.html" %}' in public
    assert public.index('{% include "_theme_script.html" %}') < public.index(
        '{% include "_head.html" %}')
    source = _read(THEME_SCRIPT) + _read(HEAD) + _read(THEME_CONTROLS)
    assert 'localStorage.getItem(key)' in source
    assert "setAttribute('data-theme', theme)" in source
    assert 'data-theme-choice="light"' in source
    assert 'data-theme-choice="dark"' in source
    assert 'action="{{ url_for(\'login\') }}"' in login_html
    assert 'name="username"' in login_html
    assert 'id="username"' in login_html
    assert 'name="password"' in login_html
    assert 'id="password"' in login_html


def test_no_template_uses_safe_filter():
    for path in DASHBOARD.glob('templates/*.html'):
        assert '|safe' not in _read(path), path


def test_charts_read_tokens_and_repaint_on_theme_change():
    dashboard_html = _read(DASHBOARD_TEMPLATE)
    posture_html = _read(POSTURE_TEMPLATE)

    for source in (dashboard_html, posture_html):
        assert 'window.dgThemeColors' in source
        assert "dg-theme-change" in source
        assert '.update()' in source
        assert 'palette.' in source
        assert 'themed.' in source

    for hardcoded in ('#ef4444', '#f97316', '#eab308', '#22c55e',
                      '#00d4ff', 'rgba(255,255,255,0.05)'):
        assert hardcoded not in dashboard_html
        assert hardcoded not in posture_html

    assert 'id="severityChart"' in dashboard_html
    assert 'id="postureChart"' in posture_html
    assert 'cutout:' in dashboard_html
    assert '{{ chart_labels | tojson }}' in posture_html
    assert '{{ chart_data | tojson }}' in posture_html


# ── RENDERED SHELL ──────────────────────────────────────────────────

def test_icon_sidebar_shell_replaces_old_navbar(app):
    html = login(app).get('/dashboard').get_data(as_text=True)

    assert 'aria-label="Main"' in html
    assert 'class="side-brand"' in html
    assert '>DevGuard</span>' in html
    for label in ('Dashboard', 'Scans', 'Findings', 'Repositories',
                  'Posture', 'Reports'):
        assert '<span>{}</span>'.format(label) in html, label
    assert html.count('aria-current="page"') == 1

    assert 'MAIN MENU' not in html
    assert 'ANALYTICS' not in html
    assert 'class="navbar' not in html
    assert 'class="layout"' not in html
    assert 'class="sidebar"' not in html

    assert '<main class="main-content">' in html
    assert html.index('class="main-content"') < html.index('data-theme-choice')
    assert 'class="page-topbar"' in html
    assert 'class="side-user"' in html
    logout_form = re.search(r'<form[^>]*action="/logout"[^>]*>', html)
    assert logout_form is not None
    assert 'method="POST"' in logout_form.group(0)
    assert '<span>Logout</span>' in html


# ── RENDERED DASHBOARD ──────────────────────────────────────────────

def test_page_status_codes(app):
    client = app.test_client()
    assert client.get('/').status_code in (302, 307)
    assert client.get('/login').status_code == 200
    assert client.get('/dashboard').status_code == 302

    authed = login(app)
    for path in ('/dashboard', '/scans', '/findings', '/repositories',
                 '/posture', '/reports'):
        response = authed.get(path)
        assert response.status_code == 200, (path, response.status_code)


def test_dashboard_sections_present_and_old_style_absent(app):
    seed_dashboard_scan(app)
    html = login(app).get('/dashboard').get_data(as_text=True)

    for label in ('Posture score', 'Critical', 'High', 'Medium',
                  'Latest scan', 'Findings by severity', 'Needs attention',
                  'Confidence', 'Recent scans'):
        assert label in html, label
    assert 'Security Dashboard' not in html
    assert 'badge-live' not in html
    assert '>Live<' not in html
    assert 'stat-card' not in html
    assert 'kpi-grid' in html
    assert 'Latest scan of dash-repo' in html


def test_completed_scan_shows_the_route_score(app):
    seed_scan(app, 'completed', 0, score=8.4, findings=1)
    html = login(app).get('/dashboard').get_data(as_text=True)
    assert re.search(r'posture-number[^>]*>\s*8\.4\s*<', html)
    assert '/ 10' in html
    assert 'N/A' not in html


def test_partial_scan_shows_na_and_no_score(app):
    seed_scan(app, 'partial', 0, findings=1)
    html = login(app).get('/dashboard').get_data(as_text=True)
    assert 'N/A' in html
    assert not re.search(r'posture-number[^>]*>\s*\d', html)
    assert 'No completed scan yet' in html


def test_no_scans_shows_friendly_empty_state(app):
    html = login(app).get('/dashboard').get_data(as_text=True)
    assert 'No scans yet' in html
    assert 'Push code to a connected repository to trigger your first scan' in html
    assert 'No findings in the latest scan' in html


def test_dashboard_numbers_still_come_from_route(app):
    seed_dashboard_scan(app)  # 2 counted critical + 3 excluded low-confidence
    html = login(app).get('/dashboard').get_data(as_text=True)

    assert re.search(r'data:\s*\[\s*2,\s*0,\s*0,\s*0\s*\]', html)
    assert re.search(r'<span class="stat-number">\s*2\s*</span>', html)
    assert '3 low-confidence findings are not included in these counts' in html
    assert '6.0' in html
    assert 'from last scan' not in html


@pytest.mark.parametrize('messages,expected', [
    ([], None),
    (['hidden'], '1 low-confidence finding is not included in these counts'),
    (['a', 'b', 'c'],
     '3 low-confidence findings are not included in these counts'),
])
def test_low_confidence_notice_grammar(app, messages, expected):
    seed_dashboard_scan(app, messages=messages)
    html = login(app).get('/dashboard').get_data(as_text=True)
    if expected is None:
        assert 'low-confidence finding' not in html
    else:
        assert expected in html
        assert 'data-legacy-notice' not in html
        assert 'findings are not included' in expected or \
            'finding is not included' in expected
        if expected.startswith('1 '):
            assert '1 low-confidence findings are not included' not in html


def test_attention_findings_order_exclusion_and_limit(app):
    rows = [
        ('low-sev', 2.0, 9.0, 'Confirmed', 'semgrep', 'a.py', 1),
        ('medium-one', 5.0, 8.0, 'Confirmed', 'semgrep', 'b.py', 2),
        ('critical-low-conf', 9.9, 2.0, 'Low Confidence', 'trivy', 'c.py', 3),
        ('critical-high-conf', 9.5, 9.5, 'Confirmed', 'semgrep', 'd.py', 4),
        ('critical-mid-conf', 9.5, 7.0, 'Confirmed', 'semgrep', 'e.py', 5),
        ('high-one', 7.5, 9.0, 'Confirmed', 'trivy', 'pkg', None),
        ('critical-tie-a', 9.8, 8.0, 'Confirmed', 'semgrep', 'f.py', 6),
        ('critical-tie-b', 9.8, 8.0, 'Confirmed', 'semgrep', 'g.py', 7),
    ]
    _seed_rich_scan(app, rows)
    html = login(app).get('/dashboard').get_data(as_text=True)

    assert 'critical-low-conf' not in html
    assert 'low-sev' not in html
    expected_order = ('critical-tie-a', 'critical-tie-b',
                      'critical-high-conf', 'critical-mid-conf', 'high-one')
    shown = [html.index(name) for name in expected_order if name in html]
    assert len(shown) == 5, html
    assert shown == sorted(shown)
    assert html.count('class="severity-badge') >= 5


def test_attention_is_empty_without_a_completed_scan(app):
    html = login(app).get('/dashboard').get_data(as_text=True)
    assert 'No findings in the latest scan' in html


def test_latest_scan_lists_each_scanner_run(app):
    _seed_rich_scan(app, [], [
        ('semgrep', 'success', 3, 1.2),
        ('trivy', 'timeout', 0, 5.0),
        ('gitleaks', 'success', 0, 0.4),
    ])
    html = login(app).get('/dashboard').get_data(as_text=True)

    for text in ('SEMGREP', '3 findings', '1.2s',
                 'TRIVY', 'Timed out', '5.0s',
                 'GITLEAKS', 'No secrets found', '0.4s'):
        assert text in html, text
    assert '0 findings' not in html
    assert 'A score is shown only when every scanner completed' in html


def test_hostile_finding_title_is_escaped_on_dashboard(app):
    _seed_rich_scan(app, [
        ('<script>alert(1)</script>', 9.5, 9.0, 'Confirmed',
         'semgrep', 'a.py', 1),
    ])
    html = login(app).get('/dashboard').get_data(as_text=True)
    assert '<script>alert(1)</script>' not in html
    assert '&lt;script&gt;alert(1)&lt;/script&gt;' in html


def test_trend_is_only_shown_when_route_supplies_it(app):
    seed_dashboard_scan(app)
    from shared.models import PostureScore, db
    with app.app_context():
        posture = PostureScore.query.first()
        posture.previous_score = 5.5
        db.session.commit()

    html = login(app).get('/dashboard').get_data(as_text=True)
    assert '+0.5 from last scan' in html
    assert '▲ +0.5 from last scan' in html


def test_hostile_finding_text_remains_escaped(app):
    seed_dashboard_scan(app, messages=['<b>evil</b> <script>x</script>'])
    client = login(app)
    dashboard_html = client.get('/dashboard').get_data(as_text=True)
    assert '<b>evil</b>' not in dashboard_html
    assert '<script>x</script>' not in dashboard_html

    findings_html = client.get('/findings').get_data(as_text=True)
    assert '&lt;b&gt;evil&lt;/b&gt;' in findings_html
    assert '<b>evil</b>' not in findings_html


# ── PATCH 9C: honest non-success scanner labels ─────────────────────

def test_non_success_scanner_runs_never_show_a_zero_count(app):
    _seed_rich_scan(app, [], [
        ('semgrep', 'success', 3, 1.2),
        ('trivy', 'timeout', 0, 5.0),
        ('gitleaks', 'success', 0, 0.4),
    ])
    html = login(app).get('/dashboard').get_data(as_text=True)

    assert '3 findings' in _scanner_row_text(html, 'semgrep')
    assert 'Timed out' in _scanner_row_text(html, 'trivy')
    assert 'No secrets found' in _scanner_row_text(html, 'gitleaks')
    assert '0 findings' not in html


def test_failed_scanner_run_shows_failed_not_zero(app):
    _seed_rich_scan(app, [], [('semgrep', 'failed', 0, 1.0)])
    html = login(app).get('/dashboard').get_data(as_text=True)

    assert 'Failed' in _scanner_row_text(html, 'semgrep')
    assert '0 findings' not in html


def test_not_installed_scanner_run_shows_label_not_zero(app):
    _seed_rich_scan(app, [], [('semgrep', 'not_installed', 0, 0.0)])
    html = login(app).get('/dashboard').get_data(as_text=True)

    assert 'Not installed' in _scanner_row_text(html, 'semgrep')
    assert '0 findings' not in html


def test_skipped_scanner_run_shows_label_not_zero(app):
    _seed_rich_scan(app, [], [('semgrep', 'skipped', 0, 0.0)])
    html = login(app).get('/dashboard').get_data(as_text=True)

    assert 'Skipped' in _scanner_row_text(html, 'semgrep')
    assert '0 findings' not in html


def test_parse_failed_scanner_run_shows_label_not_zero(app):
    _seed_rich_scan(app, [], [('semgrep', 'parse_failed', 0, 0.0)])
    html = login(app).get('/dashboard').get_data(as_text=True)

    assert 'Output could not be read' in _scanner_row_text(html, 'semgrep')
    assert '0 findings' not in html


if __name__ == '__main__':
    pytest.main([__file__])
