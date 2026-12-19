"""Patch 13: anonymous pages must not render the authenticated app shell.

SQLite only. Tests exercise rendered pages and the existing CSRF error
handler; no route, model or CSRF logic is changed by the patch.
"""
import re
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from flask import render_template
from jinja2 import ChoiceLoader, DictLoader

from dashboard.app import create_app
from dashboard.csrf import SESSION_KEY
from shared.models import Repo, RepoConfig, Scan, User, db

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / 'dashboard' / 'templates'
CSS = ROOT / 'dashboard' / 'static' / 'css' / 'main.css'
NAV_LINKS = ('/dashboard', '/scans', '/findings', '/repositories',
             '/posture', '/reports')
SHELL_MARKERS = ('aria-label="Main"', 'side-nav', 'Guest', 'action="/logout"',
                 'class="app-shell"', 'class="main-content"')
AUTH_PAGES = NAV_LINKS + ('/repositories/1/config', '/scans/1')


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
        db.session.add(Scan(
            repo_id=repo.id, commit_hash='a' * 40, status='completed',
            started_at=started,
            completed_at=started + timedelta(minutes=1)))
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


def _token(html):
    match = re.search(r'name=["\']csrf_token["\']\s+value="([^"]+)"', html)
    assert match is not None
    return match.group(1)


def _html(response):
    assert response.status_code == 200
    return response.get_data(as_text=True)


def _assert_no_shell(html):
    for marker in SHELL_MARKERS:
        assert marker not in html, marker
    for href in NAV_LINKS:
        assert 'href="{}"'.format(href) not in html, href


# ── a. Anonymous login page ─────────────────────────────────────────

def test_anonymous_login_has_no_app_shell(application):
    html = _html(_anonymous(application).get('/login'))
    assert '<form method="POST" action="/login">' in html
    assert 'name="username"' in html and 'id="username"' in html
    assert 'name="password"' in html and 'id="password"' in html
    assert re.search(r'name=["\']csrf_token["\']', html)
    assert 'data-theme-choice="light"' in html
    assert 'data-theme-choice="dark"' in html
    assert 'aria-pressed="false"' in html and 'aria-pressed="true"' in html
    assert 'localStorage.getItem(key)' in html
    assert "new CustomEvent('dg-theme-change'" in html
    assert html.index('localStorage.getItem(key)') < html.index('css/main.css')
    _assert_no_shell(html)


# ── b. Logout redirect back to a clean login page ──────────────────

def test_logout_shows_flash_and_no_sidebar(application):
    client = _authenticated(application)
    _html(client.get('/dashboard'))
    with client.session_transaction() as sess:
        token = sess.get(SESSION_KEY)
    assert token
    response = client.post('/logout', data={'csrf_token': token},
                           follow_redirects=True)
    html = _html(response)
    assert 'You have been logged out.' in html
    _assert_no_shell(html)


# ── c. Authenticated pages keep the full shell ─────────────────────

@pytest.mark.parametrize('path', AUTH_PAGES[:6])
def test_top_level_authenticated_pages_keep_full_sidebar(application, path):
    html = _html(_authenticated(application).get(path))
    assert 'aria-label="Main"' in html
    assert 'class="side-nav"' in html
    assert '<span>DevGuard</span>' in html
    for label in ('Dashboard', 'Scans', 'Findings', 'Repositories',
                  'Posture', 'Reports'):
        assert '<span>{}</span>'.format(label) in html
    assert html.count('aria-current="page"') == 1
    assert 'class="side-user" title="tester">tester<' in html
    logout = re.search(r'<form[^>]*action="/logout"[^>]*>.*?</form>',
                       html, re.S | re.I)
    assert logout is not None, path
    assert 'method="POST"' in logout.group(0)
    assert re.search(r'name=["\']csrf_token["\']', logout.group(0))


@pytest.mark.parametrize('path', AUTH_PAGES[6:])
def test_detail_authenticated_pages_keep_shell_without_current_item(
        application, path):
    html = _html(_authenticated(application).get(path))
    assert 'aria-label="Main"' in html
    assert 'class="side-user" title="tester">tester<' in html
    assert 'action="/logout"' in html
    assert html.count('aria-current="page"') == 0


# ── d. base.html is safe for anonymous users ───────────────────────

def test_base_html_anonymous_render_hides_nav_and_logout(application):
    template = ('{% extends "base.html" %}'
                '{% block title %}Probe{% endblock %}'
                '{% block content %}<p>probe</p>{% endblock %}')
    application.jinja_loader = ChoiceLoader([
        DictLoader({'__anonymous_probe.html': template}),
        application.jinja_loader,
    ])
    application.add_url_rule(
        '/__anonymous_probe', '__anonymous_probe',
        lambda: render_template('__anonymous_probe.html'))
    html = _html(_anonymous(application).get('/__anonymous_probe'))
    assert '<p>probe</p>' in html
    # The probe intentionally uses base.html, so only the shell's protected
    # contents must disappear; the app-shell wrapper itself is expected.
    for marker in ('aria-label="Main"', 'class="side-nav"', 'Guest',
                   'action="/logout"'):
        assert marker not in html, marker
    for href in NAV_LINKS:
        assert 'href="{}"'.format(href) not in html, href


# ── e. CSRF error page ─────────────────────────────────────────────

@pytest.mark.parametrize('authenticated', [False, True])
def test_csrf_error_page_is_400_and_themed(application, authenticated):
    client = _authenticated(application) if authenticated else _anonymous(application)
    response = client.post('/logout', data={})
    assert response.status_code == 400
    html = response.get_data(as_text=True)
    assert 'Session expired, please try again.' in html
    assert 'css/main.css' in html
    assert 'localStorage.getItem(key)' in html
    assert '#0a0f12' not in html and '#e6edf1' not in html
    assert ('href="/dashboard"' in html) is authenticated


# ── f. Failed and successful logins ────────────────────────────────

def test_failed_login_rerenders_public_page_and_success_redirects(application):
    client = _anonymous(application)
    first = _html(client.get('/login'))
    response = client.post('/login', data={
        'csrf_token': _token(first), 'username': 'tester',
        'password': 'wrong'})
    html = _html(response)
    assert 'Invalid username or password.' in html
    _assert_no_shell(html)

    second = _html(client.get('/login'))
    response = client.post('/login', data={
        'csrf_token': _token(second), 'username': 'tester',
        'password': 'correct'})
    assert response.status_code == 302
    assert response.headers['Location'].endswith('/dashboard')


# ── g. Static contracts ────────────────────────────────────────────

def test_public_layout_static_contract():
    css = CSS.read_text(encoding='utf-8')
    assert not re.search(r'9999?px', css)
    assert not re.search(r'border-radius\s*:\s*50px', css)
    for path in sorted(TEMPLATES.glob('*.html')):
        text = path.read_text(encoding='utf-8')
        assert not re.search(r'9999?px', text), path
        assert not re.search(r'border-radius\s*:\s*50px', text), path

    base = (TEMPLATES / 'base.html').read_text(encoding='utf-8')
    public = (TEMPLATES / 'base_public.html').read_text(encoding='utf-8')
    login = (TEMPLATES / 'login.html').read_text(encoding='utf-8')
    for source in (base, public):
        assert '{% include "_head.html" %}' in source
        assert '{% include "_theme_script.html" %}' in source
    assert '{% extends "base_public.html" %}' in login
    assert '{% if current_user.is_authenticated %}' in base
