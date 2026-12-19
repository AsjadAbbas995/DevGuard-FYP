"""Patch 11: default-deny CSRF protection for every dashboard write route.

SQLite only. No test here touches the network or a real repository; the
webhook signatures are computed locally with a test-only secret.
"""
import hashlib
import hmac
import json
import logging
import re
from datetime import datetime
from pathlib import Path

import pytest
import sqlalchemy as sa

import pipeline.queue_manager as qm
import pipeline.remote_ref as remote_ref
import pipeline.worker as worker
from dashboard.csrf import EXEMPT_ENDPOINTS, SESSION_KEY
from tests.conftest import TEST_SECRET, post_push, push_payload

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / 'dashboard' / 'templates'
MESSAGE = 'Session expired, please try again.'
SHA = 'a' * 40
REPO_URL = 'https://github.com/o/r.git'
AUTH_PAGES = (
    '/dashboard', '/scans', '/findings', '/repositories', '/posture',
    '/reports', '/repositories/1/config', '/scans/1',
)
WRITE_METHODS = {'POST', 'PUT', 'PATCH', 'DELETE'}


@pytest.fixture
def app(monkeypatch):
    import pipeline.orchestrator as orch
    from dashboard.app import create_app
    from shared.models import Repo, RepoConfig, Scan, User, db

    monkeypatch.setenv('WEBHOOK_SECRET', TEST_SECRET)
    monkeypatch.setenv('BLOCKED_PUSH_SECRET', TEST_SECRET)
    monkeypatch.setattr(
        remote_ref, 'resolve_default_branch_head', lambda url: (SHA, 'main'))
    monkeypatch.setattr(worker, 'worker_is_running', lambda: True)
    monkeypatch.setattr(worker, 'get_worker_status', lambda: {
        'state': 'running', 'restart_count': 0, 'stuck_suspected': False,
    })

    jobs = []

    def queue_add(name, url, commit, config, **kwargs):
        jobs.append({'repo_name': name, 'repo_url': url,
                     'commit_hash': commit, 'config': config})
        return jobs[-1]

    monkeypatch.setattr(qm, 'add_job', queue_add)
    monkeypatch.setattr(orch, 'add_job', lambda **kwargs: jobs.append(kwargs))
    monkeypatch.setattr(orch, 'get_repo_config',
                        lambda name, url, **kwargs: {'run_semgrep': True})
    monkeypatch.setattr(orch, 'queue_size', lambda: len(jobs))

    application = create_app()
    application.register_blueprint(orch.pipeline_bp)
    with application.app_context():
        db.create_all()
        user = User(username='tester', is_admin=True)
        user.set_password('correct')
        db.session.add(user)
        db.session.commit()
        repo = Repo(name='r', github_url=REPO_URL, owner_id=user.id)
        db.session.add(repo)
        db.session.commit()
        db.session.add(RepoConfig(
            repo_id=repo.id, run_semgrep=True, run_trivy=True,
            run_gitleaks=True, severity_threshold=0.0))
        db.session.add(Scan(repo_id=repo.id, commit_hash=SHA,
                            status='completed', started_at=datetime.utcnow()))
        db.session.commit()
    return application, jobs


@pytest.fixture
def client(app):
    application, _jobs = app
    test_client = application.test_client()
    with test_client.session_transaction() as sess:
        sess['_user_id'] = '1'
        sess['_fresh'] = True
    return test_client


def _extract_token(html):
    match = re.search(r'name=["\']csrf_token["\']\s+value="([^"]+)"', html)
    assert match is not None
    return match.group(1)


def _session_token(client):
    with client.session_transaction() as sess:
        return sess.get(SESSION_KEY)


def _db_snapshot(application):
    from shared.models import db
    with application.app_context():
        names = set(sa.inspect(db.engine).get_table_names())
        result = {}
        for table in db.metadata.sorted_tables:
            if table.name not in names:
                continue
            rows = db.session.execute(sa.select(table)).all()
            result[table.name] = tuple(
                tuple(str(value) for value in row) for row in rows
            )
        return result


def _config_values(application):
    from shared.models import RepoConfig
    with application.app_context():
        config = RepoConfig.query.filter_by(repo_id=1).one()
        return (config.run_semgrep, config.run_trivy,
                config.run_gitleaks, config.severity_threshold)


def _rule_path(rule):
    path = re.sub(r'<int:[^>]+>', '1', rule.rule)
    return re.sub(r'<[^>]+>', 'x', path)


# ── 1. Exhaustive write-route sweep ─────────────────────────────────

def test_every_write_route_rejects_missing_and_wrong_tokens(app, client):
    application, jobs = app
    token = _extract_token(client.get('/dashboard').get_data(as_text=True))
    assert _session_token(client) == token
    wrong = token + '-wrong'

    write_rules = []
    for rule in application.url_map.iter_rules():
        methods = WRITE_METHODS.intersection(rule.methods)
        if not methods or rule.endpoint in EXEMPT_ENDPOINTS:
            continue
        write_rules.append((rule, sorted(methods)))

    assert write_rules, 'no write rules found'
    endpoints = {rule.endpoint for rule, _ in write_rules}
    assert {'login', 'logout', 'save_repo_config'} <= endpoints

    for rule, methods in write_rules:
        path = _rule_path(rule)
        for method in methods:
            for label, supplied in (('missing', None), ('wrong', wrong)):
                before_db = _db_snapshot(application)
                before_jobs = list(jobs)
                data = {} if supplied is None else {'csrf_token': supplied}
                response = client.open(path, method=method, data=data)
                assert response.status_code == 400, (rule.endpoint, label)
                assert MESSAGE in response.get_data(as_text=True)
                assert _db_snapshot(application) == before_db, (
                    rule.endpoint, label)
                assert jobs == before_jobs, (rule.endpoint, label)


def test_unknown_write_endpoint_is_not_crashing(app, client):
    application, _jobs = app
    before_db = _db_snapshot(application)
    for method in ('POST', 'PUT', 'PATCH', 'DELETE'):
        response = client.open('/route-that-does-not-exist', method=method,
                               data={})
        assert response.status_code == 400
        assert MESSAGE in response.get_data(as_text=True)
    assert client.get('/route-that-does-not-exist').status_code == 404
    assert _db_snapshot(application) == before_db


# ── 2. HMAC webhooks are exempt by exact endpoint name ──────────────

def test_exact_webhook_endpoints_are_exempt(app):
    application, _jobs = app
    client = application.test_client()

    signed = post_push(client, push_payload())
    assert signed.status_code == 200

    body = json.dumps(push_payload()).encode()
    unsigned = client.post('/webhook', data=body, headers={
        'Content-Type': 'application/json',
        'X-GitHub-Event': 'push',
    })
    assert unsigned.status_code == 401
    assert MESSAGE not in unsigned.get_data(as_text=True)

    status = client.get('/webhook/status')
    assert status.status_code == 200

    blocked_body = json.dumps({
        'repo_name': 'r', 'repo_url': REPO_URL,
    }).encode()
    signature = hmac.new(TEST_SECRET.encode(), blocked_body,
                         hashlib.sha256).hexdigest()
    signed_blocked = client.post('/webhook/blocked-push', data=blocked_body,
                                 headers={
        'Content-Type': 'application/json',
        'X-DevGuard-Signature': 'sha256=' + signature,
    })
    assert signed_blocked.status_code == 200

    unsigned_blocked = client.post('/webhook/blocked-push', data=blocked_body,
                                   headers={'Content-Type': 'application/json'})
    assert unsigned_blocked.status_code == 401
    assert MESSAGE not in unsigned_blocked.get_data(as_text=True)


def test_pipeline_blueprint_is_not_wholesale_exempt(monkeypatch):
    from flask import Blueprint
    from dashboard.app import create_app

    probe_bp = Blueprint('pipeline', __name__)

    @probe_bp.route('/pipeline-probe', methods=['POST'])
    def probe():
        return 'reached', 200

    application = create_app()
    application.register_blueprint(probe_bp)
    response = application.test_client().post('/pipeline-probe')
    assert response.status_code == 400
    assert MESSAGE in response.get_data(as_text=True)


# ── 3. Login token flow ──────────────────────────────────────────────

def test_login_requires_valid_token_and_rotates_it(app):
    application, _jobs = app
    client = application.test_client()
    page = client.get('/login').get_data(as_text=True)
    token = _extract_token(page)
    assert _session_token(client) == token

    for label, supplied in (('missing', None), ('wrong', token + '-wrong')):
        fresh = application.test_client()
        data = {'username': 'tester', 'password': 'correct'}
        if supplied is not None:
            data['csrf_token'] = supplied
        response = fresh.post('/login', data=data)
        assert response.status_code == 400, label
        assert MESSAGE in response.get_data(as_text=True)
        with fresh.session_transaction() as sess:
            assert '_user_id' not in sess, label
            flashes = [str(item) for item in sess.get('_flashes', [])]
        assert not any('Welcome back' in item for item in flashes)

    response = client.post('/login', data={
        'username': 'tester', 'password': 'correct', 'csrf_token': token,
    })
    assert response.status_code == 302
    assert '/dashboard' in response.headers['Location']
    with client.session_transaction() as sess:
        assert sess['_user_id'] == '1'
        rotated = sess[SESSION_KEY]
    assert rotated != token


# ── 4. Config save token flow ───────────────────────────────────────

def test_config_save_requires_valid_token(app, client):
    application, _jobs = app
    token = _extract_token(
        client.get('/repositories/1/config').get_data(as_text=True))
    before = _config_values(application)

    wrong = client.post('/repositories/1/config/save', data={
        'run_trivy': 'on', 'severity_threshold': '5',
        'csrf_token': token + '-wrong',
    })
    assert wrong.status_code == 400
    assert MESSAGE in wrong.get_data(as_text=True)
    assert _config_values(application) == before

    valid = client.post('/repositories/1/config/save', data={
        'run_semgrep': 'on', 'severity_threshold': '5',
        'csrf_token': token,
    })
    assert valid.status_code == 302
    assert _config_values(application) == (True, False, False, 5.0)


def test_header_token_is_accepted(app, client):
    application, _jobs = app
    token = _extract_token(
        client.get('/repositories/1/config').get_data(as_text=True))
    response = client.post('/repositories/1/config/save',
                           data={'run_semgrep': 'on',
                                 'severity_threshold': '2'},
                           headers={'X-CSRF-Token': token})
    assert response.status_code == 302
    assert _config_values(application) == (True, False, False, 2.0)


# ── 5. Logout token flow and method ─────────────────────────────────

def _assert_logged_in(client):
    with client.session_transaction() as sess:
        assert sess.get('_user_id') == '1'


def test_post_logout_with_token_clears_session_and_token(app, client):
    token = _extract_token(client.get('/dashboard').get_data(as_text=True))
    response = client.post('/logout', data={'csrf_token': token})
    assert response.status_code == 302
    assert '/login' in response.headers['Location']
    with client.session_transaction() as sess:
        assert '_user_id' not in sess
        assert SESSION_KEY not in sess


def test_post_logout_without_token_is_rejected(app, client):
    before_db = _db_snapshot(app[0])
    response = client.post('/logout', data={})
    assert response.status_code == 400
    assert MESSAGE in response.get_data(as_text=True)
    _assert_logged_in(client)
    assert _db_snapshot(app[0]) == before_db


def test_get_logout_is_method_not_allowed_and_keeps_session(app, client):
    before_db = _db_snapshot(app[0])
    response = client.get('/logout')
    assert response.status_code == 405
    _assert_logged_in(client)
    assert _db_snapshot(app[0]) == before_db


# ── 6. Rendering contracts ──────────────────────────────────────────

def test_login_and_config_forms_have_csrf_inputs(app, client):
    login_html = app[0].test_client().get('/login').get_data(as_text=True)
    login_form = re.search(r'<form[^>]*action="/login"[^>]*>.*?</form>',
                           login_html, re.S | re.I)
    assert login_form is not None
    assert re.search(r'name=["\']csrf_token["\']', login_form.group(0))

    config_html = client.get('/repositories/1/config').get_data(as_text=True)
    config_form = re.search(
        r'<form[^>]*action="/repositories/1/config/save"[^>]*>.*?</form>',
        config_html, re.S | re.I)
    assert config_form is not None
    assert re.search(r'name=["\']csrf_token["\']', config_form.group(0))


def test_every_authenticated_page_has_sidebar_logout_token(app, client):
    for path in AUTH_PAGES:
        html = client.get(path).get_data(as_text=True)
        form = re.search(r'<form[^>]*action="/logout"[^>]*>.*?</form>',
                         html, re.S | re.I)
        assert form is not None, path
        assert 'method="POST"' in form.group(0), path
        assert re.search(r'name=["\']csrf_token["\']', form.group(0)), path
        assert '<span>Logout</span>' in html, path


def test_all_post_templates_carry_csrf_inputs():
    for path in sorted(TEMPLATES.glob('*.html')):
        source = path.read_text(encoding='utf-8')
        for form in re.finditer(r'<form\b.*?</form>', source, re.S | re.I):
            block = form.group(0)
            if re.search(r'method\s*=\s*["\']POST["\']', block, re.I):
                assert re.search(r'name=["\']csrf_token["\']', block), path
        assert 'fetch(' not in source, path
        assert 'XMLHttpRequest' not in source, path


# ── 7. Session cookie hardening ─────────────────────────────────────

def test_cookie_flags_are_hardened_by_default(monkeypatch):
    monkeypatch.delenv('SESSION_COOKIE_SECURE', raising=False)
    from dashboard.app import create_app
    application = create_app()
    assert application.config['SESSION_COOKIE_HTTPONLY'] is True
    assert application.config['SESSION_COOKIE_SAMESITE'] == 'Lax'
    assert application.config['SESSION_COOKIE_SECURE'] is False

    cookie = application.test_client().get('/login').headers.get('Set-Cookie', '')
    assert 'HttpOnly' in cookie
    assert 'SameSite=Lax' in cookie
    assert 'Secure' not in cookie


@pytest.mark.parametrize('value, expected', [
    ('1', True), ('true', True), ('TRUE', True),
    ('0', False), ('yes', False), ('', False),
])
def test_session_cookie_secure_env_values(monkeypatch, value, expected):
    monkeypatch.setenv('SESSION_COOKIE_SECURE', value)
    from dashboard.app import create_app
    assert create_app().config['SESSION_COOKIE_SECURE'] is expected


# ── 8. Neither URL nor logs carry the token ─────────────────────────

def test_token_is_absent_from_urls_and_logs(app, caplog):
    application, _jobs = app
    caplog.set_level(logging.DEBUG)
    client = application.test_client()
    first = _extract_token(client.get('/login').get_data(as_text=True))
    responses = [client.post('/login', data={
        'username': 'tester', 'password': 'correct', 'csrf_token': first,
    })]
    second = _extract_token(
        client.get('/repositories/1/config').get_data(as_text=True))
    responses.append(client.post('/repositories/1/config/save', data={
        'run_semgrep': 'on', 'csrf_token': second,
    }))

    locations = [response.headers.get('Location', '') for response in responses]
    assert all(first not in location for location in locations)
    assert all(second not in location for location in locations)
    assert first not in caplog.text
    assert second not in caplog.text


# ── 9. Hostile token values ─────────────────────────────────────────

@pytest.mark.parametrize('supplied', [
    'x' * 4096,
    12345,
])
def test_hostile_token_values_are_rejected_without_error(app, client, supplied):
    application, jobs = app
    before_db = _db_snapshot(application)
    before_jobs = list(jobs)
    response = client.post('/repositories/add', data={
        'github_url': REPO_URL, 'csrf_token': supplied,
    })
    assert response.status_code == 400
    assert MESSAGE in response.get_data(as_text=True)
    assert _db_snapshot(application) == before_db
    assert jobs == before_jobs


def test_non_string_json_token_is_rejected_without_error(app, client):
    application, jobs = app
    before_db = _db_snapshot(application)
    before_jobs = list(jobs)
    response = client.post('/repositories/add', json={
        'github_url': REPO_URL, 'csrf_token': 12345,
    })
    assert response.status_code == 400
    assert MESSAGE in response.get_data(as_text=True)
    assert _db_snapshot(application) == before_db
    assert jobs == before_jobs
