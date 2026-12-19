"""Patch 16/16a: sign-up, password policy, throttling and DG-C03.

SQLite only, no network outside the loopback subprocess proof in the test
that really runs init_db.py. No external password service or new dependency
is used.
"""
import logging
import os
import re
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest
import sqlalchemy as sa
from flask_bcrypt import generate_password_hash as fast_hash

import reset_password as reset_cli
from dashboard.app import create_app
from shared import accounts, throttling
from shared.models import LoginAttempt, User, bcrypt, db
from shared.schema import LOGIN_ATTEMPTS_INDEXES, ensure_login_attempts_schema

ROOT = Path(__file__).resolve().parents[1]
CSRF_RE = re.compile(r'name=["\']csrf_token["\']\s+value="([^"]+)"')
SHELL_MARKERS = ('aria-label="Main"', 'side-nav', 'Guest', 'action="/logout"',
                 'class="app-shell"', 'class="main-content"')
VALID_PASSWORD = 'valid-pass-12345'
WRONG_PASSWORD = 'wrong-pass-12345'
LONG_ASCII_PASSWORD = 'a' * 73
LONG_MULTIBYTE_PASSWORD = 'é' * 40          # 80 UTF-8 bytes
HUGE_FORM_PASSWORD = 'h' * 10000


@pytest.fixture
def app(monkeypatch):
    monkeypatch.delenv('SIGNUP_ENABLED', raising=False)
    application = create_app()
    application.config['TESTING'] = True
    # Keep the many bcrypt comparisons in this file fast without changing
    # production defaults; both values are restored after each test.
    monkeypatch.setattr(bcrypt, '_log_rounds', 4)
    monkeypatch.setattr(throttling, 'DUMMY_HASH',
                        fast_hash('dummy-password', rounds=4).decode())
    with application.app_context():
        db.create_all()
        ensure_login_attempts_schema(db)
    yield application


def _client(application, remote_addr=None):
    client = application.test_client()
    if remote_addr is not None:
        # Flask 3.1 exposes the socket peer via the client's mutable
        # environ_base; the constructor no longer takes environ_base.
        client.environ_base['REMOTE_ADDR'] = remote_addr
    return client


def _html(response):
    assert response.status_code == 200, response.status_code
    return response.get_data(as_text=True)


def _token(client, path):
    match = CSRF_RE.search(_html(client.get(path)))
    assert match is not None, path
    return match.group(1)


def _strip_csrf(html):
    """Replace only the token value so generic failure pages can be compared."""
    return CSRF_RE.sub(
        lambda match: match.group(0).replace(match.group(1), 'TOKEN'), html)


def _add_user(application, username, password=VALID_PASSWORD,
              is_admin=False):
    with application.app_context():
        user = User(username=username, is_admin=is_admin)
        user.password_hash = fast_hash(password, rounds=4).decode()
        db.session.add(user)
        db.session.commit()
        return user.id


def _post_signup(client, username, password, confirmation=None, extra=None,
                 token=None):
    if token is None:
        token = _token(client, '/signup')
    data = {
        'csrf_token': token,
        'username': username,
        'password': password,
        'confirm_password': (password if confirmation is None
                             else confirmation),
    }
    data.update(extra or {})
    return client.post('/signup', data=data)


def _post_login(client, username, password, token=None, headers=None):
    if token is None:
        token = _token(client, '/login')
    return client.post('/login', data={
        'csrf_token': token, 'username': username, 'password': password,
    }, headers=headers or {})


def _login_rows(application):
    with application.app_context():
        return (db.session.query(LoginAttempt.username_key, LoginAttempt.ip,
                                 LoginAttempt.succeeded)
                .order_by(LoginAttempt.id).all())


# ── A/B. Sign-up ─────────────────────────────────────────────────────────

def test_signup_get_is_public_themed_and_has_csrf(app):
    html = _html(app.test_client().get('/signup'))
    assert '<form method="POST" action="/signup">' in html
    assert re.search(r'name=["\']csrf_token["\']', html)
    assert 'name="username"' in html and 'name="confirm_password"' in html
    assert 'href="/login"' in html
    assert 'css/main.css' in html
    for marker in SHELL_MARKERS:
        assert marker not in html, marker
    for href in ('/dashboard', '/scans', '/findings', '/repositories',
                 '/posture', '/reports'):
        assert 'href="{}"'.format(href) not in html, href


def test_signup_creates_non_admin_and_ignores_admin_fields(app):
    client = app.test_client()
    response = _post_signup(client, 'newuser', VALID_PASSWORD, extra={
        'is_admin': '1', 'admin': 'true', 'role': 'administrator'})
    assert response.status_code == 302
    assert response.headers['Location'].endswith('/login')
    assert 'Account created. Please sign in.' in _html(client.get('/login'))
    with app.app_context():
        user = User.query.filter_by(username='newuser').one()
        assert user.is_admin is False
        assert user.check_password(VALID_PASSWORD) is True


def test_signup_and_login_pages_link_each_other(app):
    client = app.test_client()
    assert 'href="/signup"' in _html(client.get('/login'))
    assert 'href="/login"' in _html(client.get('/signup'))


def test_logged_in_user_is_redirected_from_signup(app):
    user_id = _add_user(app, 'alreadyin')
    client = _client(app)
    with client.session_transaction() as sess:
        sess['_user_id'] = str(user_id)
        sess['_fresh'] = True
    response = client.get('/signup')
    assert response.status_code == 302
    assert response.headers['Location'].endswith('/dashboard')


def test_signup_requires_csrf(app):
    client = app.test_client()
    response = client.post('/signup', data={
        'username': 'nocrsf', 'password': VALID_PASSWORD,
        'confirm_password': VALID_PASSWORD})
    assert response.status_code == 400
    assert 'Session expired, please try again.' in response.get_data(
        as_text=True)
    with app.app_context():
        assert User.query.filter_by(username='nocrsf').first() is None


def test_signup_rejects_duplicate_username_in_different_case(app):
    client = app.test_client()
    assert _post_signup(client, 'CaseUser', VALID_PASSWORD).status_code == 302
    duplicate = _post_signup(client, 'caseuser', 'another-pass-987')
    assert duplicate.status_code == 200
    assert accounts.ERR_USERNAME_TAKEN in duplicate.get_data(as_text=True)
    with app.app_context():
        assert User.query.filter(
            sa.func.lower(User.username) == 'caseuser').count() == 1


@pytest.mark.parametrize('case', [
    ('shortuser', 'short', accounts.ERR_PASSWORD_TOO_SHORT),
    ('longbytes', 'x' * 73, accounts.ERR_PASSWORD_TOO_LONG),
    ('multibyte', 'é' * 37, accounts.ERR_PASSWORD_TOO_LONG),
    ('sameuser12', 'SAMEUSER12', accounts.ERR_PASSWORD_USERNAME),
    ('aliceuser', 'my-aliceuser-pass',
     accounts.ERR_PASSWORD_CONTAINS_USERNAME),
    ('commonuser', 'password123', accounts.ERR_PASSWORD_COMMON),
])
def test_signup_policy_errors_are_fixed_and_never_echo_the_password(
        app, caplog, case):
    username, password, error = case
    caplog.set_level(logging.DEBUG)
    response = _post_signup(app.test_client(), username, password)
    body = response.get_data(as_text=True)
    assert response.status_code == 200
    assert error in body
    # The fixed TOO_SHORT message itself contains the word "short", so remove
    # the expected message before checking that the submitted value was not
    # echoed. This keeps the non-echo assertion without a false positive.
    assert password not in body.replace(error, '') + caplog.text.replace(
        error, '')
    with app.app_context():
        assert User.query.filter_by(username=username).first() is None


@pytest.mark.parametrize('password, expected', [
    ('', accounts.ERR_PASSWORD_TOO_SHORT),
    ('~', accounts.ERR_PASSWORD_TOO_SHORT),
    ('~' * 9, accounts.ERR_PASSWORD_TOO_SHORT),
    ('~' * 73, accounts.ERR_PASSWORD_TOO_LONG),
    ('é' * 40, accounts.ERR_PASSWORD_TOO_LONG),
], ids=['empty', '1-byte', '9-bytes', '73-bytes', '80-bytes'])
def test_signup_reports_split_password_length_messages(app, caplog, password,
                                                       expected):
    caplog.set_level(logging.DEBUG)
    response = _post_signup(app.test_client(), 'signuplength', password)
    body = response.get_data(as_text=True)
    assert response.status_code == 200
    assert expected in body
    if password:
        assert password not in body + caplog.text
    with app.app_context():
        assert User.query.filter_by(username='signuplength').first() is None


@pytest.mark.parametrize('password', ['~' * 10, 'b' * 72],
                         ids=['10-bytes', '72-bytes'])
def test_signup_accepts_length_boundaries(app, caplog, password):
    caplog.set_level(logging.DEBUG)
    response = _post_signup(app.test_client(), 'signupboundary', password)
    assert response.status_code == 302
    assert response.headers['Location'].endswith('/login')
    assert password not in caplog.text
    with app.app_context():
        user = User.query.filter_by(username='signupboundary').one()
        assert user.check_password(password) is True


def test_signup_rejects_confirmation_mismatch(app, caplog):
    caplog.set_level(logging.DEBUG)
    response = _post_signup(app.test_client(), 'mismatchuser', VALID_PASSWORD,
                            confirmation='different-pass-999')
    body = response.get_data(as_text=True)
    assert accounts.ERR_PASSWORD_MISMATCH in body
    assert VALID_PASSWORD not in body + caplog.text
    assert 'different-pass-999' not in body + caplog.text
    with app.app_context():
        assert User.query.filter_by(username='mismatchuser').first() is None


def test_signup_disabled_returns_404_and_hides_link(app, monkeypatch):
    client = app.test_client()
    token = _token(client, '/signup')
    assert 'href="/signup"' in _html(client.get('/login'))
    monkeypatch.setenv('SIGNUP_ENABLED', 'false')
    assert client.get('/signup').status_code == 404
    assert 'href="/signup"' not in _html(client.get('/login'))
    response = client.post('/signup', data={
        'csrf_token': token, 'username': 'disableduser',
        'password': VALID_PASSWORD, 'confirm_password': VALID_PASSWORD})
    assert response.status_code == 404
    with app.app_context():
        assert User.query.filter_by(username='disableduser').first() is None


def test_signup_rate_limit_sixth_attempt_is_429(app):
    client = app.test_client()
    token = _token(client, '/signup')
    for index in range(5):
        response = _post_signup(
            client, f'ratelimit{index}', 'short', token=token)
        assert response.status_code == 200
    sixth = _post_signup(client, 'ratelimit5', VALID_PASSWORD, token=token)
    assert sixth.status_code == 429
    body = sixth.get_data(as_text=True)
    assert throttling.SIGNUP_RATE_MESSAGE in body
    assert VALID_PASSWORD not in body
    rows = [row for row in _login_rows(app) if row[0].startswith('signup:')]
    assert len(rows) == 5
    assert all(row[1] == '127.0.0.1' and row[2] is True for row in rows)
    with app.app_context():
        assert User.query.filter_by(username='ratelimit5').first() is None


# ── C. Login throttling ──────────────────────────────────────────────────

def test_five_wrong_then_correct_is_identical_generic_failure(app):
    _add_user(app, 'lockuser')
    client = app.test_client()
    token = _token(client, '/login')
    bodies = []
    for password in ([WRONG_PASSWORD] * 5 + [VALID_PASSWORD]):
        response = _post_login(client, 'lockuser', password, token=token)
        assert response.status_code == 200
        body = response.get_data(as_text=True)
        assert throttling.GENERIC_LOGIN_MESSAGE in body
        bodies.append(body)
    assert len(set(bodies)) == 1
    assert len([row for row in _login_rows(app)
                if row[0] == 'lockuser']) == 5


def test_locked_username_does_not_affect_another_user(app):
    _add_user(app, 'lockedone')
    _add_user(app, 'otherone')
    client = app.test_client()
    token = _token(client, '/login')
    for _ in range(5):
        assert _post_login(client, 'lockedone', WRONG_PASSWORD,
                           token=token).status_code == 200
    failure = _post_login(client, 'lockedone', VALID_PASSWORD, token=token)
    assert failure.status_code == 200
    assert throttling.GENERIC_LOGIN_MESSAGE in failure.get_data(as_text=True)
    success = _post_login(client, 'otherone', VALID_PASSWORD, token=token)
    assert success.status_code == 302
    assert success.headers['Location'].endswith('/dashboard')


def test_username_lock_expires_without_sleeping(app):
    _add_user(app, 'expireuser')
    client = app.test_client()
    token = _token(client, '/login')
    for _ in range(5):
        _post_login(client, 'expireuser', WRONG_PASSWORD, token=token)
    still_locked = _post_login(client, 'expireuser', VALID_PASSWORD,
                               token=token)
    assert throttling.GENERIC_LOGIN_MESSAGE in still_locked.get_data(
        as_text=True)
    stale = datetime.utcnow() - throttling.USERNAME_LOCK_WINDOW - timedelta(
        minutes=1)
    with app.app_context():
        db.session.query(LoginAttempt).filter(
            LoginAttempt.username_key == 'expireuser').update(
                {LoginAttempt.created_at: stale}, synchronize_session=False)
        db.session.commit()
    success = _post_login(client, 'expireuser', VALID_PASSWORD, token=token)
    assert success.status_code == 302
    assert success.headers['Location'].endswith('/dashboard')


def test_ip_lock_after_twenty_failures_across_usernames(app):
    _add_user(app, 'ipvictim')
    client = app.test_client()
    token = _token(client, '/login')
    for index in range(20):
        response = _post_login(client, f'ipfail{index:02d}', WRONG_PASSWORD,
                               token=token)
        assert response.status_code == 200
    victim = _post_login(client, 'ipvictim', VALID_PASSWORD, token=token)
    assert victim.status_code == 200
    assert throttling.GENERIC_LOGIN_MESSAGE in victim.get_data(as_text=True)
    rows = _login_rows(app)
    assert len([row for row in rows if row[1] == '127.0.0.1'
                and row[2] is False]) == 20


def test_success_clears_username_failures(app):
    _add_user(app, 'clearuser')
    client = app.test_client()
    token = _token(client, '/login')
    for _ in range(2):
        _post_login(client, 'clearuser', WRONG_PASSWORD, token=token)
    # A separate username from the same IP must keep its failure rows: only
    # the successfully authenticated username's history is cleared.
    _post_login(client, 'anotheruser', WRONG_PASSWORD, token=token)
    assert any(row[0] == 'clearuser' for row in _login_rows(app))
    success = _post_login(client, 'clearuser', VALID_PASSWORD, token=token)
    assert success.status_code == 302
    rows = _login_rows(app)
    assert not any(row[0] == 'clearuser' for row in rows)
    assert len([row for row in rows if row[0] == 'anotheruser'
                and row[2] is False]) == 1


def test_throttle_key_is_case_insensitive(app):
    """Lower-case and original-case spellings share one login lock."""
    _add_user(app, 'CaseUser')
    client = app.test_client()
    token = _token(client, '/login')
    for _ in range(5):
        response = _post_login(client, 'caseuser', WRONG_PASSWORD, token=token)
        assert response.status_code == 200
    locked = _post_login(client, 'CaseUser', VALID_PASSWORD, token=token)
    assert locked.status_code == 200
    assert throttling.GENERIC_LOGIN_MESSAGE in locked.get_data(as_text=True)
    rows = _login_rows(app)
    assert len(rows) == 5
    assert all(row[0] == 'caseuser' for row in rows)


def test_unknown_username_uses_dummy_bcrypt_and_same_message(app, monkeypatch):
    original = throttling.compare_password
    calls = []

    def spy(stored_hash, candidate):
        calls.append((stored_hash, candidate))
        return original(stored_hash, candidate)

    monkeypatch.setattr(throttling, 'compare_password', spy)
    response = _post_login(app.test_client(), 'doesnotexist', WRONG_PASSWORD)
    assert response.status_code == 200
    assert throttling.GENERIC_LOGIN_MESSAGE in response.get_data(as_text=True)
    assert len(calls) == 1
    assert calls[0][0] == throttling.DUMMY_HASH
    assert calls[0][1] == WRONG_PASSWORD


def test_locked_request_uses_dummy_bcrypt_not_the_stored_hash(app, monkeypatch):
    user_id = _add_user(app, 'dummyonlock')
    with app.app_context():
        stored_hash = User.query.get(user_id).password_hash
    original = throttling.compare_password
    calls = []

    def spy(stored_hash_arg, candidate):
        calls.append(stored_hash_arg)
        return original(stored_hash_arg, candidate)

    monkeypatch.setattr(throttling, 'compare_password', spy)
    client = app.test_client()
    token = _token(client, '/login')
    for _ in range(5):
        _post_login(client, 'dummyonlock', WRONG_PASSWORD, token=token)
    calls.clear()
    response = _post_login(client, 'dummyonlock', VALID_PASSWORD, token=token)
    assert response.status_code == 200
    assert calls == [throttling.DUMMY_HASH]
    assert stored_hash not in calls


# ── C1. Patch 16a: over-long passwords fail closed ───────────────────────

@pytest.mark.parametrize('password', [
    LONG_ASCII_PASSWORD, LONG_MULTIBYTE_PASSWORD, HUGE_FORM_PASSWORD,
], ids=['73-ascii-bytes', '80-multibyte-bytes', '10000-chars'])
@pytest.mark.parametrize('account_state', ['existing', 'unknown', 'locked'])
def test_too_long_login_failure_is_recorded_and_identical(
        app, password, account_state):
    username = f'long_{account_state}'
    if account_state != 'unknown':
        _add_user(app, username)

    baseline_client = app.test_client()
    baseline_token = _token(baseline_client, '/login')
    baseline = _post_login(baseline_client, 'baseline-user', WRONG_PASSWORD,
                           token=baseline_token)
    baseline_body = _strip_csrf(baseline.get_data(as_text=True))

    client = app.test_client()
    token = _token(client, '/login')
    expected_rows = 1
    if account_state == 'locked':
        for _ in range(5):
            refusal = _post_login(client, username, WRONG_PASSWORD,
                                  token=token)
            assert refusal.status_code == 200
        # Locked requests deliberately do not add further rows.
        expected_rows = 5

    response = _post_login(client, username, password, token=token)
    body = response.get_data(as_text=True)
    assert response.status_code == 200
    assert throttling.GENERIC_LOGIN_MESSAGE in body
    assert 'Traceback' not in body
    assert _strip_csrf(body) == baseline_body
    assert len([row for row in _login_rows(app)
                if row[0] == username]) == expected_rows


def test_five_too_long_attempts_lock_username(app):
    username = 'toolonglock'
    _add_user(app, username)
    client = app.test_client()
    token = _token(client, '/login')
    for _ in range(5):
        response = _post_login(client, username, LONG_ASCII_PASSWORD,
                               token=token)
        body = response.get_data(as_text=True)
        assert response.status_code == 200
        assert throttling.GENERIC_LOGIN_MESSAGE in body
        assert 'Traceback' not in body

    correct = _post_login(client, username, VALID_PASSWORD, token=token)
    assert correct.status_code == 200
    assert throttling.GENERIC_LOGIN_MESSAGE in correct.get_data(as_text=True)
    assert 'Location' not in correct.headers
    assert len([row for row in _login_rows(app)
                if row[0] == username]) == 5


def test_compare_password_handles_too_long_and_bad_hash(app):
    user_id = _add_user(app, 'safehashuser')
    with app.app_context():
        stored_hash = User.query.get(user_id).password_hash

    assert throttling.compare_password(
        stored_hash, LONG_ASCII_PASSWORD) is False
    assert throttling.compare_password(
        'not-a-bcrypt-hash', WRONG_PASSWORD) is False
    assert throttling.compare_password(
        'not-a-bcrypt-hash', LONG_ASCII_PASSWORD) is False

    # User.check_password must reuse the same guarded entry point.
    with app.app_context():
        user = User.query.get(user_id)
        assert user.check_password(LONG_ASCII_PASSWORD) is False
        user.password_hash = 'not-a-bcrypt-hash'
        assert user.check_password(WRONG_PASSWORD) is False


def test_too_long_password_still_spends_one_bcrypt_comparison(app, monkeypatch):
    username = 'dummytoolong'
    user_id = _add_user(app, username)
    with app.app_context():
        stored_hash = User.query.get(user_id).password_hash

    original = throttling.bcrypt.check_password_hash
    calls = []

    def spy(stored_hash_arg, candidate):
        calls.append((stored_hash_arg, candidate))
        return original(stored_hash_arg, candidate)

    monkeypatch.setattr(throttling.bcrypt, 'check_password_hash', spy)
    response = _post_login(app.test_client(), username, LONG_ASCII_PASSWORD)
    assert response.status_code == 200
    assert len(calls) == 1
    assert calls[0][0] == throttling.DUMMY_HASH
    assert calls[0][1] == 'a' * throttling.BCRYPT_MAX_PASSWORD_BYTES
    assert stored_hash not in [call[0] for call in calls]


def test_oversized_form_password_is_rejected_before_bcrypt(app, monkeypatch):
    original_check = throttling.bcrypt.check_password_hash
    check_calls = []

    def check_spy(stored_hash_arg, candidate):
        check_calls.append((stored_hash_arg, candidate))
        return original_check(stored_hash_arg, candidate)

    monkeypatch.setattr(throttling.bcrypt, 'check_password_hash', check_spy)

    original_guard = throttling.is_form_password_too_large
    guard_calls = []

    def guard_spy(value):
        guard_calls.append(value)
        return original_guard(value)

    monkeypatch.setattr(throttling, 'is_form_password_too_large', guard_spy)

    client = app.test_client()
    token = _token(client, '/login')
    response = _post_login(client, 'hugelogin', HUGE_FORM_PASSWORD,
                           token=token)
    body = response.get_data(as_text=True)
    assert response.status_code == 200
    assert throttling.GENERIC_LOGIN_MESSAGE in body
    assert 'Traceback' not in body
    assert check_calls == []
    assert len(guard_calls) >= 1
    assert len([row for row in _login_rows(app)
                if row[0] == 'hugelogin']) == 1

    signup_client = app.test_client()
    signup_response = _post_signup(signup_client, 'hugesignup',
                                   HUGE_FORM_PASSWORD)
    signup_body = signup_response.get_data(as_text=True)
    assert signup_response.status_code == 200
    assert accounts.ERR_PASSWORD_TOO_LONG in signup_body
    assert HUGE_FORM_PASSWORD not in signup_body
    assert 'Traceback' not in signup_body
    assert check_calls == []
    # One login call plus the first (short-circuiting) sign-up call.
    assert len(guard_calls) >= 2
    with app.app_context():
        assert User.query.filter_by(username='hugesignup').first() is None


def test_login_never_shows_split_password_length_messages(app, caplog):
    _add_user(app, 'loginmsg')
    caplog.set_level(logging.DEBUG)
    client = app.test_client()
    for password in ('~' * 9, '~' * 73):
        response = _post_login(client, 'loginmsg', password)
        body = response.get_data(as_text=True)
        assert response.status_code == 200
        assert throttling.GENERIC_LOGIN_MESSAGE in body
        assert accounts.ERR_PASSWORD_TOO_SHORT not in body
        assert accounts.ERR_PASSWORD_TOO_LONG not in body
        assert password not in body + caplog.text


def test_request_ip_ignores_forwarded_for(app):
    _add_user(app, 'ffvictim')
    client = _client(app, '203.0.113.10')
    token = _token(client, '/login')
    for index in range(20):
        response = _post_login(client, f'ffuser{index:02d}', WRONG_PASSWORD,
                               token=token, headers={
                                   'X-Forwarded-For':
                                   f'198.51.100.{index + 1}'})
        assert response.status_code == 200
    victim = _post_login(client, 'ffvictim', VALID_PASSWORD, token=token,
                         headers={'X-Forwarded-For': '198.51.100.254'})
    assert victim.status_code == 200
    assert throttling.GENERIC_LOGIN_MESSAGE in victim.get_data(as_text=True)
    rows = _login_rows(app)
    assert len(rows) == 20
    assert all(row[1] == '203.0.113.10' for row in rows)


def test_session_fixation_value_is_removed_and_csrf_rotated(app):
    _add_user(app, 'fixeduser')
    client = app.test_client()
    before = _token(client, '/login')
    with client.session_transaction() as sess:
        sess['prelogin_marker'] = 'must-not-survive'
    response = _post_login(client, 'fixeduser', VALID_PASSWORD, token=before)
    assert response.status_code == 302
    with client.session_transaction() as sess:
        assert 'prelogin_marker' not in sess
        assert sess['_user_id'] == '1'
        assert sess['_dg_csrf_token'] != before


# ── D. DG-C03, reset_password.py and schema ──────────────────────────────

def _run_init_db(tmp_path, env_extra=None):
    db_path = tmp_path / 'init.db'
    env = dict(os.environ, DATABASE_URL=f'sqlite:///{db_path}',
               SECRET_KEY='init-db-test', PYTHON_DOTENV_DISABLED='1')
    env.update(env_extra or {})
    result = subprocess.run([sys.executable, str(ROOT / 'init_db.py')],
                            cwd=ROOT, env=env, capture_output=True, text=True)
    return result, db_path


def test_init_db_creates_no_user(tmp_path):
    result, db_path = _run_init_db(tmp_path)
    assert result.returncode == 0, result.stderr
    assert 'No default user was created.' in result.stdout
    assert 'python create_user.py <username> --admin' in result.stdout
    with sqlite3.connect(db_path) as conn:
        assert conn.execute('SELECT COUNT(*) FROM users').fetchone()[0] == 0


def test_default_detection_never_crashes_without_users_table(tmp_path,
                                                              monkeypatch):
    db_path = tmp_path / 'empty.db'
    monkeypatch.setenv('DATABASE_URL', f'sqlite:///{db_path}')
    monkeypatch.setenv('SECRET_KEY', 'no-users-table')
    application = create_app()
    assert application.config['DEFAULT_ADMIN_PRESENT'] is False
    with application.app_context():
        assert accounts.detect_default_admin() is False


def _seeded_default_admin_app(tmp_path, monkeypatch):
    db_path = tmp_path / 'seeded.db'
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            'CREATE TABLE users (id INTEGER PRIMARY KEY, '
            'username VARCHAR(80) NOT NULL, password_hash VARCHAR(255) NOT NULL, '
            'created_at DATETIME, is_admin INTEGER NOT NULL DEFAULT 0)')
        conn.executemany(
            'INSERT INTO users (username, password_hash, is_admin) '
            'VALUES (?, ?, ?)', [
                ('admin', fast_hash('admin123', rounds=4).decode(), 1),
                ('normalperson',
                 fast_hash('normal-pass-456', rounds=4).decode(), 0),
            ])
    monkeypatch.setenv('DATABASE_URL', f'sqlite:///{db_path}')
    monkeypatch.setenv('SECRET_KEY', 'seeded-default-test')
    return create_app(), db_path


def test_default_admin_login_refused_and_reset_recovers(tmp_path, monkeypatch,
                                                        caplog, capsys):
    application, _db_path = _seeded_default_admin_app(tmp_path, monkeypatch)
    application.config['TESTING'] = True
    monkeypatch.setattr(bcrypt, '_log_rounds', 4)
    monkeypatch.setattr(throttling, 'DUMMY_HASH',
                        fast_hash('dummy-password', rounds=4).decode())
    with application.app_context():
        db.create_all()
        ensure_login_attempts_schema(db)
    caplog.set_level(logging.WARNING)

    client = application.test_client()
    token = _token(client, '/login')
    refusal = _post_login(client, 'admin', 'admin123', token=token)
    assert refusal.status_code == 200
    assert throttling.GENERIC_LOGIN_MESSAGE in refusal.get_data(as_text=True)
    assert 'default credentials' in caplog.text
    assert application.config['DEFAULT_ADMIN_PRESENT'] is True

    other = application.test_client()
    assert _post_login(other, 'normalperson', 'normal-pass-456').status_code == 302

    new_password = 'recovery-pass-789'
    monkeypatch.setattr(reset_cli, 'create_app', lambda: application)
    monkeypatch.setattr(sys, 'argv', ['reset_password.py', 'admin'])
    passwords = iter([new_password, new_password])
    monkeypatch.setattr(reset_cli.getpass, 'getpass',
                        lambda _prompt: next(passwords))
    assert reset_cli.main() == 0
    captured = capsys.readouterr()
    assert new_password not in captured.out + captured.err + caplog.text
    assert 'Password updated for admin.' in captured.out

    recovered = application.test_client()
    success = _post_login(recovered, 'admin', new_password)
    assert success.status_code == 302
    assert success.headers['Location'].endswith('/dashboard')


def test_reset_password_enforces_policy_and_clears_rows(app, monkeypatch,
                                                        capsys, caplog):
    user_id = _add_user(app, 'resetuser')
    with app.app_context():
        now = datetime.utcnow()
        db.session.add_all([
            LoginAttempt(username_key='resetuser', ip='127.0.0.1',
                         created_at=now, succeeded=False),
            LoginAttempt(username_key='otheruser', ip='127.0.0.1',
                         created_at=now, succeeded=False),
        ])
        db.session.commit()
    monkeypatch.setattr(reset_cli, 'create_app', lambda: app)
    monkeypatch.setattr(sys, 'argv', ['reset_password.py', 'resetuser'])
    caplog.set_level(logging.DEBUG)

    bad = iter(['password123', 'password123'])
    monkeypatch.setattr(reset_cli.getpass, 'getpass',
                        lambda _prompt: next(bad))
    assert reset_cli.main() == 1
    assert accounts.ERR_PASSWORD_COMMON in capsys.readouterr().err
    assert len([row for row in _login_rows(app)
                if row[0] == 'resetuser']) == 1

    new_password = 'recovery-pass-321'
    good = iter([new_password, new_password])
    monkeypatch.setattr(reset_cli.getpass, 'getpass',
                        lambda _prompt: next(good))
    assert reset_cli.main() == 0
    captured = capsys.readouterr()
    assert new_password not in captured.out + captured.err + caplog.text
    rows = _login_rows(app)
    assert not any(row[0] == 'resetuser' for row in rows)
    assert any(row[0] == 'otheruser' for row in rows)
    with app.app_context():
        assert User.query.get(user_id).check_password(new_password) is True


@pytest.mark.parametrize('password, expected', [
    ('', accounts.ERR_PASSWORD_TOO_SHORT),
    ('~', accounts.ERR_PASSWORD_TOO_SHORT),
    ('~' * 9, accounts.ERR_PASSWORD_TOO_SHORT),
    ('~' * 73, accounts.ERR_PASSWORD_TOO_LONG),
    ('é' * 40, accounts.ERR_PASSWORD_TOO_LONG),
], ids=['empty', '1-byte', '9-bytes', '73-bytes', '80-bytes'])
def test_reset_password_cli_reports_split_password_length_messages(
        app, monkeypatch, capsys, caplog, password, expected):
    _add_user(app, 'resetlength')
    monkeypatch.setattr(reset_cli, 'create_app', lambda: app)
    monkeypatch.setattr(sys, 'argv', ['reset_password.py', 'resetlength'])
    monkeypatch.setattr(reset_cli.getpass, 'getpass', lambda _prompt: password)
    caplog.set_level(logging.DEBUG)

    assert reset_cli.main() == 1
    captured = capsys.readouterr()
    assert expected in captured.err
    if password:
        assert password not in captured.out + captured.err + caplog.text


@pytest.mark.parametrize('password', ['~' * 10, 'b' * 72],
                         ids=['10-bytes', '72-bytes'])
def test_reset_password_cli_accepts_length_boundaries(
        app, monkeypatch, capsys, caplog, password):
    _add_user(app, 'resetboundary', password='old-password-123')
    monkeypatch.setattr(reset_cli, 'create_app', lambda: app)
    monkeypatch.setattr(sys, 'argv', ['reset_password.py', 'resetboundary'])
    monkeypatch.setattr(reset_cli.getpass, 'getpass', lambda _prompt: password)
    caplog.set_level(logging.DEBUG)

    assert reset_cli.main() == 0
    captured = capsys.readouterr()
    assert 'Password updated for resetboundary.' in captured.out
    assert password not in captured.out + captured.err + caplog.text
    with app.app_context():
        user = User.query.filter_by(username='resetboundary').one()
        assert user.check_password(password) is True


def test_login_attempts_upgrade_on_legacy_db_and_is_idempotent(tmp_path):
    db_path = tmp_path / 'legacy-login.db'
    engine = sa.create_engine(f'sqlite:///{db_path}')
    with engine.begin() as conn:
        conn.execute(sa.text(
            'CREATE TABLE users (id INTEGER PRIMARY KEY, '
            'username VARCHAR(80), password_hash VARCHAR(255))'))
        conn.execute(sa.text(
            "INSERT INTO users (id, username, password_hash) "
            "VALUES (1, 'legacy', 'x')"))
    engine.dispose()

    application = create_app_for_legacy_login(f'sqlite:///{db_path}')
    with application.app_context():
        assert ensure_login_attempts_schema(db) is True
        inspector = sa.inspect(db.engine)
        assert inspector.has_table('login_attempts')
        columns = {col['name'] for col in
                   inspector.get_columns('login_attempts')}
        assert {'id', 'username_key', 'ip', 'created_at',
                'succeeded'} <= columns
        indexes = {index['name'] for index in
                   inspector.get_indexes('login_attempts')}
        expected = {name for name, _columns in LOGIN_ATTEMPTS_INDEXES}
        assert expected <= indexes
        assert db.session.query(User.username).all() == [('legacy',)]
        assert ensure_login_attempts_schema(db) is False


def create_app_for_legacy_login(url):
    from flask import Flask
    application = Flask(__name__)
    application.config.update(
        SQLALCHEMY_DATABASE_URI=url, SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SECRET_KEY='legacy-login-test')
    db.init_app(application)
    return application


def test_login_attempts_model_compiles_for_sqlite_and_postgresql():
    from sqlalchemy.dialects import postgresql, sqlite
    from sqlalchemy.schema import CreateTable

    sqlite_ddl = str(CreateTable(LoginAttempt.__table__).compile(
        dialect=sqlite.dialect()))
    postgres_ddl = str(CreateTable(LoginAttempt.__table__).compile(
        dialect=postgresql.dialect()))
    for ddl in (sqlite_ddl, postgres_ddl):
        assert 'CREATE TABLE login_attempts' in ddl
        assert 'username_key VARCHAR(80) NOT NULL' in ddl
        assert 'ip VARCHAR(64) NOT NULL' in ddl
    assert 'succeeded BOOLEAN DEFAULT 0' in sqlite_ddl
    assert 'succeeded BOOLEAN DEFAULT false' in postgres_ddl
