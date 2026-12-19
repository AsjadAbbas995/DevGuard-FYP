"""Patch 10: dashboard add-repository and scan-now contracts.

No test in this module touches the network. The remote HEAD lookup is
replaced with canned output before any request is made.
"""
import re
from datetime import datetime
from pathlib import Path

import pytest

from shared.validators import (
    normalise_github_repo_url, REPO_URL_ERROR,
)

SHA = 'a' * 40
OTHER_SHA = 'b' * 40
REPO_NAME = 'Dev-Guard-Test-Scan'
OWNER = 'AsjadAbbas995'
RAW_URL = f'https://github.com/{OWNER}/{REPO_NAME}'
CLEAN_URL = RAW_URL + '.git'
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def clean_queue(monkeypatch):
    import pipeline.queue_manager as qm
    with qm.scan_queue.mutex:
        qm.scan_queue.queue.clear()

    jobs = []
    monkeypatch.setattr(qm, 'add_job',
                        lambda name, url, commit, config, **kwargs: jobs.append({
                            'repo_name': name, 'repo_url': url,
                            'commit_hash': commit, 'config': config,
                        }))
    return jobs


@pytest.fixture
def app(monkeypatch):
    import pipeline.remote_ref as remote_ref
    import pipeline.worker as worker
    from dashboard.app import create_app
    from shared.models import User, db

    monkeypatch.setattr(
        remote_ref, 'resolve_default_branch_head', lambda url: (SHA, 'main'))
    monkeypatch.setattr(worker, 'worker_is_running', lambda: True)

    application = create_app()
    with application.app_context():
        db.create_all()
        db.session.add(User(username='tester', password_hash='x',
                            is_admin=True))
        db.session.commit()
    return application


@pytest.fixture
def client(app):
    test_client = app.test_client()
    with test_client.session_transaction() as session:
        session['_user_id'] = '1'
        session['_fresh'] = True
    return test_client


def token(client):
    page = client.get('/repositories').get_data(as_text=True)
    match = re.search(r'name="csrf_token" value="([^"]+)"', page)
    assert match is not None
    return match.group(1)


def post_add(client, url=RAW_URL, scan='on', csrf=None):
    data = {'github_url': url}
    if scan is not None:
        data['scan_now'] = scan
    if csrf is not None:
        data['csrf_token'] = csrf
    return client.post('/repositories/add', data=data)


def post_scan(client, repo_id, csrf):
    return client.post(f'/repositories/{repo_id}/scan',
                       data={'csrf_token': csrf})


def after_redirect(client, response):
    assert response.status_code == 302
    return client.get(response.headers['Location']).get_data(as_text=True)


def rows(app):
    from shared.models import Repo
    with app.app_context():
        return Repo.query.all()


def add_repo(app, url=CLEAN_URL, name=REPO_NAME, commit=SHA, status=None):
    from shared.models import Repo, RepoConfig, Scan, db
    with app.app_context():
        repo = Repo(name=name, github_url=url, owner_id=1)
        db.session.add(repo)
        db.session.flush()
        db.session.add(RepoConfig(
            repo_id=repo.id, run_semgrep=True, run_trivy=True,
            run_gitleaks=True, severity_threshold=0.0,
        ))
        if status is not None:
            db.session.add(Scan(repo_id=repo.id, commit_hash=commit,
                                status=status, started_at=datetime.utcnow()))
        db.session.commit()
        return repo.id


# ── URL normalisation ────────────────────────────────────────────────
@pytest.mark.parametrize('raw', [
    RAW_URL,
    RAW_URL + '.git',
    RAW_URL + '/',
    RAW_URL + '.git/',
    '  ' + RAW_URL + '  ',
    '\t' + RAW_URL + '\n',
])
def test_accepted_forms_normalise_to_one_url(raw):
    assert normalise_github_repo_url(raw) == (CLEAN_URL, REPO_NAME, None)


@pytest.mark.parametrize('raw', [
    '',
    '   ',
    None,
    123,
    RAW_URL.replace('https', 'http'),
    RAW_URL.replace('github.com', 'github.com.evil.test'),
    RAW_URL.replace('github.com', 'www.github.com'),
    'git@github.com:' + OWNER + '/' + REPO_NAME + '.git',
    'ssh://git@github.com/' + OWNER + '/' + REPO_NAME,
    'https://user:pw@github.com/' + OWNER + '/' + REPO_NAME,
    'https://github.com:443/' + OWNER + '/' + REPO_NAME,
    RAW_URL + '?x=1',
    RAW_URL + '#frag',
    RAW_URL + '/extra',
    RAW_URL + '//',
    'https://github.com/' + OWNER,
    'https://github.com/-bad/' + REPO_NAME,
    'https://github.com/' + OWNER + '/..',
    'https://github.com/' + OWNER + '/a%20b',
    'https://github.com/' + OWNER + '/' + REPO_NAME + '\nEXTRA',
    'x' * 301,
])
def test_bad_forms_are_rejected_with_a_fixed_message(raw):
    assert normalise_github_repo_url(raw) == (None, None, REPO_URL_ERROR)


# ── Resolver ─────────────────────────────────────────────────────────
def test_resolver_parses_symref_output(monkeypatch):
    import pipeline.remote_ref as remote_ref

    monkeypatch.setattr(remote_ref, '_run_ls_remote', lambda url: (
        0, f'ref: refs/heads/main\tHEAD\n{SHA}\tHEAD\n', ''))
    assert remote_ref.resolve_default_branch_head(CLEAN_URL) == (SHA, 'main')


@pytest.mark.parametrize('output', [
    f'{SHA}\tHEAD\n',                       # no symref line
    f'ref: refs/heads/main\tHEAD\n',        # no hash line
    f'ref: refs/heads/main\tHEAD\n{SHA}\tHEAD\n{SHA}\tHEAD\n',
    'ref: refs/heads/main\tHEAD\nnot-a-hash\tHEAD\n',
    f'ref: refs/heads/bad..name\tHEAD\n{SHA}\tHEAD\n',
    '',
])
def test_resolver_rejects_unparseable_output(monkeypatch, output):
    import pipeline.remote_ref as remote_ref

    monkeypatch.setattr(remote_ref, '_run_ls_remote', lambda url: (0, output, ''))
    with pytest.raises(remote_ref.RemoteRefError) as caught:
        remote_ref.resolve_default_branch_head(CLEAN_URL)
    assert str(caught.value) == remote_ref.UNREADABLE_MESSAGE


def test_resolver_maps_missing_repo(monkeypatch):
    import pipeline.remote_ref as remote_ref

    monkeypatch.setattr(remote_ref, '_run_ls_remote',
                        lambda url: (128, '', 'repository not found'))
    with pytest.raises(remote_ref.RemoteRefError) as caught:
        remote_ref.resolve_default_branch_head(CLEAN_URL)
    assert str(caught.value) == remote_ref.NOT_FOUND_MESSAGE


@pytest.mark.parametrize('result', [
    (-9, '', 'Timeout: the command "git ls-remote" did not complete in 20 secs.'),
    (0, '', 'Timeout: the command "git ls-remote" did not complete in 20 secs.'),
])
def test_resolver_maps_real_timeout_shapes(monkeypatch, result):
    import pipeline.remote_ref as remote_ref

    monkeypatch.setattr(remote_ref, '_run_ls_remote', lambda url: result)
    with pytest.raises(remote_ref.RemoteRefError) as caught:
        remote_ref.resolve_default_branch_head(CLEAN_URL)
    assert str(caught.value) == remote_ref.TIMEOUT_MESSAGE


def test_resolver_maps_unexpected_exception(monkeypatch):
    import pipeline.remote_ref as remote_ref

    def explode(url):
        raise RuntimeError('secret-bearing detail must not escape')

    monkeypatch.setattr(remote_ref, '_run_ls_remote', explode)
    with pytest.raises(remote_ref.RemoteRefError) as caught:
        remote_ref.resolve_default_branch_head(CLEAN_URL)
    assert str(caught.value) == remote_ref.UNREADABLE_MESSAGE
    assert 'secret-bearing' not in str(caught.value)


def test_public_only_git_command_has_no_credentials_and_is_bounded(monkeypatch):
    import git
    import pipeline.remote_ref as remote_ref

    captured = {}

    def fake_execute(self, command, **kwargs):
        captured['command'] = list(command)
        captured['environment'] = dict(self._environment)
        captured['kwargs'] = kwargs
        return (0, f'ref: refs/heads/main\tHEAD\n{SHA}\tHEAD\n', '')

    monkeypatch.setattr(git.cmd.Git, 'execute', fake_execute)
    assert remote_ref.resolve_default_branch_head(CLEAN_URL) == (SHA, 'main')

    command = captured['command']
    assert '-c' in command
    option_index = command.index('-c')
    assert command[option_index + 1] == 'credential.helper='
    assert command[option_index + 2] == 'ls-remote'
    assert '--symref' in command
    assert CLEAN_URL in command

    environment = captured['environment']
    assert environment.get('GIT_TERMINAL_PROMPT') == '0'
    assert environment.get('GIT_ASKPASS') == ''
    assert captured['kwargs']['kill_after_timeout'] == 20


# ── Route authentication and CSRF ────────────────────────────────────
@pytest.mark.parametrize('path', [
    '/repositories/add', '/repositories/1/scan',
])
def test_post_routes_require_login(app, path):
    anonymous = app.test_client()
    login_page = anonymous.get('/login').get_data(as_text=True)
    csrf_match = re.search(r'name="csrf_token" value="([^"]+)"', login_page)
    assert csrf_match is not None
    response = anonymous.post(path, data={
        'github_url': RAW_URL, 'csrf_token': csrf_match.group(1)
    })
    assert response.status_code == 302
    assert '/login' in response.headers['Location']
    assert rows(app) == []


def test_missing_csrf_token_is_rejected_without_side_effect(client, app, clean_queue):
    response = post_add(client)
    assert response.status_code == 400
    assert 'Session expired, please try again.' in response.get_data(as_text=True)
    assert rows(app) == []
    assert clean_queue == []


def test_wrong_csrf_token_is_rejected_without_side_effect(client, app, clean_queue):
    response = post_add(client, csrf='wrong-token')
    assert response.status_code == 400
    assert 'Session expired, please try again.' in response.get_data(as_text=True)
    assert rows(app) == []
    assert clean_queue == []


def test_csrf_mismatch_with_existing_token_rejects_both_routes(client, app, clean_queue):
    repo_id = add_repo(app)
    real_token = token(client)          # GET /repositories first
    different_token = real_token + '-different'

    add_response = post_add(client, csrf=different_token)
    assert add_response.status_code == 400
    assert 'Session expired, please try again.' in add_response.get_data(as_text=True)

    scan_response = post_scan(client, repo_id, csrf=different_token)
    assert scan_response.status_code == 400
    assert 'Session expired, please try again.' in scan_response.get_data(as_text=True)

    # Only the repo seeded for the scan route exists; neither route wrote.
    assert len(rows(app)) == 1
    assert clean_queue == []


# ── Add and scan ─────────────────────────────────────────────────────
def test_add_and_scan_queues_exact_webhook_job_shape(client, app, clean_queue):
    response = post_add(client, csrf=token(client))
    assert response.status_code == 302
    assert response.headers['Location'].endswith('/scans')

    assert len(clean_queue) == 1
    job = clean_queue[0]
    assert job['repo_name'] == REPO_NAME
    assert job['repo_url'] == CLEAN_URL
    assert job['commit_hash'] == SHA
    assert job['config'] == {
        'run_semgrep': True, 'run_trivy': True, 'run_gitleaks': True,
        'run_osv': True, 'run_grype': True, 'severity_threshold': 0.0,
    }

    from shared.models import Repo, RepoConfig
    with app.app_context():
        assert Repo.query.count() == 1
        assert Repo.query.first().github_url == CLEAN_URL
        config = RepoConfig.query.first()
        assert config is not None and config.run_semgrep is True


def test_duplicate_add_does_not_create_a_second_repo(client, app, clean_queue):
    first = post_add(client, csrf=token(client))
    assert first.status_code == 302
    second = post_add(client, csrf=token(client))
    assert second.status_code == 302
    assert second.headers['Location'].endswith('/repositories')
    assert len(rows(app)) == 1
    assert len(clean_queue) == 1
    assert 'already connected' in after_redirect(client, second)


def test_add_without_scan_creates_repo_but_no_job(client, app, clean_queue, monkeypatch):
    import pipeline.remote_ref as remote_ref

    def forbidden(url):
        raise AssertionError('resolver must not be called for add-only')

    monkeypatch.setattr(remote_ref, 'resolve_default_branch_head', forbidden)
    response = post_add(client, scan=None, csrf=token(client))
    assert response.status_code == 302
    assert response.headers['Location'].endswith('/repositories')
    assert len(rows(app)) == 1
    assert clean_queue == []


def test_scan_existing_repo_uses_its_stored_config(client, app, clean_queue):
    from shared.models import RepoConfig, db
    repo_id = add_repo(app)
    with app.app_context():
        config = RepoConfig.query.filter_by(repo_id=repo_id).first()
        config.run_semgrep = False
        config.severity_threshold = 4.0
        db.session.commit()

    response = post_scan(client, repo_id, token(client))
    assert response.status_code == 302
    assert response.headers['Location'].endswith('/scans')
    assert len(clean_queue) == 1
    assert clean_queue[0]['repo_name'] == REPO_NAME
    assert clean_queue[0]['repo_url'] == CLEAN_URL
    assert clean_queue[0]['commit_hash'] == SHA
    assert clean_queue[0]['config']['run_semgrep'] is False
    assert clean_queue[0]['config']['severity_threshold'] == 4.0


def test_scan_unknown_repo_is_404(client):
    response = post_scan(client, 999, token(client))
    assert response.status_code == 404


# ── Preconditions ────────────────────────────────────────────────────
def test_duplicate_pending_job_is_not_queued(client, app, clean_queue):
    import pipeline.queue_manager as qm

    qm.scan_queue.put({
        'repo_name': REPO_NAME, 'repo_url': CLEAN_URL,
        'commit_hash': SHA, 'config': {},
    })
    assert qm.has_pending_job(CLEAN_URL, SHA) is True
    assert qm.has_pending_job(CLEAN_URL, OTHER_SHA) is False

    response = post_add(client, csrf=token(client))
    assert response.status_code == 302
    assert response.headers['Location'].endswith('/repositories')
    assert clean_queue == []
    assert 'already being scanned' in after_redirect(client, response)


def test_existing_running_scan_blocks_queueing(client, app, clean_queue):
    repo_id = add_repo(app, status='running')
    response = post_scan(client, repo_id, token(client))
    assert response.status_code == 302
    assert response.headers['Location'].endswith('/repositories')
    assert clean_queue == []
    assert 'already being scanned' in after_redirect(client, response)


def test_full_queue_blocks_queueing(client, app, clean_queue, monkeypatch):
    import pipeline.queue_manager as qm
    monkeypatch.setattr(qm, 'queue_size', lambda: 25)

    response = post_add(client, csrf=token(client))
    assert response.status_code == 302
    assert clean_queue == []
    assert 'queue is full' in after_redirect(client, response)


def test_stopped_worker_blocks_queueing(client, app, clean_queue, monkeypatch):
    import pipeline.worker as worker
    monkeypatch.setattr(worker, 'worker_is_running', lambda: False)

    response = post_add(client, csrf=token(client))
    assert response.status_code == 302
    assert clean_queue == []
    assert 'Scan worker is not running' in after_redirect(client, response)


def test_resolver_failure_creates_no_repo_row(client, app, clean_queue, monkeypatch):
    import pipeline.remote_ref as remote_ref

    def fail(url):
        raise remote_ref.RemoteRefError(remote_ref.NOT_FOUND_MESSAGE)

    monkeypatch.setattr(remote_ref, 'resolve_default_branch_head', fail)
    response = post_add(client, csrf=token(client))
    assert response.status_code == 302
    assert rows(app) == []
    assert clean_queue == []
    assert remote_ref.NOT_FOUND_MESSAGE in after_redirect(client, response)


# ── Rendering ────────────────────────────────────────────────────────
def test_hostile_input_is_escaped_and_rejected(client, app):
    hostile_url = RAW_URL + '/<script>alert(1)</script>'
    response = post_add(client, url=hostile_url, csrf=token(client))
    assert response.status_code == 302
    assert rows(app) == []

    add_repo(app, url=CLEAN_URL, name='<script>alert(1)</script>')
    page = client.get('/repositories').get_data(as_text=True)
    assert '<script>alert(1)</script>' not in page
    assert '&lt;script&gt;alert(1)&lt;/script&gt;' in page


def test_repositories_page_has_add_and_scan_forms(client, app):
    repo_id = add_repo(app)
    page = client.get('/repositories').get_data(as_text=True)

    assert 'Add repository' in page
    assert 'name="github_url"' in page
    assert 'maxlength="300"' in page
    assert 'required' in page
    assert 'name="scan_now"' in page
    assert 'checked' in page
    assert 'Public GitHub repositories only.' in page
    assert f'/repositories/{repo_id}/scan' in page
    assert 'Scan now' in page
    assert page.count('name="csrf_token"') == 2

    template = (ROOT / 'dashboard' / 'templates' / 'repositories.html').read_text(
        encoding='utf-8')
    assert '|safe' not in template


def test_empty_state_and_responsive_stacking(client, app):
    page = client.get('/repositories').get_data(as_text=True)
    assert 'No repositories yet. Add one above.' in page

    css = (ROOT / 'dashboard' / 'static' / 'css' / 'main.css').read_text(
        encoding='utf-8')
    assert '@media (max-width: 760px)' in css
    assert '.repo-add-row { display: block; }' in css
    assert '999px' not in css and '9999px' not in css
