"""Patch 22a: saved options must reach real queue paths and scanner argv.

No scanner binary and no network are used. The signed GitHub webhook route and
the Scan now POST are exercised through the real Flask app; only the queue and
the remote HEAD lookup are replaced.
"""
import hashlib
import hmac
import json
import re

import pytest

from pipeline.scanners import registry
from shared.models import (
    Group, GroupMember, Repo, RepoConfig, User, db,
)

SHA = 'a' * 40
WEBHOOK_SECRET = 'e2e-webhook-secret'
REPO_URL = 'https://github.com/octocat/p22-e2e.git'
REPO_NAME = 'p22-e2e'


@pytest.fixture
def e2e_app(monkeypatch):
    import pipeline.orchestrator as orch
    import pipeline.queue_manager as qm
    import pipeline.remote_ref as remote_ref
    import pipeline.worker as worker
    from dashboard.app import create_app

    monkeypatch.setenv('WEBHOOK_SECRET', WEBHOOK_SECRET)
    monkeypatch.setattr(registry, 'bandit_executable',
                        lambda: '/venv/bin/bandit')
    monkeypatch.setattr(worker, 'worker_is_running', lambda: True)
    monkeypatch.setattr(remote_ref, 'resolve_default_branch_head',
                        lambda url: (SHA, 'main'))

    jobs = []

    def fake_add_job(**kwargs):
        jobs.append(kwargs)
        return kwargs

    monkeypatch.setattr(orch, 'add_job', fake_add_job)
    monkeypatch.setattr(orch, 'queue_size', lambda: len(jobs))
    monkeypatch.setattr(qm, 'add_job',
                        lambda name, url, commit, config, **kwargs: fake_add_job(
                            repo_name=name, repo_url=url, commit_hash=commit,
                            config=config, **kwargs))
    monkeypatch.setattr(qm, 'queue_size', lambda: len(jobs))
    monkeypatch.setattr(qm, 'pending_for_user', lambda user_id: 0)
    monkeypatch.setattr(qm, 'has_pending_job', lambda *a, **kw: False)

    monkeypatch.setenv('DATABASE_URL', 'sqlite:///:memory:')
    monkeypatch.setenv('SECRET_KEY', 'e2e-test-secret')
    app = create_app()
    app.config['TESTING'] = True
    app.register_blueprint(orch.pipeline_bp)
    with app.app_context():
        db.drop_all()
        db.create_all()
        admin = User(username='admin', is_admin=True)
        admin.set_password('password123')
        writer = User(username='writer', is_admin=False)
        writer.set_password('password123')
        db.session.add_all([admin, writer])
        db.session.commit()
        group = Group(owner_id=admin.id, name='team', name_key='team')
        db.session.add(group)
        db.session.commit()
        db.session.add_all([
            GroupMember(group_id=group.id, user_id=admin.id,
                        role='manage', is_owner=True),
            GroupMember(group_id=group.id, user_id=writer.id,
                        role='write', is_owner=False),
        ])
        repo = Repo(name=REPO_NAME, github_url=REPO_URL, group_id=group.id)
        db.session.add(repo)
        db.session.commit()
        db.session.add(RepoConfig(
            repo_id=repo.id, run_semgrep=True, run_trivy=True,
            run_gitleaks=True, run_bandit=True, severity_threshold=0.0))
        db.session.commit()
    return app, jobs


def session_csrf(client):
    with client.session_transaction() as sess:
        token = sess.get('_dg_csrf_token')
    assert isinstance(token, str) and token
    return token


def login_writer(client):
    page = client.get('/login')
    match = re.search(r'name="csrf_token" value="([^"]+)"',
                      page.get_data(as_text=True))
    assert match is not None
    response = client.post('/login', data={
        'username': 'writer', 'password': 'password123',
        'csrf_token': match.group(1),
    })
    assert response.status_code == 302
    assert session_csrf(client)


def save_e2e_options(e2e_app):
    app, _jobs = e2e_app
    client = app.test_client()
    login_writer(client)
    with app.app_context():
        rid = Repo.query.first().id
    first = client.post(f'/repositories/{rid}/config/save', data={
        'csrf_token': session_csrf(client),
        'run_semgrep': 'on', 'run_trivy': 'on', 'run_gitleaks': 'on',
        'run_bandit': 'on', 'severity_threshold': '0',
        'opt__bandit__min_severity_medium': 'on',
        'opt__trivy__ignore_unfixed': 'on',
    }, follow_redirects=False)
    assert first.status_code == 302
    # Disable Bandit in a second save: S6 must remember its option while the
    # queued job drops it because the tool is inactive.
    response = client.post(f'/repositories/{rid}/config/save', data={
        'csrf_token': session_csrf(client),
        'run_semgrep': 'on', 'run_trivy': 'on', 'run_gitleaks': 'on',
        'severity_threshold': '0',
        'opt__trivy__ignore_unfixed': 'on',
    }, follow_redirects=False)
    assert response.status_code == 302
    with app.app_context():
        cfg = RepoConfig.query.filter_by(repo_id=rid).one()
        assert cfg.run_bandit is False
        assert json.loads(cfg.scanner_options) == {
            'bandit': ['min_severity_medium'],
            'trivy': ['ignore_unfixed'],
        }
    return client, rid


EXPECTED_CONFIG = {
    'run_semgrep': True,
    'run_trivy': True,
    'run_gitleaks': True,
    'run_bandit': False,
    'run_osv': False,
    'run_grype': False,
    'severity_threshold': 0.0,
    'scanner_options': {'trivy': ['ignore_unfixed']},
}


def assert_job_config_and_argv(job):
    assert job['config'] == EXPECTED_CONFIG
    options = job['config']['scanner_options']
    assert options == {'trivy': ['ignore_unfixed']}
    assert registry.trivy_command('/clone', '/out.json',
                                  options['trivy']) == [
        'trivy', 'fs', '--format', 'json', '--output', '/out.json', '--quiet',
        '--ignore-unfixed', '/clone']
    assert registry.bandit_command('/clone', '/out.json', '/cfg.ini',
                                   options=options.get('bandit')) == [
        '/venv/bin/bandit', '-r', '-f', 'json', '-o', '/out.json', '-q',
        '--ignore-nosec', '--ini', '/cfg.ini', '-x',
        '.git,node_modules,vendor,venv,.venv,env,site-packages,dist,build,'
        '__pycache__,.tox', '--', '/clone']


def test_saved_options_reach_real_github_webhook_route(e2e_app):
    app, jobs = e2e_app
    client, _rid = save_e2e_options(e2e_app)
    payload = {
        'ref': 'refs/heads/main', 'after': SHA,
        'repository': {'name': REPO_NAME, 'clone_url': REPO_URL},
        'pusher': {'name': 'writer'},
    }
    body = json.dumps(payload).encode()
    signature = 'sha256=' + hmac.new(
        WEBHOOK_SECRET.encode(), body, hashlib.sha256).hexdigest()
    response = client.post('/webhook', data=body, headers={
        'Content-Type': 'application/json',
        'X-GitHub-Event': 'push',
        'X-Hub-Signature-256': signature,
    })
    assert response.status_code == 200
    assert len(jobs) == 1
    assert jobs[0]['trigger_source'] == 'webhook'
    assert jobs[0]['commit_hash'] == SHA
    assert_job_config_and_argv(jobs[0])


def test_saved_options_reach_real_scan_now_post(e2e_app):
    app, jobs = e2e_app
    client, rid = save_e2e_options(e2e_app)
    response = client.post(f'/repositories/{rid}/scan', data={
        'csrf_token': session_csrf(client),
    })
    assert response.status_code == 302
    assert response.headers['Location'].endswith('/scans')
    assert len(jobs) == 1
    assert jobs[0]['trigger_source'] == 'manual'
    assert jobs[0]['commit_hash'] == SHA
    assert_job_config_and_argv(jobs[0])
