"""Patch 15/15a: end-to-end per-user ownership, isolation and queue metadata."""
import logging
import re
from datetime import datetime

import pytest

from tests.conftest import TEST_SECRET, VALID_SHA, post_push, push_payload
from tests.test_worker_integration import fake_clone, make_job

SCAN_LINK_RE = re.compile(r'href="/scans/(\d+)"')
SHA = VALID_SHA
URL = 'https://github.com/octocat/my-project.git'
OTHER_URL = 'https://github.com/octocat/other-project.git'


@pytest.fixture(autouse=True)
def clean_queue(monkeypatch):
    import pipeline.queue_manager as qm
    with qm.scan_queue.mutex:
        qm.scan_queue.queue.clear()
    yield
    with qm.scan_queue.mutex:
        qm.scan_queue.queue.clear()


@pytest.fixture
def app(monkeypatch):
    import pipeline.orchestrator as orch
    import pipeline.remote_ref as remote_ref
    import pipeline.worker as worker
    from dashboard.app import create_app
    from shared.models import Repo, Scan, User, db

    monkeypatch.setattr(remote_ref, 'resolve_default_branch_head',
                        lambda url: (SHA, 'main'))
    monkeypatch.setattr(worker, 'worker_is_running', lambda: True)
    monkeypatch.setenv('WEBHOOK_SECRET', TEST_SECRET)

    application = create_app()
    application.register_blueprint(orch.pipeline_bp)
    with application.app_context():
        db.create_all()
        owner = User(username='owner', password_hash='x')
        other = User(username='other', password_hash='x')
        admin = User(username='root', password_hash='x', is_admin=True)
        db.session.add_all([owner, other, admin])
        db.session.commit()
        repo = Repo(name='mine', github_url=URL, owner_id=owner.id)
        db.session.add(repo)
        db.session.commit()
        db.session.add(RepoConfigFor(repo.id))
        db.session.commit()
    return application


def RepoConfigFor(repo_id):
    from shared.models import RepoConfig
    return RepoConfig(repo_id=repo_id, run_semgrep=True, run_trivy=True,
                      run_gitleaks=True, severity_threshold=0.0)


def client_for(app, user_id):
    client = app.test_client()
    with client.session_transaction() as session:
        session['_user_id'] = str(user_id)
        session['_fresh'] = True
    return client


def csrf(client):
    page = client.get('/repositories').get_data(as_text=True)
    match = re.search(r'name="csrf_token" value="([^"]+)"', page)
    assert match is not None
    return match.group(1)


def add_finding(app, repo_id, scan_id, message):
    from shared.models import Finding, PostureScore, db
    with app.app_context():
        db.session.add(Finding(scan_id=scan_id, tool='semgrep',
                               message=message,
                               normalized_severity=5.0,
                               confidence_label='Confirmed'))
        db.session.add(PostureScore(scan_id=scan_id, repo_id=repo_id,
                                    score=5.0))
        db.session.commit()


def test_add_repository_sets_owner_and_duplicate_url_is_per_owner(app):
    from shared.models import Repo, db

    owner_client = client_for(app, 1)
    response = owner_client.post(
        '/repositories/add',
        data={'github_url': OTHER_URL, 'csrf_token': csrf(owner_client)})
    assert response.status_code == 302

    other_client = client_for(app, 2)
    response = other_client.post(
        '/repositories/add',
        data={'github_url': OTHER_URL, 'csrf_token': csrf(other_client)})
    assert response.status_code == 302

    with app.app_context():
        rows = Repo.query.filter_by(github_url=OTHER_URL).all()
        assert {row.owner_id for row in rows} == {1, 2}

    owner_html = owner_client.get('/repositories').get_data(as_text=True)
    assert 'mine' in owner_html
    assert 'mine' not in other_client.get(
        '/repositories').get_data(as_text=True)
    admin_html = client_for(app, 3).get(
        '/repositories').get_data(as_text=True)
    assert 'mine' in admin_html
    assert 'Admin view: showing all users' in admin_html


def test_manual_scan_job_carries_repo_id_user_and_source(app):
    import pipeline.queue_manager as qm

    client = client_for(app, 1)
    response = client.post('/repositories/1/scan',
                           data={'csrf_token': csrf(client)})
    assert response.status_code == 302
    assert response.headers['Location'].endswith('/scans')

    with qm.scan_queue.mutex:
        jobs = list(qm.scan_queue.queue)
    assert len(jobs) == 1
    assert jobs[0]['repo_id'] == 1
    assert jobs[0]['triggered_by_user_id'] == 1
    assert jobs[0]['trigger_source'] == 'manual'


def test_foreign_scan_is_404_and_admin_write_is_403(app):
    from shared.models import Scan, db
    with app.app_context():
        scan = Scan(repo_id=1, commit_hash=SHA, status='completed',
                    triggered_by_user_id=1, trigger_source='manual')
        db.session.add(scan)
        db.session.commit()
        scan_id = scan.id
        add_finding(app, 1, scan_id, 'OWNER-ONLY-FINDING')

    owner = client_for(app, 1)
    other = client_for(app, 2)
    admin = client_for(app, 3)

    detail = owner.get(f'/scans/{scan_id}').get_data(as_text=True)
    assert 'Scanned by' in detail
    assert 'owner' in detail
    assert 'OWNER-ONLY-FINDING' in detail

    assert other.get(f'/scans/{scan_id}').status_code == 404
    assert other.get(f'/export/csv/{scan_id}').status_code == 404
    assert other.get(f'/export/pdf/{scan_id}').status_code == 404
    assert other.get('/repositories/1/config').status_code == 404
    assert other.post('/repositories/1/scan',
                      data={'csrf_token': csrf(other)}).status_code == 404

    # Admin can read, but cannot write somebody else's repository.
    assert admin.get(f'/scans/{scan_id}').status_code == 200
    assert 'owner' in admin.get(f'/scans/{scan_id}').get_data(as_text=True)
    assert admin.post('/repositories/1/scan',
                      data={'csrf_token': csrf(admin)}).status_code == 403
    assert admin.post(
        '/repositories/1/config/save',
        data={'csrf_token': csrf(admin), 'run_semgrep': 'on',
              'severity_threshold': '0'}).status_code == 403


def test_admin_owner_filter_on_scans_and_findings(app):
    from shared.models import Repo, Scan, db
    with app.app_context():
        other_repo = Repo(name='theirs', github_url=OTHER_URL, owner_id=2)
        db.session.add(other_repo)
        db.session.commit()
        db.session.add(RepoConfigFor(other_repo.id))
        first = Scan(repo_id=1, commit_hash=SHA, status='completed',
                     triggered_by_user_id=1, trigger_source='manual')
        second = Scan(repo_id=other_repo.id, commit_hash='b' * 40,
                      status='completed', triggered_by_user_id=2,
                      trigger_source='manual')
        db.session.add_all([first, second])
        db.session.commit()
        first_id, second_id = first.id, second.id
        add_finding(app, 1, first_id, 'FIRST-FINDING')
        add_finding(app, other_repo.id, second_id, 'SECOND-FINDING')

    admin = client_for(app, 3)
    scans_html = admin.get('/scans', query_string={'owner': '2'}).get_data(
        as_text=True)
    assert 'Admin view: showing all users' in scans_html
    assert set(SCAN_LINK_RE.findall(scans_html)) == {str(second_id)}

    findings_html = admin.get('/findings', query_string={'owner': '2'})
    assert 'Admin view: showing all users' in findings_html.get_data(
        as_text=True)
    assert 'SECOND-FINDING' in findings_html.get_data(as_text=True)
    assert 'FIRST-FINDING' not in findings_html.get_data(as_text=True)

    # A non-admin cannot widen their view with the admin-only parameter.
    other_html = client_for(app, 2).get(
        '/scans', query_string={'owner': '1'}).get_data(as_text=True)
    assert 'Admin view: showing all users' not in other_html
    assert str(first_id) not in SCAN_LINK_RE.findall(other_html)


def test_legacy_scan_with_null_trigger_is_shown_as_dash(app):
    from shared.models import Scan, db
    with app.app_context():
        scan = Scan(repo_id=1, commit_hash=SHA, status='completed')
        db.session.add(scan)
        db.session.commit()
        scan_id = scan.id

    client = client_for(app, 1)
    listing = client.get('/scans').get_data(as_text=True)
    detail = client.get(f'/scans/{scan_id}').get_data(as_text=True)
    assert 'Scanned by' in listing and 'Scanned by' in detail
    assert '—' in detail


def test_webhook_queues_one_job_per_matching_repo_and_creates_unknown(app):
    import pipeline.queue_manager as qm
    from shared.models import Repo, db

    with app.app_context():
        second = Repo(name='theirs', github_url=URL, owner_id=2)
        db.session.add(second)
        db.session.commit()
        second_id = second.id
        db.session.add(RepoConfigFor(second_id))
        db.session.commit()

    client = app.test_client()
    response = post_push(client, push_payload(), secret=TEST_SECRET)
    assert response.status_code == 200
    with qm.scan_queue.mutex:
        jobs = list(qm.scan_queue.queue)
    assert len(jobs) == 2
    assert {job['repo_id'] for job in jobs} == {1, second_id}
    assert all(job['triggered_by_user_id'] is None for job in jobs)
    assert all(job['trigger_source'] == 'webhook' for job in jobs)

    with qm.scan_queue.mutex:
        qm.scan_queue.queue.clear()
    unknown = push_payload(repository={
        'name': 'other-project', 'clone_url': OTHER_URL,
    })
    assert post_push(client, unknown, secret=TEST_SECRET).status_code == 200
    with app.app_context():
        created = Repo.query.filter_by(github_url=OTHER_URL).one()
        assert created.owner_id == 3          # first administrator
    with qm.scan_queue.mutex:
        jobs = list(qm.scan_queue.queue)
    assert len(jobs) == 1 and jobs[0]['repo_id'] == created.id


def test_worker_prefers_explicit_repo_id_over_shared_url(app, fake_clone):
    """Two owners may monitor one URL; the job's repo_id selects the row."""
    import pipeline.worker as worker
    from shared.models import Repo, Scan, db

    with app.app_context():
        second = Repo(name='theirs', github_url=URL, owner_id=2)
        db.session.add(second)
        db.session.commit()
        second_id = second.id

    job = make_job(repo_url=URL, repo_id=second_id,
                   triggered_by_user_id=2, trigger_source='webhook')
    worker.process_job(job, app)

    with app.app_context():
        scan = Scan.query.one()
        assert scan.repo_id == second_id
        assert scan.triggered_by_user_id == 2
        assert scan.trigger_source == 'webhook'
        assert Repo.query.get(second_id).name == 'theirs'


def test_per_user_cap_uses_exact_flash_message(app):
    import pipeline.queue_manager as qm
    from shared.models import Scan, db

    queued = [{
        'repo_name': 'mine', 'repo_url': URL,
        'commit_hash': f'{index:040x}', 'config': {},
        'repo_id': 1, 'triggered_by_user_id': 1,
        'trigger_source': 'manual',
    } for index in range(5)]
    with qm.scan_queue.mutex:
        qm.scan_queue.queue.extend(queued)
    client = client_for(app, 1)
    response = client.post('/repositories/1/scan',
                           data={'csrf_token': csrf(client)})
    assert response.status_code == 302
    with client.session_transaction() as session:
        flashes = [str(item) for item in session.get('_flashes', [])]
    assert any('You already have 5 scans queued or running. '
               'Try again shortly.' in item for item in flashes)
    with qm.scan_queue.mutex:
        assert len(qm.scan_queue.queue) == 5

    # Four queued plus one running also reaches the cap.
    with qm.scan_queue.mutex:
        qm.scan_queue.queue.clear()
        qm.scan_queue.queue.extend({
            'repo_name': 'mine', 'repo_url': URL,
            'commit_hash': f'{index:040x}', 'config': {},
            'repo_id': 1, 'triggered_by_user_id': 1,
            'trigger_source': 'manual',
        } for index in range(4))
    with app.app_context():
        db.session.add(Scan(repo_id=1, commit_hash='d' * 40,
                            status='running', triggered_by_user_id=1,
                            trigger_source='manual'))
        db.session.commit()
    client = client_for(app, 1)
    client.post('/repositories/1/scan', data={'csrf_token': csrf(client)})
    with client.session_transaction() as session:
        flashes = [str(item) for item in session.get('_flashes', [])]
    assert any('You already have 5 scans queued or running. '
               'Try again shortly.' in item for item in flashes)
    with qm.scan_queue.mutex:
        assert len(qm.scan_queue.queue) == 4


def test_scan_and_config_write_routes_explicitly_require_write(app,
                                                                monkeypatch):
    """Patch 17: scan/config require WRITE; move/remove still require MANAGE.

    Patch 15a required MANAGE here. Patch 17 deliberately allows group write
    members to scan and save configuration, so the asserted floor is now
    WRITE. READ is still insufficient because an admin foreign repo gets READ.
    """
    from dashboard import access

    calls = []
    real_repo_or_404 = access.repo_or_404

    def recording_repo_or_404(repo_id, required=access.READ, user=None):
        calls.append((repo_id, required))
        return real_repo_or_404(repo_id, required=required, user=user)

    monkeypatch.setattr(access, 'repo_or_404', recording_repo_or_404)
    owner = client_for(app, 1)
    token = csrf(owner)

    assert owner.post('/repositories/1/scan',
                      data={'csrf_token': token}).status_code == 302
    assert owner.post(
        '/repositories/1/config/save',
        data={'csrf_token': token, 'run_semgrep': 'on',
              'severity_threshold': '0'}).status_code == 302

    assert calls == [(1, access.WRITE), (1, access.WRITE)]


def test_has_pending_job_uses_repo_id_when_url_differs():
    """Two owners can share a URL; repo_id must still dedupe their jobs."""
    import pipeline.queue_manager as qm

    qm.scan_queue.put({
        'repo_name': 'mine', 'repo_url': URL, 'commit_hash': SHA,
        'config': {}, 'repo_id': 7, 'triggered_by_user_id': 1,
        'trigger_source': 'manual',
    })
    assert qm.has_pending_job(OTHER_URL, SHA, repo_id=7) is True
    assert qm.has_pending_job(OTHER_URL, SHA, repo_id=8) is False
    assert qm.has_pending_job(OTHER_URL, 'b' * 40, repo_id=7) is False


def test_worker_rejects_deleted_repo_id_with_no_url_fallback(app, fake_clone,
                                                             caplog):
    """A stale repo_id must not let another owner's URL receive the scan."""
    import pipeline.worker as worker
    from shared.models import Repo, Scan, db

    with app.app_context():
        other = Repo(name='theirs', github_url=URL, owner_id=2)
        db.session.add(other)
        db.session.commit()
        other_id = other.id

    caplog.set_level(logging.ERROR)
    base, clones = fake_clone
    job = make_job(repo_id=999999, repo_url=URL)
    worker.process_job(job, app)

    assert clones == [], 'the worker cloned for the wrong repository'
    with app.app_context():
        assert Scan.query.count() == 0
        assert Repo.query.count() == 2
        assert Repo.query.get(other_id).name == 'theirs'
    assert 'no longer exists' in caplog.text


def test_worker_loop_keeps_running_after_deleted_repo_id(app, fake_clone,
                                                          monkeypatch):
    """A rejected job is marked done and the loop asks for the next job."""
    import pipeline.worker as worker
    from shared.models import Repo, Scan, db

    with app.app_context():
        db.session.add(Repo(name='theirs', github_url=URL, owner_id=2))
        db.session.commit()

    state = {'calls': 0}
    done = []

    def fake_get_job(timeout=1):
        state['calls'] += 1
        if state['calls'] == 1:
            return make_job(repo_id=999999, repo_url=URL)
        raise SystemExit('stop-the-test-loop')

    monkeypatch.setattr(worker, 'get_job', fake_get_job)
    monkeypatch.setattr(worker, 'mark_job_done', lambda: done.append(True))

    with pytest.raises(SystemExit):
        worker.worker_loop(app)

    assert state['calls'] == 2
    assert done == [True]
    with app.app_context():
        assert Scan.query.count() == 0
