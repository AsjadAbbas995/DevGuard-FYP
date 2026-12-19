"""Shared SQLite-only helpers for the Patch 17 group tests.

Nothing in this module performs network I/O. Scan-related routes are driven
with a stubbed resolver/queue so tests exercise authorization and persistence
without cloning a repository.
"""
import re
from datetime import datetime, timedelta

import pytest

from dashboard.app import create_app
from shared.models import (
    Finding, Group, GroupInvitation, GroupMember, PostureScore, Repo,
    RepoConfig, Scan, User, db,
)

CSRF_RE = re.compile(r'name=["\']csrf_token["\']\s+value="([^"]+)"')

ALPHA_SCAN_MARKER = 'ALPHA_GROUP_SCAN'
BETA_SCAN_MARKER = 'BETA_GROUP_SCAN'
# Listings deliberately render only the first seven characters of a commit.
ALPHA_SCAN_PREFIX = ALPHA_SCAN_MARKER[:7]
BETA_SCAN_PREFIX = BETA_SCAN_MARKER[:7]
ALPHA_FINDING_MARKER = 'ALPHA_GROUP_FINDING'
BETA_FINDING_MARKER = 'BETA_GROUP_FINDING'


def sha(marker):
    """Return a 40-character commit hash containing a readable marker."""
    return marker + '0' * (40 - len(marker))


def make_client(application, user_id):
    client = application.test_client()
    with client.session_transaction() as sess:
        sess['_user_id'] = str(user_id)
        sess['_fresh'] = True
    return client


def csrf_token(client, path='/repositories'):
    html = client.get(path).get_data(as_text=True)
    match = CSRF_RE.search(html)
    assert match is not None, f'no CSRF token on {path}'
    return match.group(1)


def post(client, path, data=None, token_path='/repositories', **kwargs):
    """POST with a valid CSRF token unless one was supplied explicitly."""
    body = dict(data or {})
    body.setdefault('csrf_token', csrf_token(client, token_path))
    return client.post(path, data=body, **kwargs)


def add_user(username, is_admin=False):
    user = User(username=username, password_hash='x', is_admin=is_admin)
    db.session.add(user)
    db.session.flush()
    return user


def add_group(name, owner_id):
    key = name.lower()
    group = Group(owner_id=owner_id, name=name, name_key=key)
    db.session.add(group)
    db.session.flush()
    db.session.add(GroupMember(
        group_id=group.id, user_id=owner_id, role='manage', is_owner=True))
    db.session.flush()
    return group


def add_member(group_id, user_id, role='read'):
    member = GroupMember(group_id=group_id, user_id=user_id, role=role,
                         is_owner=False)
    db.session.add(member)
    db.session.flush()
    return member


def add_invitation(group_id, invited_user_id, invited_by_user_id,
                   role='read', status='pending', created_at=None):
    invitation = GroupInvitation(
        group_id=group_id,
        invited_user_id=invited_user_id,
        invited_by_user_id=invited_by_user_id,
        role=role,
        status=status,
        pending_flag='1' if status == 'pending' else None,
        created_at=created_at or datetime(2026, 11, 1, 12, 0),
    )
    db.session.add(invitation)
    db.session.flush()
    return invitation


def add_repo(name, url, owner_id, group_id=None):
    repo = Repo(name=name, github_url=url, owner_id=owner_id,
                group_id=group_id)
    db.session.add(repo)
    db.session.flush()
    db.session.add(RepoConfig(repo_id=repo.id, run_semgrep=True,
                              run_trivy=True, run_gitleaks=True,
                              severity_threshold=0.0))
    return repo


def add_scan(repo, marker, finding_marker, score, when):
    scan = Scan(repo_id=repo.id, commit_hash=sha(marker),
                status='completed', started_at=when,
                completed_at=when + timedelta(minutes=1))
    db.session.add(scan)
    db.session.flush()
    db.session.add(Finding(
        scan_id=scan.id, tool='semgrep', message=finding_marker,
        rule_id=f'RULE-{marker}', file_path=f'apps/{marker.lower()}.py',
        raw_severity='HIGH', normalized_severity=score,
        confidence_label='Confirmed', confidence_score=9.0))
    db.session.add(PostureScore(scan_id=scan.id, repo_id=repo.id, score=score,
                                created_at=when))
    return scan


def _stub_scans(monkeypatch):
    """Replace every outbound scan dependency with a deterministic stub."""
    import pipeline.orchestrator as orch
    import pipeline.queue_manager as qm
    import pipeline.remote_ref as remote_ref
    import pipeline.worker as worker

    jobs = []
    monkeypatch.setattr(
        remote_ref, 'resolve_default_branch_head',
        lambda url: (sha('STUBBED_COMMIT'), 'main'))
    monkeypatch.setattr(worker, 'worker_is_running', lambda: True)
    monkeypatch.setattr(orch, 'get_repo_config',
                        lambda name, url, **kwargs: {'run_semgrep': True})
    monkeypatch.setattr(qm, 'add_job',
                        lambda name, url, commit, config, **kwargs: jobs.append({
                            'repo_name': name, 'repo_url': url,
                            'commit_hash': commit, 'config': config,
                            **kwargs,
                        }))
    monkeypatch.setattr(qm, 'has_pending_job', lambda *a, **k: False)
    monkeypatch.setattr(qm, 'pending_for_user', lambda uid: 0)
    monkeypatch.setattr(qm, 'queue_size', lambda: 0)
    with qm.scan_queue.mutex:
        qm.scan_queue.queue.clear()
    return jobs


@pytest.fixture
def group_env(monkeypatch):
    """Four ordinary users plus a manager and an admin, with two groups."""
    jobs = _stub_scans(monkeypatch)
    application = create_app()
    with application.app_context():
        db.create_all()
        alice = add_user('alice_g')
        bob = add_user('bob_g')
        carol = add_user('carol_g')
        dave = add_user('dave_g')
        erin = add_user('erin_g')
        admin = add_user('admin_g', is_admin=True)

        alpha = add_group('alpha-team', alice.id)
        beta = add_group('beta-team', bob.id)
        add_member(alpha.id, bob.id, 'write')
        add_member(alpha.id, carol.id, 'read')
        add_member(alpha.id, erin.id, 'manage')

        alice_repo = add_repo(
            'alice-personal', 'https://github.com/g/alice-personal.git',
            alice.id)
        alpha_repo = add_repo(
            'alpha-repo', 'https://github.com/g/alpha-repo.git',
            alice.id, alpha.id)
        beta_repo = add_repo(
            'beta-repo', 'https://github.com/g/beta-repo.git',
            bob.id, beta.id)

        base = datetime(2026, 11, 1, 12, 0)
        alpha_scan = add_scan(alpha_repo, ALPHA_SCAN_MARKER,
                              ALPHA_FINDING_MARKER, 8.0, base)
        beta_scan = add_scan(beta_repo, BETA_SCAN_MARKER,
                             BETA_FINDING_MARKER, 3.0,
                             base + timedelta(minutes=3))
        db.session.commit()
        ids = {
            'alice': alice.id, 'bob': bob.id, 'carol': carol.id,
            'dave': dave.id, 'erin': erin.id, 'admin': admin.id,
            'alpha': alpha.id, 'beta': beta.id,
            'alice_repo': alice_repo.id, 'alpha_repo': alpha_repo.id,
            'beta_repo': beta_repo.id,
            'alpha_scan': alpha_scan.id, 'beta_scan': beta_scan.id,
        }
        db.session.remove()
    yield application, ids, jobs
    with application.app_context():
        db.session.remove()


def get_user(username):
    return User.query.filter_by(username=username).one()
