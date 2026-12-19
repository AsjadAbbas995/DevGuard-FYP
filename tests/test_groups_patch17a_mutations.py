"""Patch 17a: move safety, fixed failures and named mutation regressions.

All tests use the SQLite-only ``group_env`` fixture and stubbed scan
dependencies from ``tests.groups_support``; no test performs network I/O.
"""
import sqlalchemy as sa

from dashboard import access
from shared.models import Repo, db
from tests.groups_support import (
    add_member, add_repo, get_user, group_env, make_client, post,
)

DUPLICATE_FLASH = 'That repository already exists in this group.'
CONFIRM_FLASH = 'Confirm the repository move before continuing.'
NOTICE = 'Moving a repository into a group makes the group owner its owner.'


def _repo_rows(app):
    """Return a DB-only snapshot; no ORM objects leak into the comparison."""
    with app.app_context():
        return {
            (repo.id, repo.name, repo.github_url, repo.owner_id,
             repo.group_id)
            for repo in Repo.query.all()
        }


def _drain_flashes(client):
    with client.session_transaction() as sess:
        return dict(sess.pop('_flashes', []))


def test_mutant_target_write_requirement_is_enforced(group_env):
    """Mutation (i): changing target WRITE back to READ must fail this test.

    Both a personal→group move (Carol owns the repo, READ on beta) and a
    group→group move (Alice MANAGEs alpha_repo, READ on beta) stay unchanged
    with 403 responses.
    """
    app, ids, _jobs = group_env
    with app.app_context():
        personal = add_repo(
            'carol-personal', 'https://github.com/g/carol-personal.git',
            ids['carol'])
        add_member(ids['beta'], ids['carol'], 'read')
        add_member(ids['beta'], ids['alice'], 'read')
        db.session.commit()
        personal_id = personal.id

    before = _repo_rows(app)
    carol = make_client(app, ids['carol'])
    alice = make_client(app, ids['alice'])

    for client, repo_id in ((carol, personal_id),
                            (alice, ids['alpha_repo'])):
        response = post(client, f'/repositories/{repo_id}/group', {
            'group_id': ids['beta'], 'confirm': 'MOVE'})
        assert response.status_code == 403
        assert _repo_rows(app) == before


def test_mutant_duplicate_url_check_precedes_commit(group_env):
    """Mutation (ii): deleting the duplicate check must fail this test.

    The IntegrityError backstop also yields a fixed failure, so this test
    checks that the pre-check returns before any commit is even attempted.
    """
    app, ids, _jobs = group_env
    with app.app_context():
        duplicate = add_repo(
            'alice-duplicate', 'https://github.com/g/beta-repo.git',
            ids['alice'])
        add_member(ids['beta'], ids['alice'], 'write')
        db.session.commit()
        duplicate_id = duplicate.id
        user = get_user('alice_g')

    before = _repo_rows(app)
    commits = []

    def before_commit(_session):
        commits.append(True)

    with app.app_context():
        sa.event.listen(db.session, 'before_commit', before_commit)
        try:
            result = access.set_repo_group(
                duplicate_id, ids['beta'], user=user, confirm='MOVE')
        finally:
            sa.event.remove(db.session, 'before_commit', before_commit)

    assert result is access.REPO_ASSIGN_DUPLICATE
    assert commits == []
    assert _repo_rows(app) == before


def test_mutant_confirm_move_is_required(group_env):
    """Mutation (iii): deleting the confirm check must fail this test."""
    app, ids, _jobs = group_env
    with app.app_context():
        add_member(ids['beta'], ids['alice'], 'write')
        db.session.commit()

    before = _repo_rows(app)
    alice = make_client(app, ids['alice'])
    for body in ({'group_id': ids['beta']},
                 {'group_id': ids['beta'], 'confirm': 'MOVED'}):
        response = post(alice, f'/repositories/{ids["alice_repo"]}/group',
                        body)
        assert response.status_code == 302
        assert _drain_flashes(alice) == {'error': CONFIRM_FLASH}
        assert _repo_rows(app) == before


def test_mutant_integrity_error_is_rolled_back(group_env, monkeypatch):
    """Mutation (iv): removing the IntegrityError handler must fail this test."""
    app, ids, _jobs = group_env
    with app.app_context():
        add_member(ids['beta'], ids['alice'], 'write')
        db.session.commit()
        user = get_user('alice_g')

    forced = sa.exc.IntegrityError(
        'INSERT INTO repos', {}, Exception('forced duplicate'))
    rollbacks = []

    def raise_integrity_error():
        raise forced

    def record_rollback():
        rollbacks.append(True)

    with app.app_context():
        monkeypatch.setattr(db.session, 'commit', raise_integrity_error)
        monkeypatch.setattr(db.session, 'rollback', record_rollback)
        result = access.set_repo_group(
            ids['alice_repo'], ids['beta'], user=user, confirm='MOVE')

    assert result is access.REPO_ASSIGN_DUPLICATE
    assert rollbacks == [True]


def test_duplicate_url_in_target_group_is_a_fixed_flash(group_env):
    """A known duplicate is a 302 with the fixed message, never a 500."""
    app, ids, _jobs = group_env
    with app.app_context():
        duplicate = add_repo(
            'alice-url-clash', 'https://github.com/g/beta-repo.git',
            ids['alice'])
        add_member(ids['beta'], ids['alice'], 'write')
        db.session.commit()
        duplicate_id = duplicate.id

    before = _repo_rows(app)
    alice = make_client(app, ids['alice'])
    response = post(alice, f'/repositories/{duplicate_id}/group', {
        'group_id': ids['beta'], 'confirm': 'MOVE'})
    assert response.status_code == 302
    assert _drain_flashes(alice) == {'error': DUPLICATE_FLASH}
    assert _repo_rows(app) == before


def test_move_form_shows_notice_and_confirm_field(group_env):
    """The visible move form carries the ownership notice and confirm field."""
    app, ids, _jobs = group_env
    alice = make_client(app, ids['alice'])
    html = alice.get('/repositories').get_data(as_text=True)
    assert NOTICE in html
    assert 'name="confirm"' in html
    assert 'value="MOVE"' in html


def test_manager_target_member_can_move_group_repo(group_env):
    """A target manager satisfies the WRITE threshold just like WRITE."""
    app, ids, _jobs = group_env
    with app.app_context():
        add_member(ids['beta'], ids['erin'], 'manage')
        db.session.commit()

    erin = make_client(app, ids['erin'])
    response = post(erin, f'/repositories/{ids["alpha_repo"]}/group', {
        'group_id': ids['beta'], 'confirm': 'MOVE'})
    assert response.status_code == 302
    with app.app_context():
        repo = db.session.get(Repo, ids['alpha_repo'])
        assert repo.group_id == ids['beta']
        assert repo.owner_id == ids['bob']


def test_remove_repo_integrity_error_rolls_back(group_env, monkeypatch):
    """The ungroup path shares the fixed duplicate/rollback behaviour."""
    app, ids, _jobs = group_env
    with app.app_context():
        user = get_user('alice_g')

    rollbacks = []

    def record_rollback():
        rollbacks.append(True)

    with app.app_context():
        monkeypatch.setattr(
            db.session, 'commit',
            lambda: (_ for _ in ()).throw(sa.exc.IntegrityError(
                'UPDATE repos', {}, Exception('forced duplicate'))))
        monkeypatch.setattr(db.session, 'rollback', record_rollback)
        result = access.remove_repo_from_group(ids['alpha_repo'], user=user)

    assert result is access.REPO_ASSIGN_DUPLICATE
    assert rollbacks == [True]


def test_delete_group_integrity_error_rolls_back(group_env, monkeypatch):
    """Group deletion shares the fixed duplicate/rollback behaviour."""
    app, ids, _jobs = group_env
    with app.app_context():
        user = get_user('alice_g')

    rollbacks = []

    def record_rollback():
        rollbacks.append(True)

    with app.app_context():
        monkeypatch.setattr(
            db.session, 'commit',
            lambda: (_ for _ in ()).throw(sa.exc.IntegrityError(
                'DELETE FROM groups', {}, Exception('forced duplicate'))))
        monkeypatch.setattr(db.session, 'rollback', record_rollback)
        result = access.delete_group(ids['alpha'], 'DELETE', user=user)

    assert result is access.REPO_ASSIGN_DUPLICATE
    assert rollbacks == [True]
