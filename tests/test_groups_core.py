"""Patch 17: group access, repo permissions and scoped listings."""
import sqlalchemy as sa

from dashboard import access
from shared.models import GroupMember, Repo, User, db
from tests.groups_support import (
    ALPHA_FINDING_MARKER, ALPHA_SCAN_PREFIX, BETA_FINDING_MARKER,
    BETA_SCAN_PREFIX, add_group, add_member, add_repo, add_user, csrf_token,
    get_user, group_env, make_client, post,
)


def _users(app):
    with app.app_context():
        return {
            name: get_user(name) for name in (
                'alice_g', 'bob_g', 'carol_g', 'dave_g', 'erin_g', 'admin_g')
        }


def test_group_and_repo_levels_use_highest_matching_role(group_env):
    app, ids, _jobs = group_env
    with app.app_context():
        from shared.models import Group

        users = {name: get_user(name) for name in (
            'alice_g', 'bob_g', 'carol_g', 'dave_g', 'erin_g', 'admin_g')}
        alpha = db.session.get(Group, ids['alpha'])
        alpha_repo = db.session.get(Repo, ids['alpha_repo'])
        personal = db.session.get(Repo, ids['alice_repo'])

        assert access.group_access_level(alpha, users['alice_g']) == 'manage'
        assert access.group_access_level(alpha, users['bob_g']) == 'write'
        assert access.group_access_level(alpha, users['carol_g']) == 'read'
        assert access.group_access_level(alpha, users['erin_g']) == 'manage'
        assert access.group_access_level(alpha, users['dave_g']) is None
        assert access.group_access_level(alpha, users['admin_g']) == 'read'

        assert access.access_level(alpha_repo, users['bob_g']) == 'write'
        assert access.access_level(alpha_repo, users['carol_g']) == 'read'
        assert access.access_level(alpha_repo, users['erin_g']) == 'manage'
        assert access.access_level(alpha_repo, users['dave_g']) is None
        assert access.access_level(alpha_repo, users['admin_g']) == 'read'

        # Personal repos keep Patch 15 behaviour: only the owner manages.
        assert access.access_level(personal, users['alice_g']) == 'manage'
        assert access.access_level(personal, users['bob_g']) is None
        assert access.access_level(personal, users['admin_g']) == 'read'


def test_visible_repo_ids_is_one_sql_select_with_group_membership(group_env):
    app, ids, _jobs = group_env
    statements = []

    def listener(_conn, _cursor, statement, _params, _context, _many):
        if statement.lstrip().upper().startswith('SELECT'):
            statements.append(statement)

    with app.app_context():
        carol = get_user('carol_g')
        engine = db.engine
        sa.event.listen(engine, 'before_cursor_execute', listener)
        try:
            visible = access.visible_repo_ids(carol)
        finally:
            sa.event.remove(engine, 'before_cursor_execute', listener)

    assert len(statements) == 1
    assert 'UNION' in statements[0].upper()
    assert 'group_members' in statements[0].lower()
    assert ids['alpha_repo'] in visible
    assert ids['beta_repo'] not in visible

    with app.app_context():
        dave = get_user('dave_g')
        admin = get_user('admin_g')
        assert access.visible_repo_ids(dave) == set()
        assert ids['alpha_repo'] in access.visible_repo_ids(admin)
        assert ids['beta_repo'] in access.visible_repo_ids(admin)


def test_group_scoped_listings_hide_foreign_group_data(group_env):
    app, _ids, _jobs = group_env
    carol = make_client(app, _ids['carol'])
    dave = make_client(app, _ids['dave'])
    admin = make_client(app, _ids['admin'])

    carol_pages = ''.join(
        carol.get(path).get_data(as_text=True)
        for path in ('/scans', '/findings', '/dashboard', '/posture',
                     '/reports'))
    assert ALPHA_SCAN_PREFIX in carol_pages
    assert ALPHA_FINDING_MARKER in carol_pages
    assert BETA_SCAN_PREFIX not in carol_pages
    assert BETA_FINDING_MARKER not in carol_pages

    dave_pages = ''.join(
        dave.get(path).get_data(as_text=True)
        for path in ('/scans', '/findings', '/dashboard', '/posture',
                     '/reports'))
    for marker in (ALPHA_SCAN_PREFIX, ALPHA_FINDING_MARKER,
                   BETA_SCAN_PREFIX, BETA_FINDING_MARKER):
        assert marker not in dave_pages

    admin_pages = ''.join(
        admin.get(path).get_data(as_text=True)
        for path in ('/scans', '/findings'))
    assert ALPHA_FINDING_MARKER in admin_pages
    assert BETA_FINDING_MARKER in admin_pages


def test_group_filter_ignores_foreign_group_id(group_env):
    app, ids, _jobs = group_env
    carol = make_client(app, ids['carol'])
    html = carol.get('/scans', query_string={'group': ids['beta']}).get_data(
        as_text=True)
    assert ALPHA_SCAN_PREFIX in html
    assert BETA_SCAN_PREFIX not in html

    findings = carol.get('/findings', query_string={
        'group': ids['beta']}).get_data(as_text=True)
    assert ALPHA_FINDING_MARKER in findings
    assert BETA_FINDING_MARKER not in findings


def test_read_member_has_all_read_views_but_scan_and_config_writes_403(
        group_env):
    app, ids, _jobs = group_env
    carol = make_client(app, ids['carol'])
    repo_id = ids['alpha_repo']
    scan_id = ids['alpha_scan']

    for path in ('/repositories', f'/repositories/{repo_id}/config',
                 '/scans', f'/scans/{scan_id}', '/findings', '/posture',
                 '/reports', f'/export/csv/{scan_id}',
                 f'/export/pdf/{scan_id}'):
        response = carol.get(path)
        assert response.status_code == 200, (path, response.status_code)

    assert post(carol, f'/repositories/{repo_id}/scan').status_code == 403
    assert post(carol, f'/repositories/{repo_id}/config/save', {
        'run_semgrep': 'on'}).status_code == 403

    repo_html = carol.get('/repositories').get_data(as_text=True)
    assert f'/repositories/{repo_id}/scan' not in repo_html


def test_write_member_can_queue_scan_and_save_config_without_network(group_env):
    app, ids, jobs = group_env
    bob = make_client(app, ids['bob'])
    repo_id = ids['alpha_repo']

    response = post(bob, f'/repositories/{repo_id}/scan')
    assert response.status_code == 302
    assert len(jobs) == 1
    assert jobs[0]['repo_id'] == repo_id
    assert jobs[0]['triggered_by_user_id'] == ids['bob']
    assert jobs[0]['trigger_source'] == 'manual'

    response = post(bob, f'/repositories/{repo_id}/config/save', {
        'run_semgrep': 'on', 'severity_threshold': '4.5'})
    assert response.status_code == 302
    with app.app_context():
        config = Repo.query.get(repo_id).config
        assert config.run_semgrep is True
        assert config.severity_threshold == 4.5


def test_group_urls_are_404_for_outsiders_and_admin_writes_403(group_env):
    app, ids, _jobs = group_env
    dave = make_client(app, ids['dave'])
    admin = make_client(app, ids['admin'])
    group_id = ids['alpha']

    assert dave.get(f'/groups/{group_id}').status_code == 404
    write_paths = (
        f'/groups/{group_id}/rename',
        f'/groups/{group_id}/invite',
        f'/groups/{group_id}/invitations/1/cancel',
        f'/groups/{group_id}/members/{ids["bob"]}/role',
        f'/groups/{group_id}/members/{ids["bob"]}/remove',
        f'/groups/{group_id}/leave',
        f'/groups/{group_id}/delete',
    )
    for path in write_paths:
        response = post(dave, path, {'name': 'new-name', 'username': 'x',
                                     'role': 'read', 'confirm': 'DELETE'})
        assert response.status_code == 404, path

    # An administrator can read every group but cannot write to a foreign one.
    assert admin.get(f'/groups/{group_id}').status_code == 200
    assert admin.get('/groups').get_data(as_text=True).count('team') >= 2
    for path in write_paths:
        response = post(admin, path, {'name': 'new-name', 'username': 'x',
                                      'role': 'read', 'confirm': 'DELETE'})
        assert response.status_code == 403, (path, response.status_code)


def test_groups_page_lists_only_membership_groups(group_env):
    app, ids, _jobs = group_env
    carol = make_client(app, ids['carol'])
    dave = make_client(app, ids['dave'])
    admin = make_client(app, ids['admin'])

    carol_html = carol.get('/groups').get_data(as_text=True)
    assert 'alpha-team' in carol_html
    assert 'beta-team' not in carol_html

    dave_html = dave.get('/groups').get_data(as_text=True)
    assert 'alpha-team' not in dave_html
    assert 'beta-team' not in dave_html

    admin_html = admin.get('/groups').get_data(as_text=True)
    assert 'alpha-team' in admin_html
    assert 'beta-team' in admin_html


def test_group_and_user_names_are_autoescaped(group_env):
    app, ids, _jobs = group_env
    with app.app_context():
        group = add_group('safe & name', ids['alice'])
        evil = add_user('evil<script>alert(1)</script>')
        add_member(group.id, evil.id, 'read')
        unsafe_name = group.name
        group_id = group.id
        db.session.commit()

    alice = make_client(app, ids['alice'])
    html = alice.get(f'/groups/{group_id}').get_data(as_text=True)
    assert 'safe &amp; name' in html
    assert '&lt;script&gt;alert(1)&lt;/script&gt;' in html
    assert '<script>alert(1)</script>' not in html
    assert unsafe_name not in html


def test_group_names_are_validated_trimmed_and_unique_per_owner(group_env):
    app, ids, _jobs = group_env
    alice = make_client(app, ids['alice'])
    bob = make_client(app, ids['bob'])

    name_messages = []
    for bad in ('ab', 'a' * 41, '<script>', 'bad/name', '___'):
        response = post(alice, '/groups/create', {'name': bad})
        assert response.status_code == 302
        with alice.session_transaction() as sess:
            name_messages.extend(sess.get('_flashes', []))
        with app.app_context():
            assert len(get_user('alice_g').owned_groups) == 1

    response = post(alice, '/groups/create', {'name': '  Team One  '})
    assert response.status_code == 302
    with app.app_context():
        names = [group.name for group in get_user('alice_g').owned_groups]
        assert 'Team One' in names
        assert '  Team One  ' not in names

    fixed = 'Group names must be 3-40 characters and use only letters, digits, spaces, _, . or -.'
    assert any(fixed in message for _category, message in name_messages)

    response = post(alice, '/groups/create', {'name': 'team one'})
    assert response.status_code == 302
    with app.app_context():
        assert len(get_user('alice_g').owned_groups) == 2

    response = post(bob, '/groups/create', {'name': 'Team One'})
    assert response.status_code == 302
    with app.app_context():
        assert any(group.name == 'Team One'
                   for group in get_user('bob_g').owned_groups)


def test_repo_move_requires_manage_and_target_group_membership(group_env):
    """Patch 17a supersedes the old READ-on-target group-move expectation.

    A move reassigns ownership to the target group owner, so READ on the
    target is no longer enough: WRITE is required for both personal→group and
    group→group moves. This test keeps the original MANAGE/no-membership
    assertions and adds the stricter target-role checks.
    """
    app, ids, jobs = group_env
    carol = make_client(app, ids['carol'])
    alice = make_client(app, ids['alice'])
    move = {'group_id': ids['beta'], 'confirm': 'MOVE'}

    def snapshot():
        with app.app_context():
            return {
                (repo.id, repo.owner_id, repo.group_id, repo.github_url)
                for repo in Repo.query.all()
            }

    before = snapshot()

    # Carol has READ on the group repo and cannot move it.
    assert post(carol, f'/repositories/{ids["alpha_repo"]}/group',
                move).status_code == 403
    assert snapshot() == before

    # Alice has MANAGE on the repo but is not a beta member: an unseen
    # target group is indistinguishable from a non-existent one.
    assert post(alice, f'/repositories/{ids["alpha_repo"]}/group',
                move).status_code == 404
    assert snapshot() == before

    # READ on the target group is no longer sufficient, even with MANAGE on
    # the source repo. Nothing about the repository may change.
    with app.app_context():
        add_member(ids['beta'], ids['alice'], 'read')
        db.session.commit()
    assert post(alice, f'/repositories/{ids["alpha_repo"]}/group',
                move).status_code == 403
    assert snapshot() == before

    # WRITE on the target group permits the move.
    with app.app_context():
        member = GroupMember.query.filter_by(
            group_id=ids['beta'], user_id=ids['alice']).one()
        member.role = 'write'
        db.session.commit()

    assert post(alice, f'/repositories/{ids["alpha_repo"]}/group',
                move).status_code == 302
    with app.app_context():
        repo = db.session.get(Repo, ids['alpha_repo'])
        assert repo.group_id == ids['beta']
        assert repo.owner_id == ids['bob']

    # After the move the new group owner (bob) holds MANAGE on the repo.
    bob = make_client(app, ids['bob'])
    assert post(bob, f'/repositories/{ids["alpha_repo"]}/group/remove',
                {}).status_code == 302
    with app.app_context():
        repo = db.session.get(Repo, ids['alpha_repo'])
        assert repo.group_id is None
        assert repo.owner_id == ids['bob']

    assert jobs == []


def test_add_repository_into_group_sets_group_owner(group_env):
    app, ids, jobs = group_env
    bob = make_client(app, ids['bob'])
    response = post(bob, '/repositories/add', {
        'github_url': 'https://github.com/g/new-group-repo.git',
        'group_id': ids['alpha'],
    })
    assert response.status_code == 302
    assert jobs == []
    with app.app_context():
        repo = Repo.query.filter_by(
            github_url='https://github.com/g/new-group-repo.git').one()
        assert repo.group_id == ids['alpha']
        assert repo.owner_id == ids['alice']
        assert repo.config is not None


def test_no_unscoped_group_queries_live_in_routes():
    from pathlib import Path

    source = Path(__file__).resolve().parents[1] / 'dashboard' / 'routes.py'
    text = source.read_text(encoding='utf-8')
    for model in ('Group.query', 'GroupMember.query', 'GroupInvitation.query'):
        assert model not in text
