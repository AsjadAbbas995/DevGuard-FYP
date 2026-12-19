"""Patch 17: one named regression test for each required mutation check.

These tests are intentionally narrow so each named mutation can be run against
a single node id. They are additional to the broader coverage in the other
test_groups_* modules.
"""
from datetime import datetime

from shared.models import (
    Group, GroupInvitation, GroupMember, Repo, db,
)
from tests.groups_support import (
    ALPHA_FINDING_MARKER, ALPHA_SCAN_PREFIX, BETA_FINDING_MARKER,
    BETA_SCAN_PREFIX, add_group, add_invitation, add_member, get_user,
    group_env, make_client, post,
)

FIXED_RESULT = (
    'If that user exists and can be invited, an invitation was sent.'
)


def test_group_repos_are_hidden_from_non_members(group_env):
    app, ids, _jobs = group_env
    dave = make_client(app, ids['dave'])
    assert dave.get(f'/groups/{ids["alpha"]}').status_code == 404
    for path in ('/repositories', '/scans', '/findings', '/dashboard',
                 '/posture', '/reports'):
        html = dave.get(path).get_data(as_text=True)
        assert ALPHA_SCAN_PREFIX not in html
        assert ALPHA_FINDING_MARKER not in html
        assert BETA_SCAN_PREFIX not in html
        assert BETA_FINDING_MARKER not in html


def test_read_member_cannot_scan_now(group_env):
    app, ids, _jobs = group_env
    carol = make_client(app, ids['carol'])
    response = post(carol, f'/repositories/{ids["alpha_repo"]}/scan')
    assert response.status_code == 403


def test_read_member_cannot_save_config(group_env):
    app, ids, _jobs = group_env
    carol = make_client(app, ids['carol'])
    response = post(carol, f'/repositories/{ids["alpha_repo"]}/config/save',
                    {'run_semgrep': 'on'})
    assert response.status_code == 403


def test_outsider_gets_404_not_403_on_group_urls(group_env):
    app, ids, _jobs = group_env
    dave = make_client(app, ids['dave'])
    assert dave.get(f'/groups/{ids["alpha"]}').status_code == 404
    assert post(dave, f'/groups/{ids["alpha"]}/rename',
                {'name': 'new-name'}).status_code == 404
    assert post(dave, f'/groups/{ids["alpha"]}/invite',
                {'username': 'x'}).status_code == 404
    assert post(dave, f'/groups/{ids["alpha"]}/delete',
                {'confirm': 'DELETE'}).status_code == 404


def test_removed_member_loses_group_repo_access(group_env):
    app, ids, _jobs = group_env
    erin = make_client(app, ids['erin'])
    carol = make_client(app, ids['carol'])
    assert post(erin,
                f'/groups/{ids["alpha"]}/members/{ids["carol"]}/remove',
                {}).status_code == 302
    assert carol.get(
        f'/repositories/{ids["alpha_repo"]}/config').status_code == 404
    assert carol.get(f'/groups/{ids["alpha"]}').status_code == 404


def test_invitation_is_not_answerable_by_another_user(group_env):
    app, ids, _jobs = group_env
    with app.app_context():
        invitation = add_invitation(ids['alpha'], ids['dave'], ids['alice'])
        invitation_id = invitation.id
        db.session.commit()
    carol = make_client(app, ids['carol'])
    assert post(carol, f'/invitations/{invitation_id}/accept',
                {}).status_code == 404
    with app.app_context():
        assert db.session.get(
            GroupInvitation, invitation_id).status == 'pending'
        assert GroupMember.query.filter_by(user_id=ids['dave']).count() == 0


def test_double_accept_creates_only_one_membership(group_env):
    app, ids, _jobs = group_env
    with app.app_context():
        invitation = add_invitation(ids['alpha'], ids['dave'], ids['alice'])
        invitation_id = invitation.id
        db.session.commit()
    dave = make_client(app, ids['dave'])
    post(dave, f'/invitations/{invitation_id}/accept', {})
    post(dave, f'/invitations/{invitation_id}/accept', {})
    with app.app_context():
        assert GroupMember.query.filter_by(
            group_id=ids['alpha'], user_id=ids['dave']).count() == 1


def test_invite_endpoint_does_not_reveal_whether_user_exists(group_env):
    app, ids, _jobs = group_env
    alice = make_client(app, ids['alice'])
    messages = []
    for username in ('dave_g', 'no_such_user_g'):
        response = post(alice, f'/groups/{ids["alpha"]}/invite',
                        {'username': username, 'role': 'read'})
        assert response.status_code == 302
        with alice.session_transaction() as sess:
            messages.append(dict(sess.get('_flashes', [])))
    assert messages[0] == messages[1] == {'info': FIXED_RESULT}


def test_owner_cannot_be_removed(group_env):
    app, ids, _jobs = group_env
    alice = make_client(app, ids['alice'])
    response = post(alice,
                    f'/groups/{ids["alpha"]}/members/{ids["alice"]}/remove')
    assert response.status_code == 403
    with app.app_context():
        member = GroupMember.query.filter_by(
            group_id=ids['alpha'], user_id=ids['alice']).one()
        assert member.is_owner is True


def test_manager_cannot_promote_to_manager(group_env):
    app, ids, _jobs = group_env
    with app.app_context():
        add_member(ids['alpha'], ids['dave'], 'read')
        db.session.commit()
    erin = make_client(app, ids['erin'])
    response = post(erin, f'/groups/{ids["alpha"]}/members/{ids["dave"]}/role',
                    {'role': 'manager'})
    assert response.status_code == 403
    with app.app_context():
        member = GroupMember.query.filter_by(
            group_id=ids['alpha'], user_id=ids['dave']).one()
        assert member.role == 'read'


def test_group_delete_clears_group_id_on_repos(group_env):
    app, ids, _jobs = group_env
    alice = make_client(app, ids['alice'])
    assert post(alice, f'/groups/{ids["alpha"]}/delete',
                {'confirm': 'DELETE'}).status_code == 302
    with app.app_context():
        assert db.session.get(Group, ids['alpha']) is None
        assert db.session.get(Repo, ids['alpha_repo']).group_id is None


def test_admin_group_write_returns_403(group_env):
    app, ids, _jobs = group_env
    admin = make_client(app, ids['admin'])
    assert admin.get(f'/groups/{ids["alpha"]}').status_code == 200
    assert post(admin, f'/groups/{ids["alpha"]}/rename',
                {'name': 'new-name'}).status_code == 403


def test_visible_repo_ids_includes_group_membership_for_scans_and_findings(
        group_env):
    app, ids, _jobs = group_env
    carol = make_client(app, ids['carol'])
    scans = carol.get('/scans').get_data(as_text=True)
    findings = carol.get('/findings').get_data(as_text=True)
    assert ALPHA_SCAN_PREFIX in scans
    assert ALPHA_FINDING_MARKER in findings
    assert BETA_SCAN_PREFIX not in scans
    assert BETA_FINDING_MARKER not in findings


def test_add_to_group_requires_write_membership(group_env):
    app, ids, _jobs = group_env
    carol = make_client(app, ids['carol'])
    url = 'https://github.com/g/read-member-group-repo.git'
    response = post(carol, '/repositories/add', {
        'github_url': url, 'group_id': ids['alpha']})
    assert response.status_code == 403
    with app.app_context():
        assert Repo.query.filter_by(github_url=url).count() == 0


def test_delete_without_confirm_delete_is_noop(group_env):
    app, ids, _jobs = group_env
    alice = make_client(app, ids['alice'])
    assert post(alice, f'/groups/{ids["alpha"]}/delete',
                {}).status_code == 302
    with app.app_context():
        assert db.session.get(Group, ids['alpha']) is not None


def test_groups_page_lists_only_members_groups(group_env):
    app, ids, _jobs = group_env
    carol = make_client(app, ids['carol'])
    html = carol.get('/groups').get_data(as_text=True)
    assert 'alpha-team' in html
    assert 'beta-team' not in html


def test_pending_invitation_cap_is_enforced(group_env):
    app, ids, _jobs = group_env
    with app.app_context():
        for index in range(5):
            group = add_group(f'cap-group-{index}', ids['alice'])
            add_invitation(group.id, ids['dave'], ids['alice'])
        db.session.commit()
    alice = make_client(app, ids['alice'])
    post(alice, f'/groups/{ids["alpha"]}/invite',
         {'username': 'dave_g', 'role': 'read'})
    with app.app_context():
        assert GroupInvitation.query.filter_by(
            invited_user_id=ids['dave']).count() == 5


def test_group_filter_ignores_foreign_group_id(group_env):
    app, ids, _jobs = group_env
    carol = make_client(app, ids['carol'])
    html = carol.get('/scans', query_string={
        'group': ids['beta']}).get_data(as_text=True)
    assert ALPHA_SCAN_PREFIX in html
    assert BETA_SCAN_PREFIX not in html
