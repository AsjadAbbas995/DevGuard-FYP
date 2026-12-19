"""Patch 17: group roles, removal, leaving and deletion."""
from shared.models import (
    Finding, Group, GroupInvitation, GroupMember, PostureScore, Repo, Scan, db,
)
from tests.groups_support import (
    add_invitation, add_member, get_user, group_env, make_client, post,
)


def test_owner_is_always_manager_and_cannot_be_removed_or_demoted(group_env):
    app, ids, _jobs = group_env
    alice = make_client(app, ids['alice'])

    assert post(alice, f'/groups/{ids["alpha"]}/members/{ids["alice"]}/role',
                {'role': 'read'}).status_code == 403
    assert post(alice, f'/groups/{ids["alpha"]}/members/{ids["alice"]}/remove',
                {}).status_code == 403
    assert post(alice, f'/groups/{ids["alpha"]}/leave', {}).status_code == 302

    with app.app_context():
        owner = GroupMember.query.filter_by(
            group_id=ids['alpha'], user_id=ids['alice']).one()
        assert owner.role == 'manage'
        assert owner.is_owner is True
        assert GroupMember.query.filter_by(
            group_id=ids['alpha'], user_id=ids['alice']).count() == 1


def test_manager_changes_lower_roles_but_only_owner_touches_managers(group_env):
    app, ids, _jobs = group_env
    erin = make_client(app, ids['erin'])
    alice = make_client(app, ids['alice'])

    with app.app_context():
        add_member(ids['alpha'], ids['dave'], 'read')
        db.session.commit()

    assert post(erin, f'/groups/{ids["alpha"]}/members/{ids["carol"]}/role',
                {'role': 'write'}).status_code == 302
    with app.app_context():
        carol = GroupMember.query.filter_by(
            group_id=ids['alpha'], user_id=ids['carol']).one()
        assert carol.role == 'write'

    assert post(erin, f'/groups/{ids["alpha"]}/members/{ids["dave"]}/role',
                {'role': 'manager'}).status_code == 403
    assert post(erin, f'/groups/{ids["alpha"]}/members/{ids["erin"]}/role',
                {'role': 'read'}).status_code == 403

    assert post(alice, f'/groups/{ids["alpha"]}/members/{ids["dave"]}/role',
                {'role': 'manager'}).status_code == 302
    assert post(alice, f'/groups/{ids["alpha"]}/members/{ids["erin"]}/role',
                {'role': 'write'}).status_code == 302
    with app.app_context():
        roles = {row.user_id: row.role for row in GroupMember.query.filter_by(
            group_id=ids['alpha']).all()}
        assert roles[ids['dave']] == 'manage'
        assert roles[ids['erin']] == 'write'


def test_only_owner_deletes_with_exact_confirmation(group_env):
    app, ids, _jobs = group_env
    erin = make_client(app, ids['erin'])
    alice = make_client(app, ids['alice'])

    assert post(erin, f'/groups/{ids["alpha"]}/delete',
                {'confirm': 'DELETE'}).status_code == 403
    assert post(alice, f'/groups/{ids["alpha"]}/delete',
                {'confirm': 'delete'}).status_code == 302
    with app.app_context():
        assert db.session.get(Group, ids['alpha']) is not None

    with app.app_context():
        before = {
            'scans': Scan.query.count(),
            'findings': Finding.query.count(),
            'posture': PostureScore.query.count(),
        }
        add_invitation(ids['alpha'], ids['dave'], ids['alice'])
        db.session.commit()

    assert post(alice, f'/groups/{ids["alpha"]}/delete',
                {'confirm': 'DELETE'}).status_code == 302

    with app.app_context():
        assert db.session.get(Group, ids['alpha']) is None
        assert GroupMember.query.filter_by(
            group_id=ids['alpha']).count() == 0
        assert GroupInvitation.query.filter_by(
            group_id=ids['alpha']).count() == 0
        group_repo = db.session.get(Repo, ids['alpha_repo'])
        assert group_repo.group_id is None
        assert group_repo.owner_id == ids['alice']
        assert {
            'scans': Scan.query.count(),
            'findings': Finding.query.count(),
            'posture': PostureScore.query.count(),
        } == before


def test_member_can_leave_and_loses_access_immediately(group_env):
    app, ids, _jobs = group_env
    carol = make_client(app, ids['carol'])

    assert carol.get(f'/groups/{ids["alpha"]}').status_code == 200
    assert post(carol, f'/groups/{ids["alpha"]}/leave', {}).status_code == 302
    assert carol.get(f'/groups/{ids["alpha"]}').status_code == 404
    assert carol.get(
        f'/repositories/{ids["alpha_repo"]}/config').status_code == 404

    scans_html = carol.get('/scans').get_data(as_text=True)
    assert 'ALPHA_GROUP_SCAN' not in scans_html

    with app.app_context():
        assert GroupMember.query.filter_by(
            group_id=ids['alpha'], user_id=ids['carol']).count() == 0


def test_manager_removes_member_and_access_disappears_on_next_request(group_env):
    app, ids, _jobs = group_env
    erin = make_client(app, ids['erin'])
    carol = make_client(app, ids['carol'])

    assert carol.get(f'/repositories/{ids["alpha_repo"]}/config').status_code == 200
    assert post(erin, f'/groups/{ids["alpha"]}/members/{ids["carol"]}/remove',
                {}).status_code == 302
    assert carol.get(f'/repositories/{ids["alpha_repo"]}/config').status_code == 404
    assert carol.get(f'/groups/{ids["alpha"]}').status_code == 404

    with app.app_context():
        assert GroupMember.query.filter_by(
            group_id=ids['alpha'], user_id=ids['carol']).count() == 0


def test_owner_and_manager_can_rename_group_with_normalised_name(group_env):
    app, ids, _jobs = group_env
    alice = make_client(app, ids['alice'])
    erin = make_client(app, ids['erin'])
    carol = make_client(app, ids['carol'])

    assert post(alice, f'/groups/{ids["alpha"]}/rename',
                {'name': '  Renamed Alpha  '}).status_code == 302
    with app.app_context():
        group = db.session.get(Group, ids['alpha'])
        assert group.name == 'Renamed Alpha'
        assert group.name_key == 'renamed alpha'

    assert post(erin, f'/groups/{ids["alpha"]}/rename',
                {'name': 'Second Name'}).status_code == 302
    with app.app_context():
        assert db.session.get(Group, ids['alpha']).name == 'Second Name'

    assert post(carol, f'/groups/{ids["alpha"]}/rename',
                {'name': 'Denied Name'}).status_code == 403
    with app.app_context():
        assert db.session.get(Group, ids['alpha']).name == 'Second Name'


def test_invitation_cancel_is_manager_only_and_removes_pending_row(group_env):
    app, ids, _jobs = group_env
    with app.app_context():
        invitation = add_invitation(ids['alpha'], ids['dave'], ids['alice'])
        invitation_id = invitation.id
        db.session.commit()

    carol = make_client(app, ids['carol'])
    erin = make_client(app, ids['erin'])
    dave = make_client(app, ids['dave'])

    assert post(carol,
                f'/groups/{ids["alpha"]}/invitations/{invitation_id}/cancel',
                {}).status_code == 403
    assert dave.get('/invitations').get_data(as_text=True).count(
        'alpha-team') == 1

    assert post(erin,
                f'/groups/{ids["alpha"]}/invitations/{invitation_id}/cancel',
                {}).status_code == 302
    assert dave.get('/invitations').get_data(as_text=True).count(
        'alpha-team') == 0
    with app.app_context():
        invitation = db.session.get(GroupInvitation, invitation_id)
        assert invitation.status == 'cancelled'
        assert invitation.pending_flag is None
        assert invitation.responded_at is not None
