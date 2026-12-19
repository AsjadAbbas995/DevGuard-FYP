"""Patch 17: invitations, rate limits and one-shot responses."""
from datetime import datetime

from shared.models import GroupInvitation, GroupMember, db
from tests.groups_support import (
    add_group, add_invitation, add_user, get_user, group_env, make_client, post,
)

FIXED_RESULT = (
    'If that user exists and can be invited, an invitation was sent.'
)


def _flashes(client):
    with client.session_transaction() as sess:
        return [message for _category, message in sess.get('_flashes', [])]


def _pending_count(app, group_id=None, invited_id=None):
    with app.app_context():
        query = GroupInvitation.query.filter_by(status='pending')
        if group_id is not None:
            query = query.filter_by(group_id=group_id)
        if invited_id is not None:
            query = query.filter_by(invited_user_id=invited_id)
        return query.count()


def test_invite_outcome_is_identical_for_existing_and_unknown_users(group_env):
    app, ids, _jobs = group_env
    alice = make_client(app, ids['alice'])

    for username in ('dave_g', 'nobody_here', '', 'carol_g'):
        response = post(alice, f'/groups/{ids["alpha"]}/invite',
                        {'username': username, 'role': 'read'})
        assert response.status_code == 302
        assert FIXED_RESULT in _flashes(alice)
        body = alice.get(f'/groups/{ids["alpha"]}').get_data(as_text=True)
        assert FIXED_RESULT in body

    with app.app_context():
        rows = GroupInvitation.query.filter_by(
            group_id=ids['alpha'], invited_user_id=ids['dave']).all()
        assert len(rows) == 1
        assert GroupInvitation.query.filter_by(
            invited_user_id=ids['carol']).count() == 0


def test_only_invited_user_can_accept_or_decline(group_env):
    app, ids, _jobs = group_env
    with app.app_context():
        invitation = add_invitation(ids['alpha'], ids['dave'], ids['alice'])
        invitation_id = invitation.id
        db.session.commit()

    carol = make_client(app, ids['carol'])
    earn = make_client(app, ids['erin'])
    dave = make_client(app, ids['dave'])

    for client in (carol, earn):
        assert post(client, f'/invitations/{invitation_id}/accept',
                    {}).status_code == 404
        assert post(client, f'/invitations/{invitation_id}/decline',
                    {}).status_code == 404

    assert _pending_count(app, invited_id=ids['dave']) == 1
    assert post(dave, f'/invitations/{invitation_id}/accept',
                {}).status_code == 302
    with app.app_context():
        invitation = db.session.get(GroupInvitation, invitation_id)
        assert invitation.status == 'accepted'
        assert invitation.pending_flag is None
        assert GroupMember.query.filter_by(
            group_id=ids['alpha'], user_id=ids['dave']).count() == 1


def test_double_accept_never_creates_two_memberships(group_env):
    app, ids, _jobs = group_env
    with app.app_context():
        invitation = add_invitation(ids['alpha'], ids['dave'], ids['alice'])
        invitation_id = invitation.id
        db.session.commit()

    dave = make_client(app, ids['dave'])
    for _ in range(3):
        assert post(dave, f'/invitations/{invitation_id}/accept',
                    {}).status_code == 302

    with app.app_context():
        assert GroupMember.query.filter_by(
            group_id=ids['alpha'], user_id=ids['dave']).count() == 1
        assert GroupInvitation.query.filter_by(
            invited_user_id=ids['dave']).count() == 1


def test_cancelled_and_declined_invitations_cannot_be_accepted(group_env):
    app, ids, _jobs = group_env
    with app.app_context():
        cancelled = add_invitation(ids['alpha'], ids['dave'], ids['alice'],
                                   status='cancelled')
        declined = add_invitation(ids['beta'], ids['dave'], ids['bob'],
                                  status='declined')
        ids['cancelled'] = cancelled.id
        ids['declined'] = declined.id
        db.session.commit()

    dave = make_client(app, ids['dave'])
    assert post(dave, f'/invitations/{ids["cancelled"]}/accept',
                {}).status_code == 302
    assert post(dave, f'/invitations/{ids["declined"]}/accept',
                {}).status_code == 302

    with app.app_context():
        assert GroupMember.query.filter_by(user_id=ids['dave']).count() == 0
        assert db.session.get(
            GroupInvitation, ids['cancelled']).status == 'cancelled'
        assert db.session.get(
            GroupInvitation, ids['declined']).status == 'declined'
        assert _pending_count(app, invited_id=ids['dave']) == 0


def test_invitations_page_and_badge_show_only_own_pending_invites(group_env):
    app, ids, _jobs = group_env
    with app.app_context():
        dave_invite = add_invitation(ids['alpha'], ids['dave'], ids['alice'])
        add_invitation(ids['beta'], ids['carol'], ids['bob'])
        ids['dave_invite'] = dave_invite.id
        db.session.commit()

    dave = make_client(app, ids['dave'])
    carol = make_client(app, ids['carol'])

    dave_html = dave.get('/invitations').get_data(as_text=True)
    assert 'alpha-team' in dave_html
    assert 'beta-team' not in dave_html
    assert 'nav-badge">1<' in dave_html

    carol_html = carol.get('/invitations').get_data(as_text=True)
    assert 'beta-team' in carol_html
    assert 'alpha-team' not in carol_html

    assert post(dave,
                f'/invitations/{ids["dave_invite"]}/decline',
                {}).status_code == 302
    assert 'nav-badge' not in dave.get('/invitations').get_data(as_text=True)


def test_group_hour_invitation_cap_is_enforced(group_env):
    app, ids, _jobs = group_env
    now = datetime.utcnow()
    with app.app_context():
        for index in range(20):
            target = add_user(f'cap_user_{index}')
            add_invitation(ids['alpha'], target.id, ids['alice'],
                           created_at=now)
        extra = add_user('extra_user')
        db.session.commit()
        before = GroupInvitation.query.filter_by(group_id=ids['alpha']).count()
        extra_id = extra.id

    alice = make_client(app, ids['alice'])
    response = post(alice, f'/groups/{ids["alpha"]}/invite',
                    {'username': 'extra_user', 'role': 'read'})
    assert response.status_code == 302
    assert FIXED_RESULT in _flashes(alice)
    with app.app_context():
        assert GroupInvitation.query.filter_by(
            group_id=ids['alpha']).count() == before
        assert GroupInvitation.query.filter_by(
            invited_user_id=extra_id).count() == 0


def test_pending_per_target_user_cap_is_enforced(group_env):
    app, ids, _jobs = group_env
    with app.app_context():
        for index in range(5):
            group = add_group(f'pending-cap-{index}', ids['alice'])
            add_invitation(group.id, ids['dave'], ids['alice'])
        db.session.commit()
        before = GroupInvitation.query.filter_by(
            invited_user_id=ids['dave']).count()

    alice = make_client(app, ids['alice'])
    response = post(alice, f'/groups/{ids["alpha"]}/invite',
                    {'username': 'dave_g', 'role': 'read'})
    assert response.status_code == 302
    assert FIXED_RESULT in _flashes(alice)
    with app.app_context():
        assert GroupInvitation.query.filter_by(
            invited_user_id=ids['dave']).count() == before


def test_manager_cannot_invite_manager_but_owner_can(group_env):
    app, ids, _jobs = group_env
    erin = make_client(app, ids['erin'])
    alice = make_client(app, ids['alice'])

    post(erin, f'/groups/{ids["alpha"]}/invite',
         {'username': 'dave_g', 'role': 'manager'})
    with app.app_context():
        assert GroupInvitation.query.filter_by(
            group_id=ids['alpha'], invited_user_id=ids['dave']).count() == 0

    post(alice, f'/groups/{ids["alpha"]}/invite',
         {'username': 'dave_g', 'role': 'manager'})
    with app.app_context():
        invitation = GroupInvitation.query.filter_by(
            group_id=ids['alpha'], invited_user_id=ids['dave']).one()
        assert invitation.role == 'manage'

    dave = make_client(app, ids['dave'])
    assert post(dave, f'/invitations/{invitation.id}/accept',
                {}).status_code == 302
    with app.app_context():
        member = GroupMember.query.filter_by(
            group_id=ids['alpha'], user_id=ids['dave']).one()
        assert member.role == 'manage'
