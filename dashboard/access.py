"""Patch 15/17: the single authorization / data-scoping layer.

Every user-facing query in the dashboard MUST be passed through one of the
scope_* helpers before it is executed.  Scoping is expressed in SQL (a filter
on Repo.id / Scan.repo_id / PostureScore.repo_id / Group.id), never as a
Python check after rows have been loaded.  A resource the caller cannot read
is therefore indistinguishable from a resource that does not exist (404).

Access levels, ordered: None < 'read' < 'write' < 'manage'.

  * the owner of a repository gets 'manage';
  * members of a group repository get their highest group role:
    read -> 'read', write -> 'write', manager or owner -> 'manage';
  * an administrator gets 'read' on a repository or group owned by somebody
    else;
  * everybody else gets None (no access at all).

A repository's final level is the highest matching level above.  Patch 15's
API is unchanged: administrators may still read foreign repositories but may
not write to them.  All Patch 17 group decisions (membership, invitations and
repo assignment) are made here so routes contain no authorization logic.
"""
import re
from datetime import datetime, timedelta

import sqlalchemy as sa
from flask import abort
from sqlalchemy import false, func, or_, select

from shared.finding_queries import canonical_findings

LEVEL_ORDER = {None: 0, 'read': 1, 'write': 2, 'manage': 3}

READ = 'read'
WRITE = 'write'
MANAGE = 'manage'

# Patch 17 group roles use exactly the same ordered values.
GROUP_ROLES = frozenset({READ, WRITE, MANAGE})
# Forms display "manager"; the ordered access level is "manage". Both spellings
# are accepted by the access layer, which normalises them to the level value.
GROUP_ROLE_ALIASES = {'manager': MANAGE}
_ROLE_LEVEL = {READ: READ, WRITE: WRITE, MANAGE: MANAGE}

GROUP_NAME_RE = re.compile(r'[A-Za-z0-9 _.\-]{3,40}\Z')
INVITATION_STATUSES = frozenset({
    'pending', 'accepted', 'declined', 'cancelled',
})
PENDING_FLAG = '1'
INVITE_WINDOW = timedelta(hours=1)
MAX_INVITES_PER_GROUP_PER_HOUR = 20
MAX_PENDING_PER_USER = 5

FIXED_INVITE_RESULT = (
    'If that user exists and can be invited, an invitation was sent.'
)


class _FixedFailure:
    """A falsy, identity-comparable result for a known, fixed failure."""

    def __bool__(self):
        return False

    def __repr__(self):
        return '<fixed repository assignment failure>'


# Patch 17a: explicit, non-exception failures for repo assignment paths.
REPO_ASSIGN_DUPLICATE = _FixedFailure()
REPO_ASSIGN_CONFIRM = _FixedFailure()
REPO_MOVE_CONFIRM = 'MOVE'


def _owner_repo_url_conflict(owner_id, github_url, exclude_id=None):
    """True when another repo already pairs this owner with this URL.

    The unique index covers owner + URL on both SQLite and PostgreSQL. This
    pre-check lets the UI return a fixed failure before any column is changed;
    the IntegrityError handlers remain as the concurrency-safe backstop.
    """
    from shared.models import Repo, db

    query = db.session.query(Repo.id).filter(Repo.github_url == github_url)
    if owner_id is None:
        query = query.filter(Repo.owner_id.is_(None))
    else:
        query = query.filter(Repo.owner_id == owner_id)
    if exclude_id is not None:
        query = query.filter(Repo.id != exclude_id)
    return query.first() is not None


def _current_user(user=None):
    """Explicit user (tests / CLI) wins; otherwise use Flask-Login."""
    if user is not None:
        return user
    from flask_login import current_user
    return current_user


def is_admin(user=None):
    user = _current_user(user)
    return bool(getattr(user, 'is_authenticated', False)
                and getattr(user, 'is_admin', False))


def has_level(current, required):
    """True when `current` satisfies `required`."""
    return LEVEL_ORDER[current] >= LEVEL_ORDER[required]


def _id_of(value):
    """Accept either a model instance or a raw id in the *_or_404 helpers."""
    return getattr(value, 'id', value)


def _best(levels):
    """Highest of several access levels (None is the empty-set level)."""
    return max(levels, key=lambda level: LEVEL_ORDER[level]) if levels else None


def _group_role(value):
    """Normalise a submitted role; unknown values become None."""
    if value in GROUP_ROLES:
        return value
    return GROUP_ROLE_ALIASES.get(value)


def access_level(repo, user=None):
    """Returns None / 'read' / 'write' / 'manage' for one repository."""
    from shared.models import GroupMember, db

    user = _current_user(user)
    if repo is None or not getattr(user, 'is_authenticated', False):
        return None

    levels = []
    if repo.owner_id is not None and repo.owner_id == user.id:
        levels.append(MANAGE)
    elif getattr(user, 'is_admin', False):
        levels.append(READ)

    group_id = getattr(repo, 'group_id', None)
    if group_id is not None:
        row = (db.session.query(GroupMember.role)
               .filter(GroupMember.group_id == group_id,
                       GroupMember.user_id == user.id)
               .first())
        if row is not None and row[0] in _ROLE_LEVEL:
            levels.append(_ROLE_LEVEL[row[0]])
    return _best(levels)


def visible_repo_ids(user=None):
    """One SQL SELECT whose rows are the repository ids the user may read.

    The branches are combined in SQL with UNION; there is no per-repository
    Python query.  A user sees personal repos they own plus every repo of a
    group in which they hold any role; an administrator sees all repos.
    """
    from shared.models import GroupMember, Repo, db

    user = _current_user(user)
    if not getattr(user, 'is_authenticated', False):
        return set()
    if getattr(user, 'is_admin', False):
        statement = select(Repo.id)
    else:
        owned = select(Repo.id).where(Repo.owner_id == user.id)
        grouped = (
            select(Repo.id)
            .join(GroupMember, GroupMember.group_id == Repo.group_id)
            .where(GroupMember.user_id == user.id)
        )
        statement = owned.union(grouped)
    return set(db.session.execute(statement).scalars().all())


def _ids_clause(query, column, ids):
    if not ids:
        return query.filter(false())
    return query.filter(column.in_(ids))


def _visible_clause(query, column, user):
    return _ids_clause(query, column, visible_repo_ids(user))


def scope_repos(query, user=None):
    """SQL-scope a query whose primary entity is Repo."""
    from shared.models import Repo
    return _visible_clause(query, Repo.id, user)


def scope_scans(query, user=None):
    """SQL-scope a query whose primary entity is Scan (no extra join)."""
    from shared.models import Scan
    return _visible_clause(query, Scan.repo_id, user)


def scope_findings(query, user=None, include_duplicates=False):
    """SQL-scope a query whose primary entity is Finding.

    Uses a subquery on Scan.id so it composes with the existing
    contains_eager(Finding.scan) join without adding a second join. Patch 21
    also suppresses duplicate rows through the shared canonical-findings
    helper; both rules are identical for members and administrators. Pass
    ``include_duplicates=True`` only for the explicit, validated audit view.
    """
    from shared.models import Finding, Scan, db

    ids = visible_repo_ids(user)
    if not ids:
        return query.filter(false())
    allowed = db.session.query(Scan.id).filter(Scan.repo_id.in_(ids))
    # Patch 21: access scoping and duplicate suppression are separate rules.
    # A user never sees another user's findings, and no user sees a duplicate
    # unless a validated query parameter explicitly asks for the audit view.
    scoped = query.filter(Finding.scan_id.in_(allowed))
    if include_duplicates:
        return scoped
    return canonical_findings(scoped)


def scope_posture(query, user=None):
    """SQL-scope a query whose primary entity is PostureScore."""
    from shared.models import PostureScore
    return _visible_clause(query, PostureScore.repo_id, user)


def repo_or_404(repo_id, required=READ, user=None):
    """Load a repository through the scoped query or abort with 404.

    Write attempts on a readable foreign repository abort with 403.
    """
    from shared.models import Repo

    user = _current_user(user)
    repo_id = _id_of(repo_id)
    repo = scope_repos(Repo.query, user=user).filter(
        Repo.id == repo_id).first()
    if repo is None:
        abort(404)
    level = access_level(repo, user)
    if not has_level(level, required):
        abort(403 if level is not None else 404)
    return repo


def scan_or_404(scan_id, required=READ, user=None):
    """Load a scan through the scoped query or abort with 404."""
    from shared.models import Repo, Scan, db

    user = _current_user(user)
    scan_id = _id_of(scan_id)
    scan = scope_scans(Scan.query, user=user).filter(
        Scan.id == scan_id).first()
    if scan is None:
        abort(404)
    repo = db.session.get(Repo, scan.repo_id)
    level = access_level(repo, user)
    if not has_level(level, required):
        abort(403 if level is not None else 404)
    return scan


# ─────────────────────────────────────────────────────────────────────
# Patch 17: groups, invitations and group-owned repositories.
# ─────────────────────────────────────────────────────────────────────

def normalise_group_name(raw):
    """Return a trimmed 3-40 character group name, or None.

    Only ASCII letters, digits, spaces, '_', '.' and '-' are accepted.
    """
    if not isinstance(raw, str):
        return None
    name = raw.strip()
    if not GROUP_NAME_RE.fullmatch(name):
        return None
    if not any(character.isalnum() for character in name):
        return None
    return name


def group_access_level(group, user=None):
    """Return the caller's group level: None / read / write / manage."""
    from shared.models import GroupMember

    user = _current_user(user)
    if group is None or not getattr(user, 'is_authenticated', False):
        return None
    if group.owner_id == user.id:
        return MANAGE
    row = (GroupMember.query
           .filter(GroupMember.group_id == group.id,
                   GroupMember.user_id == user.id)
           .first())
    if row is not None and row.role in _ROLE_LEVEL:
        return _ROLE_LEVEL[row.role]
    if getattr(user, 'is_admin', False):
        return READ
    return None


def is_group_owner(group, user=None):
    user = _current_user(user)
    return (group is not None
            and getattr(user, 'is_authenticated', False)
            and group.owner_id == user.id)


def visible_group_ids(user=None):
    """One SQL SELECT of groups the user may read."""
    from shared.models import Group, GroupMember, db

    user = _current_user(user)
    if not getattr(user, 'is_authenticated', False):
        return set()
    if getattr(user, 'is_admin', False):
        statement = select(Group.id)
    else:
        owned = select(Group.id).where(Group.owner_id == user.id)
        member = (
            select(Group.id)
            .join(GroupMember, GroupMember.group_id == Group.id)
            .where(GroupMember.user_id == user.id)
        )
        statement = owned.union(member)
    return set(db.session.execute(statement).scalars().all())


def scope_groups(query, user=None):
    """SQL-scope a query whose primary entity is Group."""
    from shared.models import Group
    return _ids_clause(query, Group.id, visible_group_ids(user))


def group_or_404(group_id, required=READ, user=None):
    """Load a group through the scoped query; 404 unseen, 403 read-only."""
    from shared.models import Group

    user = _current_user(user)
    group_id = _id_of(group_id)
    group = scope_groups(Group.query, user=user).filter(
        Group.id == group_id).first()
    if group is None:
        abort(404)
    level = group_access_level(group, user)
    if not has_level(level, required):
        abort(403 if level is not None else 404)
    return group


def group_role_map(user=None):
    """One query mapping visible group ids to the caller's group level."""
    from shared.models import Group, GroupMember, db

    user = _current_user(user)
    if not getattr(user, 'is_authenticated', False):
        return {}
    rows = (db.session.query(Group.id, Group.owner_id, GroupMember.role)
            .outerjoin(GroupMember, sa.and_(
                GroupMember.group_id == Group.id,
                GroupMember.user_id == user.id))
            .filter(Group.id.in_(visible_group_ids(user)))
            .order_by(Group.name, Group.id).all())
    result = {}
    for group_id, owner_id, role in rows:
        if owner_id == user.id:
            level = MANAGE
        elif role in _ROLE_LEVEL:
            level = _ROLE_LEVEL[role]
        elif getattr(user, 'is_admin', False):
            level = READ
        else:
            continue
        result[group_id] = level
    return result


def groups_for_user(user=None, min_level=READ):
    """Groups the caller may read, or groups at/above `min_level`.

    One query joins the caller's membership role; no per-group query is
    needed to decide which groups appear in forms and lists.
    """
    from shared.models import Group, GroupMember, db

    user = _current_user(user)
    if not getattr(user, 'is_authenticated', False):
        return []
    rows = (db.session.query(Group, GroupMember.role)
            .outerjoin(GroupMember, sa.and_(
                GroupMember.group_id == Group.id,
                GroupMember.user_id == user.id))
            .filter(Group.id.in_(visible_group_ids(user)))
            .order_by(Group.name, Group.id).all())
    result = []
    for group, role in rows:
        if group.owner_id == user.id:
            level = MANAGE
        elif role in _ROLE_LEVEL:
            level = _ROLE_LEVEL[role]
        elif getattr(user, 'is_admin', False):
            level = READ
        else:
            continue
        if has_level(level, min_level):
            result.append(group)
    return result


def group_members(group, user=None):
    """Members of a readable group, joined to usernames in one query."""
    from shared.models import GroupMember, User, db

    group = group_or_404(group, required=READ, user=user)
    rows = (db.session.query(GroupMember, User.username)
            .join(User, GroupMember.user_id == User.id)
            .filter(GroupMember.group_id == group.id)
            .order_by(GroupMember.is_owner.desc(), GroupMember.role,
                      User.username).all())
    return rows


def pending_invitations_for_group(group, user=None):
    """Pending invitations of a readable group, with names in one query."""
    from shared.models import GroupInvitation, User, db

    group = group_or_404(group, required=READ, user=user)
    rows = (db.session.query(GroupInvitation, User.username)
            .join(User, GroupInvitation.invited_user_id == User.id)
            .filter(GroupInvitation.group_id == group.id,
                    GroupInvitation.status == 'pending')
            .order_by(GroupInvitation.created_at.desc(),
                      GroupInvitation.id.desc()).all())
    return rows


def group_repos(group, user=None):
    """Repositories assigned to a group the caller may read."""
    from shared.models import Repo

    group = group_or_404(group, required=READ, user=user)
    return Repo.query.filter_by(group_id=group.id).order_by(Repo.name).all()


def create_group(raw_name, user=None):
    """Create a group plus its immutable owner/member row, or return None."""
    from shared.models import Group, GroupMember, db

    user = _current_user(user)
    if not getattr(user, 'is_authenticated', False):
        abort(403)
    name = normalise_group_name(raw_name)
    if name is None:
        return None
    name_key = name.lower()
    duplicate = (db.session.query(Group.id)
                 .filter(Group.owner_id == user.id,
                         Group.name_key == name_key)
                 .first())
    if duplicate is not None:
        return None
    group = Group(owner_id=user.id, name=name, name_key=name_key)
    db.session.add(group)
    db.session.flush()
    db.session.add(GroupMember(
        group_id=group.id, user_id=user.id, role=MANAGE, is_owner=True))
    try:
        db.session.commit()
    except sa.exc.IntegrityError:
        db.session.rollback()
        return None
    return group


def rename_group(group, raw_name, user=None):
    """Rename a group (owner/manager only). Returns False for bad names."""
    from shared.models import Group, db

    group = group_or_404(group, required=MANAGE, user=user)
    name = normalise_group_name(raw_name)
    if name is None:
        return False
    name_key = name.lower()
    duplicate = (db.session.query(Group.id)
                 .filter(Group.owner_id == group.owner_id,
                         Group.name_key == name_key,
                         Group.id != group.id)
                 .first())
    if duplicate is not None:
        return False
    group.name = name
    group.name_key = name_key
    try:
        db.session.commit()
    except sa.exc.IntegrityError:
        db.session.rollback()
        return False
    return True


def pending_invitation_count(user=None):
    """Number of pending invitations addressed to the caller."""
    from shared.models import GroupInvitation, db

    user = _current_user(user)
    if not getattr(user, 'is_authenticated', False):
        return 0
    return (db.session.query(func.count(GroupInvitation.id))
            .filter(GroupInvitation.invited_user_id == user.id,
                    GroupInvitation.status == 'pending',
                    GroupInvitation.pending_flag.isnot(None))
            .scalar() or 0)


def list_invitations(user=None):
    """Pending invitations addressed to the caller, with groups eager-loaded."""
    from sqlalchemy.orm import contains_eager
    from shared.models import Group, GroupInvitation, db

    user = _current_user(user)
    if not getattr(user, 'is_authenticated', False):
        return []
    return (db.session.query(GroupInvitation)
            .join(GroupInvitation.group)
            .options(contains_eager(GroupInvitation.group))
            .filter(GroupInvitation.invited_user_id == user.id,
                    GroupInvitation.status == 'pending')
            .order_by(GroupInvitation.created_at.desc(),
                      GroupInvitation.id.desc())
            .all())


def invite_user(group, username, role=READ, user=None):
    """Invite a user by name, or return False without revealing why.

    Fixed limits: 20 invitations per group per hour and 5 pending
    invitations per target user. The caller must be a group manager.
    """
    from shared.models import (
        GroupInvitation, GroupMember, User, db,
    )

    group = group_or_404(group, required=MANAGE, user=user)
    user = _current_user(user)
    role = _group_role(role)
    if role is None:
        return False
    if role == MANAGE and not is_group_owner(group, user):
        return False
    if not isinstance(username, str):
        return False
    name = username.strip()
    if not name or len(name) > 80:
        return False

    target = (User.query
              .filter(func.lower(User.username) == name.lower())
              .first())
    if target is None or target.id == user.id:
        return False
    already = (GroupMember.query
               .filter(GroupMember.group_id == group.id,
                       GroupMember.user_id == target.id)
               .first())
    if already is not None:
        return False

    now = datetime.utcnow()
    hour_ago = now - INVITE_WINDOW
    sent = (db.session.query(func.count(GroupInvitation.id))
            .filter(GroupInvitation.group_id == group.id,
                    GroupInvitation.created_at >= hour_ago)
            .scalar() or 0)
    if sent >= MAX_INVITES_PER_GROUP_PER_HOUR:
        return False
    pending = (db.session.query(func.count(GroupInvitation.id))
               .filter(GroupInvitation.invited_user_id == target.id,
                       GroupInvitation.status == 'pending',
                       GroupInvitation.pending_flag.isnot(None))
               .scalar() or 0)
    if pending >= MAX_PENDING_PER_USER:
        return False
    existing_pending = (GroupInvitation.query
                        .filter(GroupInvitation.group_id == group.id,
                                GroupInvitation.invited_user_id == target.id,
                                GroupInvitation.pending_flag.isnot(None))
                        .first())
    if existing_pending is not None:
        return False

    db.session.add(GroupInvitation(
        group_id=group.id,
        invited_user_id=target.id,
        invited_by_user_id=user.id,
        status='pending',
        role=role,
        pending_flag=PENDING_FLAG,
        created_at=now,
    ))
    try:
        db.session.commit()
    except sa.exc.IntegrityError:
        db.session.rollback()
        return False
    return True


def invitation_or_404(invitation_id, action='respond', user=None):
    """Load an invitation that this caller is allowed to act on.

    `respond` is restricted to the invited user; `manage` additionally
    requires MANAGE on the invitation's group.
    """
    from shared.models import Group, GroupInvitation

    user = _current_user(user)
    value = _id_of(invitation_id)
    if action == 'respond':
        # The invitee filter is part of the SQL: another user cannot even
        # load the row by guessing its id.
        invitation = GroupInvitation.query.filter(
            GroupInvitation.id == value,
            GroupInvitation.invited_user_id == user.id).first()
    elif action == 'manage':
        invitation = (GroupInvitation.query
                      .join(Group, GroupInvitation.group_id == Group.id)
                      .filter(GroupInvitation.id == value,
                              Group.id.in_(visible_group_ids(user)))
                      .first())
        if invitation is not None:
            group_or_404(invitation.group_id, required=MANAGE, user=user)
    else:
        abort(404)
    if invitation is None:
        abort(404)
    return invitation


def respond_invitation(invitation, accept, user=None):
    """Accept or decline once. Repeated or stale answers are harmless."""
    from shared.models import GroupInvitation, GroupMember, db

    user = _current_user(user)
    invitation_or_404(invitation, action='respond', user=user)
    if invitation.status != 'pending':
        return False
    if accept:
        role = _group_role(invitation.role) or READ
        exists = (GroupMember.query
                  .filter(GroupMember.group_id == invitation.group_id,
                          GroupMember.user_id == user.id)
                  .first())
        if exists is None:
            db.session.add(GroupMember(
                group_id=invitation.group_id,
                user_id=user.id,
                role=role,
                is_owner=False,
            ))
        invitation.status = 'accepted'
    else:
        invitation.status = 'declined'
    invitation.pending_flag = None
    invitation.responded_at = datetime.utcnow()
    try:
        db.session.commit()
    except sa.exc.IntegrityError:
        db.session.rollback()
        return False
    return True


def cancel_group_invitation(group, invitation_id, user=None):
    """Cancel one of this group's invitations (group manager only)."""
    group_or_404(group, required=MANAGE, user=user)
    from shared.models import GroupInvitation, db

    invitation = (GroupInvitation.query
                  .filter(GroupInvitation.id == _id_of(invitation_id),
                          GroupInvitation.group_id == _id_of(group))
                  .first())
    if invitation is None:
        abort(404)
    return cancel_invitation(invitation, user=user)


def cancel_invitation(invitation, user=None):
    """Cancel a pending invitation (group manager only)."""
    from shared.models import db

    invitation = invitation_or_404(invitation, action='manage', user=user)
    if invitation.status != 'pending':
        return False
    invitation.status = 'cancelled'
    invitation.pending_flag = None
    invitation.responded_at = datetime.utcnow()
    db.session.commit()
    return True


def change_member_role(group, user_id, role, user=None):
    """Change a lower role; only the owner may promote/demote managers."""
    from shared.models import GroupMember, db

    group = group_or_404(group, required=MANAGE, user=user)
    user = _current_user(user)
    role = _group_role(role)
    if role is None:
        return False
    member = (GroupMember.query
              .filter(GroupMember.group_id == group.id,
                      GroupMember.user_id == user_id)
              .first())
    if member is None:
        return False
    if member.is_owner:
        abort(403)
    if (role == MANAGE or member.role == MANAGE) and not is_group_owner(
            group, user):
        abort(403)
    member.role = role
    db.session.commit()
    return True


def remove_member(group, user_id, user=None):
    """Remove a non-owner member (group manager only)."""
    from shared.models import GroupMember, db

    group = group_or_404(group, required=MANAGE, user=user)
    member = (GroupMember.query
              .filter(GroupMember.group_id == group.id,
                      GroupMember.user_id == user_id)
              .first())
    if member is None:
        return False
    if member.is_owner:
        abort(403)
    db.session.delete(member)
    db.session.commit()
    return True


def leave_group(group, user=None):
    """Let a non-owner member leave. The owner cannot abandon their group."""
    from shared.models import GroupMember, db

    group = group_or_404(group, required=READ, user=user)
    user = _current_user(user)
    member = (GroupMember.query
              .filter(GroupMember.group_id == group.id,
                      GroupMember.user_id == user.id)
              .first())
    if member is None:
        # A readable group (an admin's view, for example) is not a membership.
        abort(403)
    if member.is_owner:
        return False
    db.session.delete(member)
    db.session.commit()
    return True


def delete_group(group, confirm=None, user=None):
    """Delete a group only for its owner with confirm='DELETE'.

    Its repositories become personal repositories owned by the group owner;
    scans and findings are never touched.
    """
    from shared.models import (
        Group, GroupInvitation, GroupMember, Repo, db,
    )

    group = group_or_404(group, required=MANAGE, user=user)
    if not is_group_owner(group, user):
        abort(403)
    if confirm != 'DELETE':
        return False
    owner_id = group.owner_id
    grouped_urls = [row[0] for row in
                    db.session.query(Repo.github_url).filter(
                        Repo.group_id == group.id).all()]
    # All grouped repos become personal repos of the group owner. Reject a
    # collision with an existing personal repo, or between grouped repos,
    # before changing anything.
    if len(grouped_urls) != len(set(grouped_urls)):
        return REPO_ASSIGN_DUPLICATE
    if grouped_urls and (db.session.query(Repo.id)
                         .filter(Repo.owner_id == owner_id,
                                 Repo.group_id.is_(None),
                                 Repo.github_url.in_(grouped_urls))
                         .first() is not None):
        return REPO_ASSIGN_DUPLICATE
    try:
        db.session.query(Repo).filter(Repo.group_id == group.id).update(
            {Repo.group_id: None, Repo.owner_id: owner_id},
            synchronize_session=False)
        db.session.query(GroupInvitation).filter(
            GroupInvitation.group_id == group.id).delete(
                synchronize_session=False)
        db.session.query(GroupMember).filter(
            GroupMember.group_id == group.id).delete(
                synchronize_session=False)
        db.session.delete(group)
        db.session.commit()
    except sa.exc.IntegrityError:
        db.session.rollback()
        return REPO_ASSIGN_DUPLICATE
    return True


def group_for_repo_add(group_id, user=None):
    """Validate the target group for a newly-added personal repository."""
    if group_id in (None, '', 0, '0'):
        return None
    try:
        value = int(group_id)
    except (TypeError, ValueError):
        abort(404)
    return group_or_404(value, required=WRITE, user=user)


def set_repo_group(repo, group_id, user=None, confirm=None):
    """Assign or move an existing repo into a group.

    Patch 17a: both paths require MANAGE on the repo and WRITE on the target
    group, plus an explicit confirm='MOVE'. The target group's owner becomes
    the repo owner, so an existing repo with that owner and URL is rejected
    before any column is changed.
    """
    from shared.models import db

    user = _current_user(user)
    repo = repo_or_404(repo, required=MANAGE, user=user)
    if confirm != REPO_MOVE_CONFIRM:
        return REPO_ASSIGN_CONFIRM
    try:
        target_id = int(group_id)
    except (TypeError, ValueError):
        abort(404)
    group = group_or_404(target_id, required=WRITE, user=user)
    if repo.group_id == group.id:
        return group
    if _owner_repo_url_conflict(
            group.owner_id, repo.github_url, exclude_id=repo.id):
        return REPO_ASSIGN_DUPLICATE
    try:
        repo.group_id = group.id
        repo.owner_id = group.owner_id
        db.session.commit()
    except sa.exc.IntegrityError:
        db.session.rollback()
        return REPO_ASSIGN_DUPLICATE
    return group


def remove_repo_from_group(repo, user=None):
    """Move a grouped repo back to its owner's personal area (MANAGE only)."""
    from shared.models import db

    user = _current_user(user)
    repo = repo_or_404(repo, required=MANAGE, user=user)
    if repo.group_id is None:
        return False
    if _owner_repo_url_conflict(
            repo.owner_id, repo.github_url, exclude_id=repo.id):
        return REPO_ASSIGN_DUPLICATE
    try:
        repo.group_id = None
        db.session.commit()
    except sa.exc.IntegrityError:
        db.session.rollback()
        return REPO_ASSIGN_DUPLICATE
    return True


def repo_level_map(user=None):
    """One query mapping visible repo ids to the caller's repo level."""
    from shared.models import GroupMember, Repo, db

    user = _current_user(user)
    ids = visible_repo_ids(user)
    if not ids:
        return {}
    rows = (db.session.query(Repo.id, Repo.owner_id, Repo.group_id,
                             GroupMember.role)
            .outerjoin(GroupMember, sa.and_(
                GroupMember.group_id == Repo.group_id,
                GroupMember.user_id == user.id))
            .filter(Repo.id.in_(ids)).all())
    result = {}
    for repo_id, owner_id, group_id, role in rows:
        levels = []
        if owner_id is not None and owner_id == user.id:
            levels.append(MANAGE)
        elif getattr(user, 'is_admin', False):
            levels.append(READ)
        if group_id is not None and role in _ROLE_LEVEL:
            levels.append(_ROLE_LEVEL[role])
        result[repo_id] = _best(levels)
    return result


def group_name_labels(groups):
    """One query for display names; never queried per repository in routes."""
    from shared.models import Group, db

    ids = {group.id for group in groups}
    if not ids:
        return {}
    rows = db.session.query(Group.id, Group.name).filter(
        Group.id.in_(ids)).all()
    return {group_id: name for group_id, name in rows}
