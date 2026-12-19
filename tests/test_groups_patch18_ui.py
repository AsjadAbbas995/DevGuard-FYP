"""Patch 18: token-driven UI polish contracts and named mutant regressions.

All tests are SQLite-only and use the stubbed scan dependencies from
``tests.groups_support``; no test performs network I/O. Existing assertions
are untouched: this module only adds new coverage.
"""
import re
from datetime import datetime, timedelta
from pathlib import Path

import pytest
import sqlalchemy as sa

from dashboard.app import create_app
from shared.models import db
from tests.groups_support import (
    _stub_scans, add_group, add_invitation, add_member, add_repo, add_scan,
    add_user, group_env, make_client,
)

ROOT = Path(__file__).resolve().parents[1]
DASHBOARD = ROOT / 'dashboard'
CSS = DASHBOARD / 'static' / 'css' / 'main.css'
TEMPLATES = DASHBOARD / 'templates'
ADMIN_NOTE_PATHS = (
    '/dashboard', '/scans', '/findings', '/repositories', '/posture',
    '/reports',
)


def _css():
    return CSS.read_text(encoding='utf-8')


def _select_statements(application, client, path):
    """SELECTs emitted by one request, scoped to that app's engine."""
    statements = []

    def listener(_conn, _cursor, statement, _params, _context, _many):
        if statement.lstrip().upper().startswith('SELECT'):
            statements.append(statement)

    with application.app_context():
        engine = db.engine
        sa.event.listen(engine, 'before_cursor_execute', listener)
        try:
            response = client.get(path)
            assert response.status_code == 200, path
        finally:
            sa.event.remove(engine, 'before_cursor_execute', listener)
    return statements


def _row(html, name):
    match = re.search(
        r'<tr>\s*<td><strong>' + re.escape(name) +
        r'</strong></td>.*?</tr>', html, re.S)
    assert match is not None, name
    return match.group(0)


def _scale_app(monkeypatch, scan_count):
    """Build a fresh SQLite app with ten groups and `scan_count` scans."""
    _stub_scans(monkeypatch)
    application = create_app()
    with application.app_context():
        db.create_all()
        owner = add_user('scale_owner')
        reader = add_user('scale_reader')
        admin = add_user('scale_admin', is_admin=True)
        groups = [add_group(f'scale-{i:02d}', owner.id) for i in range(10)]
        add_member(groups[0].id, reader.id, 'read')
        repo = add_repo('scale-repo', 'https://github.com/g/scale.git',
                        owner.id, groups[0].id)
        base = datetime(2026, 1, 1, 12, 0)
        for i in range(scan_count):
            add_scan(repo, f'S{i:05d}', f'F{i:05d}', 5.0,
                     base + timedelta(minutes=i))
        db.session.commit()
        ids = {'owner': owner.id, 'reader': reader.id, 'admin': admin.id}
    return application, ids


def test_changed_pages_render_for_all_roles(group_env):
    """Every changed page still renders 200 for owner, reader and admin."""
    app, ids, _jobs = group_env
    paths = ('/groups', f'/groups/{ids["alpha"]}', '/invitations',
             '/repositories')
    for user_id in (ids['alice'], ids['carol'], ids['admin']):
        client = make_client(app, user_id)
        for path in paths:
            assert client.get(path).status_code == 200, (user_id, path)


def test_shared_control_tokens_and_new_markers_exist():
    """Styled controls, notes, roles and counts have token-backed markers."""
    css = _css()
    for declaration in (
        '--control-height: 2.25rem',
        'border: 1px solid var(--border)',
        'border-radius: var(--radius-md)',
        'background: var(--bg-input)',
        'color: var(--text)',
        'outline: 2px solid var(--accent)',
    ):
        assert declaration in css, declaration
    for marker in (
        '.form-control', '.btn-primary', '.btn-secondary', '.btn-danger',
        '.admin-note', '.role-badge', '.count-col', '.count-cell',
        '.move-group-details',
    ):
        assert marker in css, marker
    for selector in ('.form-control:focus-visible', 'select:focus-visible',
                     'textarea:focus-visible'):
        assert selector in css, selector


def test_light_and_dark_tokens_cover_all_control_colours():
    """Both themes define the tokens used by controls and danger buttons."""
    css = _css()
    dark = css.split(':root {', 1)[1].split('}', 1)[0]
    light = css.split('[data-theme="light"] {', 1)[1].split('}', 1)[0]
    for block in (dark, light):
        for token in ('--border:', '--bg-input:', '--bg-surface:',
                      '--text:', '--accent:', '--critical:',
                      '--critical-bg:'):
            assert token in block, token
    # Radius tokens are defined once in :root and inherited by light theme.
    assert '--radius-md:' in dark
    assert '[data-theme="light"]' in css
    assert 'var(--radius-md)' in css


def test_no_pill_radius_declarations_in_patch18_files():
    """No changed template or stylesheet declares a pill radius."""
    for path in [CSS] + sorted(TEMPLATES.glob('*.html')):
        text = path.read_text(encoding='utf-8')
        assert not re.search(r'9999?px', text), path
        assert not re.search(r'border-radius\s*:\s*50px', text), path


def test_form_controls_are_labelled_on_changed_pages(group_env):
    """Labels, ids, form-control classes and aria-labels stay associated."""
    app, ids, _jobs = group_env
    alice = make_client(app, ids['alice'])
    groups_html = alice.get('/groups').get_data(as_text=True)
    assert 'for="group_name"' in groups_html
    assert 'id="group_name"' in groups_html
    assert 'class="form-control"' in groups_html

    detail_html = alice.get(f'/groups/{ids["alpha"]}').get_data(as_text=True)
    for field_id in ('rename_group', 'invite_username', 'invite_role'):
        assert f'for="{field_id}"' in detail_html
        assert f'id="{field_id}"' in detail_html
    assert 'class="form-control"' in detail_html
    assert 'aria-label="New role for bob_g"' in detail_html

    repos_html = alice.get('/repositories').get_data(as_text=True)
    assert 'for="github_url"' in repos_html
    assert 'id="github_url"' in repos_html
    assert 'id="group_id"' in repos_html
    assert 'aria-label="Group for alpha-repo"' in repos_html
    assert 'confirm"' in repos_html and 'value="MOVE"' in repos_html
    assert '<summary>Move to group</summary>' in repos_html


def test_admin_note_marker_on_every_admin_page(group_env):
    """The note banner carries its marker/icon for admins and no one else."""
    app, ids, _jobs = group_env
    admin = make_client(app, ids['admin'])
    alice = make_client(app, ids['alice'])
    for path in ADMIN_NOTE_PATHS:
        admin_html = admin.get(path).get_data(as_text=True)
        assert 'admin-note admin-view-note' in admin_html, path
        assert 'fa-circle-info' in admin_html, path
        assert 'Admin view: showing all users' in admin_html, path
        normal_html = alice.get(path).get_data(as_text=True)
        assert 'admin-view-note' not in normal_html, path
        assert 'Admin view: showing all users' not in normal_html, path


def test_groups_page_shows_role_labels_and_existing_helper_counts(group_env):
    """Role badges use text labels; counts exclude invitations."""
    app, ids, _jobs = group_env
    with app.app_context():
        add_invitation(ids['alpha'], ids['dave'], ids['alice'])
        db.session.commit()

    expectations = (
        ('alice', 'role-badge-owner">Owner', 4, 1),
        ('bob', 'role-badge-write">Write', 4, 1),
        ('carol', 'role-badge-read">Read', 4, 1),
        ('erin', 'role-badge-manager">Manager', 4, 1),
    )
    for who, badge, members, repos in expectations:
        client = make_client(app, ids[who])
        html = client.get('/groups').get_data(as_text=True)
        row = _row(html, 'alpha-team')
        assert badge in row, (who, row)
        assert f'data-count="members">{members}<' in row, (who, row)
        assert f'data-count="repositories">{repos}<' in row, (who, row)


def test_read_member_has_no_privileged_controls(group_env):
    """READ members still see no invite, role, move, scan or delete controls."""
    app, ids, _jobs = group_env
    carol = make_client(app, ids['carol'])
    detail = carol.get(f'/groups/{ids["alpha"]}').get_data(as_text=True)
    for marker in ('Send invitation', 'Change role', 'Remove member',
                   'Delete group', 'name="confirm"', 'value="DELETE"'):
        assert marker not in detail, marker
    repos = carol.get('/repositories').get_data(as_text=True)
    for marker in ('Scan now', 'Move to group', 'Remove from group',
                   f'/repositories/{ids["alpha_repo"]}/scan', 'value="MOVE"'):
        assert marker not in repos, marker


def test_query_counts_stay_flat_for_groups_and_repositories(monkeypatch):
    """Ten groups with 60 scans cost no more queries than with five scans."""
    small_app, small_ids = _scale_app(monkeypatch, 5)
    large_app, large_ids = _scale_app(monkeypatch, 60)
    for path in ('/groups', '/repositories'):
        for role in ('owner', 'reader', 'admin'):
            small = len(_select_statements(
                small_app, make_client(small_app, small_ids[role]), path))
            large = len(_select_statements(
                large_app, make_client(large_app, large_ids[role]), path))
            assert large <= small + 2, (path, role, small, large)


def test_mutant_admin_note_is_admin_only(group_env):
    """Mutation (i): making the admin note unconditional must fail this test.

    Every page that renders the note for an admin must omit it for a normal
    user; an unconditional ``{% if %}`` is caught on the repositories page.
    """
    app, ids, _jobs = group_env
    alice = make_client(app, ids['alice'])
    for path in ADMIN_NOTE_PATHS:
        html = alice.get(path).get_data(as_text=True)
        assert 'admin-note' not in html, path
        assert 'Admin view: showing all users' not in html, path


def test_mutant_role_label_uses_real_role(group_env):
    """Mutation (ii): changing 'Read' to 'Write' must fail this test."""
    app, ids, _jobs = group_env
    carol = make_client(app, ids['carol'])
    html = carol.get('/groups').get_data(as_text=True)
    assert 'role-badge-read">Read' in _row(html, 'alpha-team')
    alice = make_client(app, ids['alice'])
    html = alice.get('/groups').get_data(as_text=True)
    assert 'role-badge-owner">Owner' in _row(html, 'alpha-team')


def test_mutant_member_count_excludes_invitations(group_env):
    """Mutation (iii): counting invitations as members must fail this test."""
    app, ids, _jobs = group_env
    with app.app_context():
        add_invitation(ids['alpha'], ids['dave'], ids['alice'])
        db.session.commit()
    alice = make_client(app, ids['alice'])
    html = alice.get('/groups').get_data(as_text=True)
    assert 'data-count="members">4<' in _row(html, 'alpha-team')


def test_mutant_read_member_cannot_see_delete(group_env):
    """Mutation (iv): showing the delete form to READ members must fail this.

    The owner keeps the confirm=DELETE control; a READ member must not see
    the Delete group button at all.
    """
    app, ids, _jobs = group_env
    carol = make_client(app, ids['carol'])
    html = carol.get(f'/groups/{ids["alpha"]}').get_data(as_text=True)
    assert 'Delete group' not in html
    alice = make_client(app, ids['alice'])
    owner_html = alice.get(f'/groups/{ids["alpha"]}').get_data(as_text=True)
    assert 'Delete group' in owner_html
    assert 'name="confirm"' in owner_html
    assert 'value="DELETE"' in owner_html


def _volume_app(monkeypatch, group_count, members_per_group, scan_count=5):
    """SQLite app with a fixed scan volume and configurable group/member volume.

    Every group has exactly `members_per_group` members: the owner, the shared
    READ user, and filler WRITE members. Only the first group owns the scanned
    repository, so scan volume stays identical between compared apps.
    """
    _stub_scans(monkeypatch)
    application = create_app()
    with application.app_context():
        db.create_all()
        owner = add_user('vol_owner')
        reader = add_user('vol_reader')
        admin = add_user('vol_admin', is_admin=True)
        fillers = [add_user(f'vol_filler_{i}')
                   for i in range(max(0, members_per_group - 2))]
        groups = [add_group(f'vol-{i:02d}', owner.id)
                  for i in range(group_count)]
        for group in groups:
            add_member(group.id, reader.id, 'read')
            for filler in fillers:
                add_member(group.id, filler.id, 'write')
        repo = add_repo('vol-repo', 'https://github.com/g/vol.git',
                        owner.id, groups[0].id)
        base = datetime(2026, 2, 1, 12, 0)
        for i in range(scan_count):
            add_scan(repo, f'V{i:05d}', f'VF{i:05d}', 5.0,
                     base + timedelta(minutes=i))
        db.session.commit()
        ids = {'owner': owner.id, 'reader': reader.id, 'admin': admin.id}
        first_group = groups[0].id
    return application, ids, first_group


def test_group_list_queries_stay_flat_with_group_volume(monkeypatch):
    """3 groups vs 30 groups must cost the same number of /groups SELECTs."""
    small, small_ids, _ = _volume_app(monkeypatch, 3, 3)
    large, large_ids, _ = _volume_app(monkeypatch, 30, 3)
    for role in ('owner', 'reader', 'admin'):
        small_count = len(_select_statements(
            small, make_client(small, small_ids[role]), '/groups'))
        large_count = len(_select_statements(
            large, make_client(large, large_ids[role]), '/groups'))
        assert large_count <= small_count + 2, (
            role, small_count, large_count)


def test_group_detail_queries_stay_flat_with_member_volume(monkeypatch):
    """3 members vs 30 members must cost the same SELECTs on group detail."""
    small, small_ids, small_group = _volume_app(monkeypatch, 1, 3)
    large, large_ids, large_group = _volume_app(monkeypatch, 1, 30)
    for role in ('owner', 'reader', 'admin'):
        small_count = len(_select_statements(
            small, make_client(small, small_ids[role]),
            f'/groups/{small_group}'))
        large_count = len(_select_statements(
            large, make_client(large, large_ids[role]),
            f'/groups/{large_group}'))
        assert large_count <= small_count + 2, (
            role, small_count, large_count)


def test_group_detail_header_has_only_badged_role(group_env):
    """The header keeps 'Your role:' but omits the old plain role text."""
    app, ids, _jobs = group_env
    for who, badge in (
        ('alice', 'role-badge-owner">Owner'),
        ('erin', 'role-badge-manager">Manager'),
        ('bob', 'role-badge-write">Write'),
        ('carol', 'role-badge-read">Read'),
    ):
        html = make_client(app, ids[who]).get(
            f'/groups/{ids["alpha"]}').get_data(as_text=True)
        header = html.split('</h2>', 1)[1].split('</div>', 1)[0]
        assert 'Your role:' in header, who
        assert badge in header, (who, header)
        assert 'Manage (owner)' not in header, who
        assert '(owner)' not in header, who
        assert '>Manage<' not in header, who
        assert 'Owner Manager' not in header


def test_mutant_grouped_counts_are_scoped_to_visible_groups(monkeypatch):
    """Mutation (B): unscoped grouped counts must fail this test.

    A reader sees only their own groups; a count over every group would leak
    other groups' members and repositories into the rendered table.
    """
    application, ids, _ = _volume_app(monkeypatch, 4, 3)
    with application.app_context():
        add_group('vol-outsider', ids['admin'])
        db.session.commit()
    reader = make_client(application, ids['reader'])
    reader_html = reader.get('/groups').get_data(as_text=True)
    assert 'vol-outsider' not in reader_html
    outsider_row = _row(reader_html, 'vol-00')
    assert 'data-count="members">3<' in outsider_row
    assert 'data-count="repositories">1<' in outsider_row

    # The grouped count SQL itself must stay scoped to visible group ids;
    # visible-row values alone cannot reveal an unscoped count.
    statements = _select_statements(application, reader, '/groups')
    for table in ('group_members', 'repos'):
        count_selects = [s for s in statements
                         if f'FROM {table}' in s and 'count(' in s.lower()]
        assert count_selects, table
        for statement in count_selects:
            assert ' IN (' in statement.upper(), (table, statement)
            assert '> 0' not in statement, (table, statement)
