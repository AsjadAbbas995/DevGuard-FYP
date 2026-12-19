"""Patch 27: /posture is scoped to one accessible repository.

Every test uses an in-memory SQLite database and the real Flask routes. No
network, worker, clone or PostgreSQL is involved.
"""
import re
from datetime import datetime, timedelta

import pytest

from dashboard.app import create_app
from shared.models import (
    Group, GroupMember, PostureScore, Repo, RepoConfig, Scan, User, db,
)

T0 = datetime(2026, 12, 1, 9, 0, 0)


def _client(application, user_id):
    client = application.test_client()
    with client.session_transaction() as sess:
        sess['_user_id'] = str(user_id)
        sess['_fresh'] = True
    return client


def _add_repo(name, owner_id, group_id=None):
    repo = Repo(name=name, github_url=f'https://github.com/p27/{name}.git',
                owner_id=owner_id, group_id=group_id)
    db.session.add(repo)
    db.session.flush()
    db.session.add(RepoConfig(repo_id=repo.id, run_semgrep=True,
                              run_trivy=True, run_gitleaks=True,
                              severity_threshold=0.0))
    return repo


def _add_score(repo, status, score, when):
    scan = Scan(repo_id=repo.id, commit_hash='c' * 40, status=status,
                started_at=when, completed_at=when + timedelta(seconds=30))
    db.session.add(scan)
    db.session.flush()
    db.session.add(PostureScore(scan_id=scan.id, repo_id=repo.id,
                                score=score, created_at=when))
    return scan


@pytest.fixture
def posture_env():
    application = create_app()
    with application.app_context():
        db.create_all()

        alice = User(username='p27_alice', password_hash='x')
        bob = User(username='p27_bob', password_hash='x')
        carol = User(username='p27_carol', password_hash='x')
        dave = User(username='p27_dave', password_hash='x')
        admin = User(username='p27_admin', password_hash='x', is_admin=True)
        db.session.add_all([alice, bob, carol, dave, admin])
        db.session.flush()

        team = Group(owner_id=alice.id, name='p27-team',
                     name_key='p27-team')
        db.session.add(team)
        db.session.flush()
        db.session.add_all([
            GroupMember(group_id=team.id, user_id=alice.id, role='manage',
                        is_owner=True),
            GroupMember(group_id=team.id, user_id=carol.id, role='read',
                        is_owner=False),
        ])

        alpha = _add_repo('p27-alpha-repo', alice.id)
        beta = _add_repo('p27-beta-repo', bob.id)
        empty = _add_repo('p27-empty-repo', alice.id)
        grouped = _add_repo('p27-team-repo', bob.id, team.id)
        dave_empty = _add_repo('p27-dave-repo', dave.id)

        # Alice's selected repo has two completed scores. The newer partial
        # and failed rows carry scores but must never contribute.
        _add_score(alpha, 'completed', 7.5, T0)
        _add_score(alpha, 'completed', 8.0, T0 + timedelta(hours=2))
        _add_score(alpha, 'partial', 9.9, T0 + timedelta(hours=4))
        _add_score(alpha, 'failed', 1.1, T0 + timedelta(hours=5))

        # Bob's beta repo holds the most recent completed scored scan overall.
        _add_score(beta, 'completed', 3.0, T0 + timedelta(hours=3))
        # Group members may read this repo through their group role.
        _add_score(grouped, 'completed', 6.0, T0 + timedelta(hours=1))

        db.session.commit()
        ids = {
            'alice': alice.id, 'bob': bob.id, 'carol': carol.id,
            'dave': dave.id, 'admin': admin.id,
            'team': team.id,
            'alpha': alpha.id, 'beta': beta.id, 'empty': empty.id,
            'grouped': grouped.id, 'dave_empty': dave_empty.id,
        }
        db.session.remove()
    yield application, ids
    with application.app_context():
        db.session.remove()


def _chart_data(html):
    match = re.search(r'data:\s*(\[[^\]]*\])', html)
    assert match is not None, 'no chart data on the posture page'
    return [float(value) for value in re.findall(r'-?\d+(?:\.\d+)?',
                                                 match.group(1))]


def _current_score(html):
    match = re.search(r'posture-number[^>]*>\s*([\d.]+)\s*<', html)
    return float(match.group(1)) if match else None


def _options(html):
    return [(value, re.sub(r'<[^>]+>', '', label).strip())
            for value, label in re.findall(
                r'<option value="(\d+)"[^>]*>(.*?)</option>', html, re.S)]


def _selected_values(html):
    return re.findall(r'<option value="(\d+)"[^>]*\bselected\b', html)


def _first_kpi_card(html):
    match = re.search(r'<article class="kpi-card">(.*?)</article>', html,
                      re.S)
    assert match is not None, 'no headline score card'
    return match.group(1)


# ── SELECTED REPOSITORY ISOLATION ────────────────────────────────────

def test_two_repositories_are_isolated_by_the_repo_parameter(posture_env):
    app, ids = posture_env
    admin = _client(app, ids['admin'])

    alpha_html = admin.get(f'/posture?repo={ids["alpha"]}').get_data(
        as_text=True)
    beta_html = admin.get(f'/posture?repo={ids["beta"]}').get_data(
        as_text=True)

    assert _chart_data(alpha_html) == [7.5, 8.0]
    assert _current_score(alpha_html) == 8.0
    assert _chart_data(beta_html) == [3.0]
    assert _current_score(beta_html) == 3.0
    assert _selected_values(alpha_html) == [str(ids['alpha'])]
    assert _selected_values(beta_html) == [str(ids['beta'])]


def test_chart_point_labels_stay_dates_and_times(posture_env):
    app, ids = posture_env
    admin = _client(app, ids['admin'])
    html = admin.get(f'/posture?repo={ids["alpha"]}').get_data(as_text=True)

    labels = re.search(r'labels:\s*(\[[^\]]*\])', html)
    assert labels is not None
    assert 'Dec 01 09:00' in labels.group(1)
    assert 'Dec 01 11:00' in labels.group(1)
    assert 'p27-alpha-repo' not in labels.group(1)


def test_page_heading_and_chart_title_name_the_selected_repo(posture_env):
    app, ids = posture_env
    html = _client(app, ids['admin']).get(
        f'/posture?repo={ids["alpha"]}').get_data(as_text=True)

    heading = re.search(r'<h2>(.*?)</h2>', html, re.S)
    assert heading is not None
    assert 'p27-alpha-repo' in re.sub(r'<[^>]+>', '', heading.group(1))

    chart_title = re.search(
        r'<h3>[^<]*<i[^>]*></i>\s*Score Trend.*?</h3>', html, re.S)
    assert chart_title is not None
    assert 'p27-alpha-repo' in re.sub(r'<[^>]+>', '', chart_title.group(0))


# ── DEFAULT REPOSITORY ──────────────────────────────────────────────

def test_default_is_the_accessible_repo_with_the_latest_completed_score(
        posture_env):
    app, ids = posture_env

    admin_html = _client(app, ids['admin']).get('/posture').get_data(
        as_text=True)
    assert _chart_data(admin_html) == [3.0]
    assert _selected_values(admin_html) == [str(ids['beta'])]

    # Alice cannot see Bob's later scan, so her default is her own repo with
    # the latest completed score (not the older group repo, not the empty one).
    alice_html = _client(app, ids['alice']).get('/posture').get_data(
        as_text=True)
    assert _chart_data(alice_html) == [7.5, 8.0]
    assert _selected_values(alice_html) == [str(ids['alpha'])]


def test_partial_and_failed_scores_never_contribute(posture_env):
    app, ids = posture_env
    admin = _client(app, ids['admin'])

    selected = admin.get(f'/posture?repo={ids["alpha"]}').get_data(
        as_text=True)
    assert _chart_data(selected) == [7.5, 8.0]
    assert _current_score(selected) == 8.0
    assert '9.9' not in selected
    assert '1.1' not in selected

    # The default selector also ignores the newer partial/failed rows.
    default = _client(app, ids['alice']).get('/posture').get_data(
        as_text=True)
    assert _chart_data(default) == [7.5, 8.0]


# ── ACCESS CONTROL ──────────────────────────────────────────────────

def test_foreign_and_nonexistent_repositories_are_the_same_404(posture_env):
    app, ids = posture_env
    bob = _client(app, ids['bob'])

    foreign = bob.get(f'/posture?repo={ids["alpha"]}')
    missing = bob.get('/posture?repo=999999')

    assert foreign.status_code == 404
    assert missing.status_code == 404
    assert foreign.get_data() == missing.get_data()


def test_admin_can_select_another_users_repo_and_sees_the_owner_name(
        posture_env):
    app, ids = posture_env
    admin = _client(app, ids['admin'])
    html = admin.get(f'/posture?repo={ids["beta"]}').get_data(as_text=True)

    assert _chart_data(html) == [3.0]
    options = dict(_options(html))
    assert options[str(ids['beta'])] == 'p27-beta-repo (p27_bob)'


def test_group_read_access_is_allowed_and_a_non_member_gets_404(posture_env):
    app, ids = posture_env

    member_html = _client(app, ids['carol']).get(
        f'/posture?repo={ids["grouped"]}').get_data(as_text=True)
    assert _chart_data(member_html) == [6.0]
    assert _current_score(member_html) == 6.0

    non_member = _client(app, ids['dave']).get(
        f'/posture?repo={ids["grouped"]}')
    assert non_member.status_code == 404


def test_dropdown_contains_only_repositories_the_caller_can_read(posture_env):
    app, ids = posture_env
    alice_html = _client(app, ids['alice']).get('/posture').get_data(
        as_text=True)
    alice_options = dict(_options(alice_html))

    assert str(ids['alpha']) in alice_options
    assert str(ids['empty']) in alice_options
    assert str(ids['grouped']) in alice_options       # Alice owns the group
    assert str(ids['beta']) not in alice_options      # Bob's personal repo
    assert 'p27-beta-repo' not in alice_html

    carol_html = _client(app, ids['carol']).get('/posture').get_data(
        as_text=True)
    carol_options = dict(_options(carol_html))
    assert set(carol_options) == {str(ids['grouped'])}
    assert carol_options[str(ids['grouped'])] == (
        'p27-team-repo (p27_bob)')

    admin_options = dict(_options(
        _client(app, ids['admin']).get('/posture').get_data(as_text=True)))
    assert set(admin_options) == {
        str(ids['alpha']), str(ids['beta']), str(ids['empty']),
        str(ids['grouped']), str(ids['dave_empty']),
    }


# ── INVALID INPUT AND EMPTY STATE ───────────────────────────────────

def test_non_integer_repo_parameter_follows_the_query_string_convention(
        posture_env):
    """Existing listings silently ignore malformed query values.

    /posture uses the same convention: a non-integer ?repo= is ignored and
    the normal default selection applies. It is never passed to SQL.
    """
    app, ids = posture_env
    admin = _client(app, ids['admin'])

    for raw in ('not-an-int', '1.5', '+3', ''):
        response = admin.get('/posture', query_string={'repo': raw})
        assert response.status_code == 200, raw
        html = response.get_data(as_text=True)
        assert _chart_data(html) == [3.0], raw
        assert _selected_values(html) == [str(ids['beta'])], raw


def test_non_ascii_digit_repo_parameter_is_treated_as_malformed(posture_env):
    """Only ASCII [0-9]+ is an integer selection.

    Unicode characters such as '²', '³' and '①' satisfy str.isdigit() but
    int() rejects them, while full-width '１' is accepted by int(). Neither
    may select a repository: non-ASCII digits are malformed and the normal
    default selection applies.
    """
    app, ids = posture_env
    admin = _client(app, ids['admin'])

    for raw in ('\u00b2', '\u00b3', '\u2460', '\uff11'):
        response = admin.get('/posture', query_string={'repo': raw})
        assert response.status_code == 200, raw
        html = response.get_data(as_text=True)
        assert _chart_data(html) == [3.0], raw
        assert _selected_values(html) == [str(ids['beta'])], raw

    # A valid ASCII id still selects that repository, and a well-formed
    # integer that is foreign still returns 404.
    ascii_html = admin.get(f'/posture?repo={ids["alpha"]}').get_data(
        as_text=True)
    assert _chart_data(ascii_html) == [7.5, 8.0]
    assert _selected_values(ascii_html) == [str(ids['alpha'])]
    assert admin.get('/posture?repo=999999').status_code == 404


def test_no_eligible_repo_keeps_the_empty_state_and_the_dropdown(posture_env):
    app, ids = posture_env
    html = _client(app, ids['dave']).get('/posture').get_data(as_text=True)

    assert 'No completed scan yet' in html
    assert 'No posture history yet' in html
    assert re.search(r'<select[^>]*name="repo"', html) is not None
    assert 'p27-dave-repo' in html
    assert _current_score(html) is None
    assert _selected_values(html) == []


# ── DASHBOARD HEADLINE SCORE CARD ───────────────────────────────────

def test_dashboard_headline_score_names_and_links_its_repository(posture_env):
    app, ids = posture_env
    html = _client(app, ids['alice']).get('/dashboard').get_data(
        as_text=True)
    card = _first_kpi_card(html)

    assert 'p27-alpha-repo' in card
    assert f'href="/posture?repo={ids["alpha"]}"' in card
    assert 'p27-beta-repo' not in card
