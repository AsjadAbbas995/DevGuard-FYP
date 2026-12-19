"""Patch 22d failing-first tests for small Configure-page fixes.

All tests use SQLite and patched scanner install checks. No real .env, scanner
binary, PostgreSQL database or network is used.
"""
import re
import sqlite3
import types
from dataclasses import replace
from pathlib import Path

import pytest
import sqlalchemy as sa

from pipeline.scanners import registry
from tests.test_patch22_repo_config import app, get_csrf, login, session_csrf  # noqa: F401


RUN_FLAGS = ('semgrep', 'trivy', 'gitleaks', 'bandit', 'osv', 'grype')


def _mark_uninstalled(monkeypatch, *tool_ids):
    """Make the named registry scanners report as absent on PATH."""
    targets = set(tool_ids or RUN_FLAGS)

    def installed():
        return False

    patched = tuple(
        replace(spec, is_installed=installed) if spec.id in targets else spec
        for spec in registry.list_scanners()
    )
    monkeypatch.setattr(registry, '_REGISTRY', list(patched))


def _repo_id(app):
    from shared.models import Repo
    with app.app_context():
        return Repo.query.first().id


def _checkbox(body, tool):
    match = re.search(r'<input[^>]*id="run_' + tool + r'"[^>]*>', body)
    assert match, tool
    return match.group(0)


def _hidden_run_fields(body):
    return re.findall(r'<input[^>]*type="hidden"[^>]*name="run_[^>]*>', body)


def _save(app, client, rid, data):
    payload = {'csrf_token': session_csrf(client)}
    payload.update(data)
    return client.post(f'/repositories/{rid}/config/save', data=payload)


def _all_on_but(*off):
    data = {f'run_{tool}': 'on' for tool in RUN_FLAGS if tool not in off}
    data['severity_threshold'] = '0'
    return data


# ── 1. not-installed toggles ────────────────────────────────────────

def test_owner_can_untick_uninstalled_tool_and_save(app, monkeypatch):
    _mark_uninstalled(monkeypatch, 'semgrep', 'bandit')
    client = app.test_client()
    rid = _repo_id(app)
    login(client, 'admin')

    body = client.get(f'/repositories/{rid}/config').get_data(as_text=True)
    assert 'disabled' not in _checkbox(body, 'semgrep')
    assert 'disabled' not in _checkbox(body, 'bandit')
    assert not _hidden_run_fields(body), body

    response = _save(app, client, rid, _all_on_but('semgrep', 'bandit'))
    assert response.status_code == 302

    from shared.models import RepoConfig
    with app.app_context():
        cfg = RepoConfig.query.filter_by(repo_id=rid).one()
        assert cfg.run_semgrep is False
        assert cfg.run_bandit is False
        assert cfg.run_trivy is True
        assert cfg.run_gitleaks is True


def test_read_member_has_disabled_controls_and_no_save_button(app, monkeypatch):
    _mark_uninstalled(monkeypatch, 'semgrep')
    client = app.test_client()
    rid = _repo_id(app)
    login(client, 'reader')
    body = client.get(f'/repositories/{rid}/config').get_data(as_text=True)

    for tool in RUN_FLAGS:
        assert 'disabled' in _checkbox(body, tool), tool
    assert 'Save Configuration' not in body
    for tool in RUN_FLAGS:
        assert f'name="run_{tool}"' in body


def test_uninstalled_unchecked_tool_cannot_be_switched_on(app, monkeypatch):
    from shared.models import RepoConfig, db
    with app.app_context():
        cfg = RepoConfig.query.first()
        cfg.run_semgrep = False
        db.session.commit()

    _mark_uninstalled(monkeypatch, 'semgrep')
    client = app.test_client()
    rid = _repo_id(app)
    login(client, 'writer')
    body = client.get(f'/repositories/{rid}/config').get_data(as_text=True)

    assert 'disabled' in _checkbox(body, 'semgrep')
    assert not re.search(r'name="run_semgrep"[^>]*value="on"', body)

    # A normal form submission omits the disabled checkbox and must leave it
    # OFF. No hidden run_semgrep=on field may re-enable it behind the user.
    assert _save(app, client, rid, _all_on_but('semgrep')).status_code == 302
    with app.app_context():
        assert RepoConfig.query.filter_by(repo_id=rid).one().run_semgrep is False


# ── 2. routes must not upgrade the schema ───────────────────────────

@pytest.fixture
def upgraded_app(monkeypatch, tmp_path):
    """A legacy SQLite DB upgraded once, before the app is created."""
    path = tmp_path / 'legacy_patch22d.db'
    con = sqlite3.connect(str(path))
    con.executescript("""
        CREATE TABLE repo_configs (
            id INTEGER PRIMARY KEY,
            repo_id INTEGER NOT NULL,
            run_semgrep BOOLEAN NOT NULL DEFAULT 1,
            run_trivy BOOLEAN NOT NULL DEFAULT 1,
            run_gitleaks BOOLEAN NOT NULL DEFAULT 1,
            severity_threshold FLOAT NOT NULL DEFAULT 0.0,
            updated_at DATETIME
        );
        INSERT INTO repo_configs
            (id, repo_id, run_semgrep, run_trivy, run_gitleaks,
             severity_threshold)
            VALUES (1, 1, 1, 1, 1, 2.5);
        CREATE TABLE scan_scanner_runs (
            id INTEGER PRIMARY KEY,
            scan_id INTEGER NOT NULL,
            scanner VARCHAR(40) NOT NULL,
            status VARCHAR(20) NOT NULL,
            finding_count INTEGER NOT NULL DEFAULT 0
        );
    """)
    con.commit()
    con.close()

    from shared import schema
    engine = sa.create_engine(f'sqlite:///{path}')
    assert schema.ensure_repo_config_schema(
        types.SimpleNamespace(engine=engine)) is True
    engine.dispose()

    monkeypatch.setenv('DATABASE_URL', f'sqlite:///{path}')
    monkeypatch.setenv('SECRET_KEY', 'patch22d-test-secret')
    from dashboard.app import create_app
    created = create_app()
    created.config['TESTING'] = True

    from shared.models import (
        Group, GroupMember, Repo, User, db,
    )
    with created.app_context():
        db.create_all()
        if not User.query.filter_by(username='owner').first():
            owner = User(username='owner', is_admin=True)
            owner.set_password('password123')
            writer = User(username='writer', is_admin=False)
            writer.set_password('password123')
            reader = User(username='reader', is_admin=False)
            reader.set_password('password123')
            db.session.add_all([owner, writer, reader])
            db.session.commit()
            group = Group(owner_id=owner.id, name='team', name_key='team')
            db.session.add(group)
            db.session.commit()
            db.session.add_all([
                GroupMember(group_id=group.id, user_id=owner.id,
                            role='manage', is_owner=True),
                GroupMember(group_id=group.id, user_id=writer.id,
                            role='write', is_owner=False),
                GroupMember(group_id=group.id, user_id=reader.id,
                            role='read', is_owner=False),
            ])
            repo = Repo(id=1, name='legacy-repo',
                        github_url='https://github.com/o/legacy.git',
                        group_id=group.id)
            db.session.add(repo)
            db.session.commit()
    yield created


def test_routes_work_on_freshly_upgraded_db_without_ensure_call(
        upgraded_app, monkeypatch):
    from shared import schema
    called = []

    def forbidden(*args, **kwargs):
        called.append(args)
        raise AssertionError('route called ensure_repo_config_schema')

    monkeypatch.setattr(schema, 'ensure_repo_config_schema', forbidden)

    client = upgraded_app.test_client()
    rid = _repo_id(upgraded_app)
    login(client, 'owner')
    assert client.get(f'/repositories/{rid}/config').status_code == 200
    response = _save(upgraded_app, client, rid, _all_on_but('trivy'))
    assert response.status_code == 302
    assert called == []

    from shared.models import RepoConfig
    with upgraded_app.app_context():
        cfg = RepoConfig.query.filter_by(repo_id=rid).one()
        assert cfg.run_trivy is False
        assert cfg.severity_threshold == 0.0


# ── 3. severity slider and route clamp ──────────────────────────────

@pytest.mark.parametrize('submitted,expected', [
    ('9', 9.0),
    ('0', 0.0),
    ('99', 9.0),
    ('-1', 0.0),
])
def test_severity_threshold_is_clamped_to_zero_through_nine(
        app, submitted, expected):
    client = app.test_client()
    rid = _repo_id(app)
    login(client, 'admin')
    data = _all_on_but()
    data['severity_threshold'] = submitted
    assert _save(app, client, rid, data).status_code == 302

    from shared.models import RepoConfig
    with app.app_context():
        cfg = RepoConfig.query.filter_by(repo_id=rid).one()
        assert cfg.severity_threshold == expected


def test_severity_slider_max_is_nine(app):
    client = app.test_client()
    rid = _repo_id(app)
    login(client, 'admin')
    body = client.get(f'/repositories/{rid}/config').get_data(as_text=True)
    match = re.search(r'<input[^>]*id="severity_slider"[^>]*>', body)
    assert match
    assert 'max="9"' in match.group(0)
    assert 'max="10"' not in match.group(0)


# ── 4. CSS-only Enabled/Disabled labels ─────────────────────────────

def test_enabled_disabled_labels_are_shown_by_css_state():
    css = (Path(__file__).resolve().parents[1] /
           'dashboard/static/css/main.css').read_text(encoding='utf-8')
    assert re.search(r'\.toggle-label-on,\s*\.toggle-label-off\s*\{'
                     r'\s*display:\s*none;', css)
    assert re.search(r'\.scanner-toggle-input:checked\s*~\s*'
                     r'\.scanner-card-header\s*\.toggle-label-on\s*\{'
                     r'\s*display:\s*inline;', css)
    assert re.search(r'\.scanner-toggle-input:not\(:checked\)\s*~\s*'
                     r'\.scanner-card-header\s*\.toggle-label-off\s*\{'
                     r'\s*display:\s*inline;', css)
