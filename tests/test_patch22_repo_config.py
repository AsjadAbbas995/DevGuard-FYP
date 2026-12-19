import json
from dataclasses import replace

import pytest

import re

import sqlalchemy as sa
from sqlalchemy import event
from werkzeug.datastructures import MultiDict

from pipeline.scan_config import build_scan_config
from pipeline.scanners import registry
from shared.models import (
    Group, GroupMember, Repo, RepoConfig, Scan, ScanScannerRun, User, db,
)


@pytest.fixture
def app(monkeypatch):
    from dashboard.app import create_app
    monkeypatch.setenv('DATABASE_URL', 'sqlite:///:memory:')
    monkeypatch.setenv('SECRET_KEY', 'test-secret')
    app = create_app()
    app.config['TESTING'] = True
    with app.app_context():
        db.drop_all(); db.create_all()
        admin = User(username='admin', is_admin=True)
        admin.set_password('password123')
        writer = User(username='writer', is_admin=False)
        writer.set_password('password123')
        reader = User(username='reader', is_admin=False)
        reader.set_password('password123')
        db.session.add_all([admin, writer, reader])
        db.session.commit()
        group = Group(owner_id=admin.id, name='team', name_key='team')
        db.session.add(group); db.session.commit()
        db.session.add_all([
            GroupMember(group_id=group.id, user_id=admin.id,
                        role='manage', is_owner=True),
            GroupMember(group_id=group.id, user_id=writer.id,
                        role='write', is_owner=False),
            GroupMember(group_id=group.id, user_id=reader.id,
                        role='read', is_owner=False),
        ])
        repo = Repo(name='r1', github_url='https://github.com/o/r1.git',
                    group_id=group.id)
        db.session.add(repo); db.session.commit()
        cfg = RepoConfig(repo_id=repo.id, run_semgrep=True, run_trivy=True,
                         run_gitleaks=True, run_bandit=True, run_osv=True,
                         run_grype=True,
                         severity_threshold=0.0)
        db.session.add(cfg); db.session.commit()
    yield app


def get_csrf(client, path):
    import re
    page = client.get(path)
    m = re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True))
    return m.group(1) if m else None


def session_csrf(client):
    """Read the exact CSRF token the app stores in the signed session."""
    with client.session_transaction() as sess:
        token = sess.get('_dg_csrf_token')
    assert isinstance(token, str) and token
    return token


def login(client, username, password='password123'):
    token = get_csrf(client, '/login')
    response = client.post('/login', data={
        'username': username, 'password': password, 'csrf_token': token,
    }, follow_redirects=False)
    # login rotates the token; all later writes must use session_csrf().
    assert response.status_code == 302
    assert session_csrf(client)
    return response


def test_repo_config_saves_bandit_and_options(app):
    client = app.test_client()
    with app.app_context():
        repo = Repo.query.first()
        rid = repo.id
    login(client, 'admin')
    resp = client.post(f'/repositories/{rid}/config/save', data={
        'csrf_token': get_csrf(client, f'/repositories/{rid}/config'),
        'run_semgrep': 'on', 'run_gitleaks': 'on', 'run_bandit': 'on',
        'run_osv': 'on', 'run_grype': 'on', 'severity_threshold': '0',
        'opt__semgrep__severity_error_only': 'on',
        'opt__bandit__min_severity_medium': 'on',
    }, follow_redirects=False)
    assert resp.status_code == 302
    with app.app_context():
        cfg = RepoConfig.query.filter_by(repo_id=rid).first()
        assert cfg.run_trivy is False
        assert cfg.run_bandit is True
        assert cfg.run_osv is True
        assert cfg.run_grype is True
        opts = json.loads(cfg.scanner_options)
        assert opts['semgrep'] == ['severity_error_only']
        assert opts['bandit'] == ['min_severity_medium']


def test_repo_config_rejects_unknown_option(app):
    client = app.test_client()
    with app.app_context():
        rid = Repo.query.first().id
    login(client, 'admin')
    resp = client.post(f'/repositories/{rid}/config/save', data={
        'csrf_token': get_csrf(client, f'/repositories/{rid}/config'),
        'run_semgrep': 'on', 'run_trivy': 'on', 'run_gitleaks': 'on', 'run_bandit': 'on',
        'run_osv': 'on', 'run_grype': 'on', 'opt__semgrep__not_real': 'on',
    }, follow_redirects=True)
    assert b'Invalid scanner option selection' in resp.data
    with app.app_context():
        cfg = RepoConfig.query.filter_by(repo_id=rid).first()
        assert cfg.scanner_options is None


def test_repo_config_rejects_all_tools_off_with_bandit(app):
    client = app.test_client()
    with app.app_context():
        rid = Repo.query.first().id
    login(client, 'admin')
    resp = client.post(f'/repositories/{rid}/config/save', data={
        'csrf_token': get_csrf(client, f'/repositories/{rid}/config'),
        'severity_threshold': '0',
    }, follow_redirects=True)
    assert b'At least one scanner must be enabled' in resp.data
    with app.app_context():
        cfg = RepoConfig.query.filter_by(repo_id=rid).first()
        assert cfg.run_semgrep is True


PAYLOAD = {
    'run_semgrep': 'on',
    'severity_threshold': '0',
    'opt__semgrep__severity_error_only': 'on',
}


def test_repo_config_read_member_cannot_save_and_writer_can(app):
    client = app.test_client()
    with app.app_context():
        rid = Repo.query.first().id
        before = RepoConfig.query.filter_by(repo_id=rid).first()
        before_opts = before.scanner_options
        before_flags = (before.run_semgrep, before.run_trivy,
                        before.run_gitleaks, before.run_bandit)

    # READ member: valid CSRF token from the reader's own session.
    login(client, 'reader')
    reader_token = session_csrf(client)
    body = dict(PAYLOAD, csrf_token=reader_token)
    resp = client.post(f'/repositories/{rid}/config/save', data=body,
                       follow_redirects=False)
    assert resp.status_code in (403, 404), resp.status_code
    assert resp.status_code != 400
    with app.app_context():
        after = RepoConfig.query.filter_by(repo_id=rid).first()
        assert after.scanner_options == before_opts
        assert (after.run_semgrep, after.run_trivy,
                after.run_gitleaks, after.run_bandit) == before_flags

    # Positive control: WRITE member, same payload, valid CSRF, succeeds.
    client2 = app.test_client()
    login(client2, 'writer')
    writer_token = session_csrf(client2)
    body = dict(PAYLOAD, csrf_token=writer_token)
    ok = client2.post(f'/repositories/{rid}/config/save', data=body,
                      follow_redirects=False)
    assert ok.status_code == 302, ok.status_code
    assert ok.status_code != 400
    with app.app_context():
        saved = RepoConfig.query.filter_by(repo_id=rid).first()
        assert saved.run_trivy is False
        assert saved.run_gitleaks is False
        assert saved.run_bandit is False
        assert saved.run_osv is False
        assert saved.run_grype is False
        assert json.loads(saved.scanner_options) == {
            'semgrep': ['severity_error_only']}


def test_repo_config_save_requires_session_csrf_token(app):
    """S4: the save route uses the app's signed-session CSRF token."""
    client = app.test_client()
    with app.app_context():
        rid = Repo.query.first().id
    before = snapshot(app, rid)

    login(client, 'writer')
    body = dict(PAYLOAD)
    body['csrf_token'] = 'not-the-session-token'
    resp = client.post(f'/repositories/{rid}/config/save', data=body,
                       follow_redirects=False)
    assert resp.status_code == 400
    assert snapshot(app, rid) == before

    body['csrf_token'] = session_csrf(client)
    ok = client.post(f'/repositories/{rid}/config/save', data=body,
                     follow_redirects=False)
    assert ok.status_code == 302
    assert snapshot(app, rid) != before


def test_scan_detail_shows_options_used(app):
    client = app.test_client()
    with app.app_context():
        repo = Repo.query.first()
        scan = Scan(repo_id=repo.id, commit_hash='a'*40, status='completed')
        db.session.add(scan); db.session.commit()
        db.session.add(ScanScannerRun(
            scan_id=scan.id, scanner='semgrep', status='success',
            finding_count=0, raw_finding_count=0,
            options_used=json.dumps(['severity_error_only']),
        ))
        db.session.commit()
        sid = scan.id
    login(client, 'admin')
    resp = client.get(f'/scans/{sid}')
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert 'Options:' in body
    assert 'Errors only' in body


def snapshot(app, rid):
    with app.app_context():
        cfg = RepoConfig.query.filter_by(repo_id=rid).one()
        return (cfg.run_semgrep, cfg.run_trivy, cfg.run_gitleaks,
                cfg.run_bandit, cfg.run_osv, cfg.run_grype, cfg.severity_threshold,
                cfg.scanner_options)


@pytest.mark.parametrize('bad_option', [
    {'opt__unknown_tool__anything': 'on'},
    {'opt__bandit__severity_error_only': 'on'},
    {'opt__semgrep__not_a_real_option': 'on'},
    {'opt__semgrep__severity_error_only': '--severity ERROR'},
])
def test_invalid_option_posts_show_flash_and_save_nothing(app, bad_option):
    client = app.test_client()
    with app.app_context():
        rid = Repo.query.first().id
    login(client, 'writer')
    before = snapshot(app, rid)
    data = dict(bad_option)
    data.update({
        'csrf_token': session_csrf(client),
        'run_semgrep': 'on', 'run_trivy': 'on',
        'run_gitleaks': 'on', 'run_bandit': 'on', 'run_osv': 'on', 'run_grype': 'on',
        'severity_threshold': '0',
    })
    resp = client.post(f'/repositories/{rid}/config/save', data=data,
                       follow_redirects=True)
    assert resp.status_code == 200
    assert resp.status_code != 400
    assert b'Invalid scanner option selection' in resp.data
    assert snapshot(app, rid) == before


def test_conflicting_registry_options_are_rejected_on_save(app, monkeypatch):
    """S2: a registry-declared conflict blocks the POST and saves nothing.

    No shipped option pair conflicts (real Semgrep accepts both packs), so
    the conflict is injected into a disposable registry copy for this test.
    """
    spec = registry.get_scanner('semgrep')
    first, second = spec.options[0], spec.options[1]
    conflicted = replace(first, conflicts=(second.id,))
    monkeypatch.setattr(registry, '_REGISTRY', [
        replace(item, options=(conflicted, second) + spec.options[2:])
        if item.id == 'semgrep' else item
        for item in registry.list_scanners()
    ])

    client = app.test_client()
    with app.app_context():
        rid = Repo.query.first().id
    before = snapshot(app, rid)
    login(client, 'writer')
    body = dict(PAYLOAD, csrf_token=session_csrf(client))
    body.pop('opt__semgrep__severity_error_only', None)
    body[f'opt__semgrep__{first.id}'] = 'on'
    body[f'opt__semgrep__{second.id}'] = 'on'
    resp = client.post(f'/repositories/{rid}/config/save', data=body,
                       follow_redirects=True)
    assert snapshot(app, rid) == before
    assert resp.status_code == 200
    assert b'Invalid scanner option selection' in resp.data


def test_form_value_never_becomes_argv(app):
    # A raw form value must never be accepted as a registry option id, even
    # if a mutant bypasses validation and passes it straight to argv.
    try:
        leaked = registry.semgrep_command(
            '/repo', options=['--severity ERROR'])
    except ValueError:
        pass
    else:
        pytest.fail(f'raw form text reached argv: {leaked}')

    client = app.test_client()
    with app.app_context():
        rid = Repo.query.first().id
    login(client, 'writer')
    resp = client.post(f'/repositories/{rid}/config/save', data={
        'csrf_token': session_csrf(client),
        'run_semgrep': 'on', 'run_trivy': 'on',
        'run_gitleaks': 'on', 'run_bandit': 'on', 'run_osv': 'on', 'run_grype': 'on',
        'severity_threshold': '0',
        'opt__semgrep__severity_error_only': '--severity ERROR',
    }, follow_redirects=True)
    assert b'Invalid scanner option selection' in resp.data
    with app.app_context():
        cfg = RepoConfig.query.filter_by(repo_id=rid).one()
        assert cfg.scanner_options is None
    # Even if a mutant stored the raw value, the registry must not turn it
    # into scanner arguments.
    with pytest.raises(ValueError):
        registry.options_args('semgrep', ['--severity ERROR'])
    stored = json.loads(cfg.scanner_options or '{}')
    assert registry.semgrep_command(
        '/repo', options=stored.get('semgrep')) == [
        'semgrep', '--config', 'auto', '--json', '--quiet', '--timeout', '60',
        '/repo']


def test_duplicate_option_key_is_rejected(app):
    client = app.test_client()
    with app.app_context():
        rid = Repo.query.first().id
    login(client, 'writer')
    before = snapshot(app, rid)
    data = MultiDict([
        ('csrf_token', session_csrf(client)),
        ('run_semgrep', 'on'), ('run_trivy', 'on'),
        ('run_gitleaks', 'on'), ('run_bandit', 'on'), ('run_osv', 'on'), ('run_grype', 'on'),
        ('severity_threshold', '0'),
        ('opt__semgrep__severity_error_only', 'on'),
        ('opt__semgrep__severity_error_only', 'on'),
    ])
    resp = client.post(f'/repositories/{rid}/config/save', data=data,
                       follow_redirects=True)
    assert resp.status_code == 200
    assert b'Invalid scanner option selection' in resp.data
    assert snapshot(app, rid) == before


def test_both_semgrep_registry_packs_are_accepted(app):
    """Semgrep accepts repeated --config flags, so the packs do not conflict."""
    client = app.test_client()
    with app.app_context():
        rid = Repo.query.first().id
    login(client, 'writer')
    resp = client.post(f'/repositories/{rid}/config/save', data={
        'csrf_token': session_csrf(client),
        'run_semgrep': 'on', 'run_trivy': 'on',
        'run_gitleaks': 'on', 'run_bandit': 'on', 'run_osv': 'on', 'run_grype': 'on',
        'severity_threshold': '0',
        'opt__semgrep__pack_owasp_top_ten': 'on',
        'opt__semgrep__pack_security_audit': 'on',
    }, follow_redirects=False)
    assert resp.status_code == 302
    with app.app_context():
        cfg = RepoConfig.query.filter_by(repo_id=rid).one()
        assert json.loads(cfg.scanner_options)['semgrep'] == [
            'pack_owasp_top_ten', 'pack_security_audit']
    assert registry.semgrep_command('/repo', options=[
        'pack_owasp_top_ten', 'pack_security_audit']) == [
        'semgrep', '--config', 'auto', '--json', '--quiet', '--timeout', '60',
        '--config', 'p/owasp-top-ten', '--config', 'p/security-audit', '/repo']


def test_stale_stored_option_is_ignored_on_page_and_in_job_config(app, caplog):
    client = app.test_client()
    with app.app_context():
        rid = Repo.query.first().id
        cfg = RepoConfig.query.filter_by(repo_id=rid).one()
        cfg.scanner_options = json.dumps({
            'semgrep': ['stale_option_id', 'severity_error_only'],
            'bandit': ['min_severity_medium'],
        })
        db.session.commit()
    login(client, 'writer')
    with caplog.at_level('WARNING'):
        page = client.get(f'/repositories/{rid}/config').get_data(as_text=True)
    assert 'stale_option_id' not in page
    assert 'Errors only' in page
    assert 'Medium severity and above' in page
    with app.app_context():
        cfg = RepoConfig.query.filter_by(repo_id=rid).one()
        job_cfg = build_scan_config(cfg)
        assert job_cfg['scanner_options']['semgrep'] == ['severity_error_only']
        assert job_cfg['scanner_options']['bandit'] == ['min_severity_medium']


def test_disabled_tool_options_are_remembered_but_inactive(app):
    client = app.test_client()
    with app.app_context():
        rid = Repo.query.first().id
    login(client, 'writer')
    base = {
        'csrf_token': session_csrf(client),
        'run_semgrep': 'on', 'run_trivy': 'on',
        'run_gitleaks': 'on', 'run_bandit': 'on', 'run_osv': 'on', 'run_grype': 'on',
        'severity_threshold': '0',
        'opt__trivy__ignore_unfixed': 'on',
    }
    assert client.post(f'/repositories/{rid}/config/save', data=base,
                       follow_redirects=False).status_code == 302
    with app.app_context():
        cfg = RepoConfig.query.filter_by(repo_id=rid).one()
        assert json.loads(cfg.scanner_options)['trivy'] == ['ignore_unfixed']

    second = dict(base)
    second.pop('run_trivy')
    second.pop('opt__trivy__ignore_unfixed')
    second['csrf_token'] = session_csrf(client)
    assert client.post(f'/repositories/{rid}/config/save', data=second,
                       follow_redirects=False).status_code == 302
    with app.app_context():
        cfg = RepoConfig.query.filter_by(repo_id=rid).one()
        assert cfg.run_trivy is False
        assert json.loads(cfg.scanner_options)['trivy'] == ['ignore_unfixed']
        job_cfg = build_scan_config(cfg)
        assert 'trivy' not in job_cfg.get('scanner_options', {})


def test_read_member_page_is_disabled_and_has_no_save(app):
    client = app.test_client()
    with app.app_context():
        rid = Repo.query.first().id
    login(client, 'reader')
    page = client.get(f'/repositories/{rid}/config')
    assert page.status_code == 200
    body = page.get_data(as_text=True)
    assert 'You have read access; ask a writer to change scanner settings.' in body
    assert 'Save Configuration' not in body
    for field in ('run_semgrep', 'run_trivy', 'run_gitleaks', 'run_bandit',
                  'run_osv', 'run_grype'):
        match = re.search(r'<input[^>]*id="' + field + r'"[^>]*>', body)
        assert match and 'disabled' in match.group(0), field


def test_bandit_not_installed_checked_toggle_can_be_switched_off(app, monkeypatch):
    monkeypatch.setattr(registry, 'bandit_executable', lambda: None)
    client = app.test_client()
    with app.app_context():
        rid = Repo.query.first().id
    login(client, 'writer')
    body = client.get(f'/repositories/{rid}/config').get_data(as_text=True)
    assert 'bandit not found on PATH; see README, Installing scanners' in body
    match = re.search(r'<input[^>]*id="run_bandit"[^>]*>', body)
    assert match and 'disabled' not in match.group(0)
    assert not re.search(r'name="run_bandit"[^>]*value="on"', body)


def test_config_page_query_count_does_not_grow_with_option_rows(app, monkeypatch):
    client = app.test_client()
    with app.app_context():
        rid = Repo.query.first().id

    semgrep = registry.get_scanner('semgrep')
    extra = tuple(
        registry.ScannerOption(id=f'dummy_opt_{i}', label=f'Dummy {i}',
                               help='dummy', args=('--dummy', str(i)))
        for i in range(40))
    patched = tuple(
        registry.ScannerSpec(
            **{**vars(spec), 'options': extra} if spec.id == 'semgrep' else vars(spec))
        for spec in registry.list_scanners())
    monkeypatch.setattr(registry, '_REGISTRY', list(patched))
    login(client, 'writer')

    def count(option_ids):
        with app.app_context():
            cfg = RepoConfig.query.filter_by(repo_id=rid).one()
            cfg.scanner_options = json.dumps({'semgrep': option_ids})
            db.session.commit()
            statements = []
            def listener(conn, cursor, statement, parameters, context,
                         executemany):
                if statement.lstrip().upper().startswith('SELECT'):
                    statements.append(statement)
            event.listen(db.engine, 'before_cursor_execute', listener)
            try:
                response = client.get(f'/repositories/{rid}/config')
            finally:
                event.remove(db.engine, 'before_cursor_execute', listener)
        assert response.status_code == 200
        return len(statements)

    few = count(['severity_error_only', 'skip_test_dirs', 'dummy_opt_1'])
    many = count([f'dummy_opt_{i}' for i in range(40)])
    assert few == many, (few, many)
    assert few <= 12


def test_options_panel_and_toggle_label_are_css_only(app):
    """Fails if the CSS-only state wiring or the Enabled/Disabled label is lost."""
    from pathlib import Path

    client = app.test_client()
    with app.app_context():
        rid = Repo.query.first().id
    login(client, 'writer')
    html = client.get(f'/repositories/{rid}/config').get_data(as_text=True)

    assert 'class="scanner-toggle-input"' in html
    assert 'class="toggle-label-on">Enabled<' in html
    assert 'class="toggle-label-off">Disabled<' in html
    assert 'syncOptions' not in html

    css = (Path(__file__).resolve().parents[1]
           / 'dashboard/static/css/main.css').read_text()
    assert '.scanner-toggle-input:checked ~ .scanner-options' in css
    assert ('.scanner-toggle-input:checked ~ .scanner-card-header '
            '.toggle-label-on') in css
    assert ('.scanner-toggle-input:not(:checked) ~ .scanner-card-header '
            '.toggle-label-off') in css
