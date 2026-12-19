"""Patch 25a failing-first tests: OSV-Scanner only.

Every test is deterministic: scanner subprocesses are faked, the database is
SQLite in memory, and no real .env, PostgreSQL database or network is used.
The real OSV binary behaviour was captured in Patch 25a Phase 1.
"""
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
import types
from dataclasses import replace
from pathlib import Path

import pytest

from pipeline.scanners import registry
from pipeline.scanners.outcome import (
    FAILED, NOT_APPLICABLE, NOT_INSTALLED, PARSE_FAILED, SKIPPED, SUCCESS,
    TIMEOUT, ScannerOutcome,
)

ROOT = Path(__file__).resolve().parents[1]


def osv_runner():
    return importlib.import_module('pipeline.scanners.osv_runner')


def osv_parser():
    return importlib.import_module('pipeline.scanners.parser')


def sample_report():
    flask_vuln = {
        'id': 'PYSEC-2018-66',
        'aliases': ['CVE-2020-1234', 'CVE-2024-9999', 'GHSA-flask'],
        'summary': 'Flask vulnerability',
        'details': 'A real vulnerability in Flask.',
        'database_specific': {'severity': 'HIGH'},
        'severity': [{'type': 'CVSS_V3', 'score': 'CVSS:3.1/AV:N/AC:L'}],
        'affected': [{
            'package': {'name': 'Flask', 'ecosystem': 'PyPI'},
            'ranges': [{'events': [
                {'introduced': '0'}, {'fixed': '1.0'},
            ]}],
        }],
    }
    flask_group = {
        'ids': ['PYSEC-2018-66', 'GHSA-flask'],
        'aliases': ['CVE-2020-1234', 'CVE-2024-9999', 'GHSA-flask',
                    'PYSEC-2018-66'],
        'max_severity': '8.7',
    }
    other_vuln = {
        'id': 'GHSA-other',
        'aliases': [],
        'summary': 'Another vulnerability',
        'details': 'Another issue.',
        'database_specific': {'severity': 'MODERATE'},
        'severity': [],
        'affected': [{
            'package': {'name': 'other-lib', 'ecosystem': 'npm'},
            'ranges': [{'events': [{'fixed': '2.0'}]}],
        }],
    }
    other_group = {
        'ids': ['GHSA-other'],
        'aliases': ['GHSA-other'],
        'max_severity': '5.1',
    }
    first = {
        'source': {'path': '/home/jarvis/clone/requirements.txt',
                   'type': 'lockfile'},
        'packages': [{
            'package': {'name': 'Flask', 'version': '0.5',
                        'ecosystem': 'PyPI'},
            'vulnerabilities': [flask_vuln, other_vuln],
            'groups': [flask_group, other_group],
        }],
    }
    duplicate = {
        'source': {'path': '/home/jarvis/clone/sub/requirements.txt',
                   'type': 'unknown'},
        'packages': [{
            'package': {'name': 'flask', 'version': '0.5',
                        'ecosystem': 'PyPI'},
            'vulnerabilities': [flask_vuln],
            'groups': [flask_group],
        }],
    }
    return {'results': [first, duplicate]}


# ── Registry / command / option contract ─────────────────────────────

def test_osv_registered_as_appended_sca_entry_before_grype():
    specs = registry.list_scanners()
    assert [s.id for s in specs] == [
        'semgrep', 'trivy', 'gitleaks', 'bandit', 'osv', 'grype']
    assert [s.category for s in specs] == [
        'sast', 'sca', 'secrets', 'sast', 'sca', 'sca']
    assert [s.display_name for s in specs] == [
        'Semgrep', 'Trivy', 'Gitleaks', 'Bandit', 'OSV-Scanner', 'Grype']
    assert [s.languages for s in specs] == [
        None, None, None, frozenset({'python'}), None, None]
    assert [s.timeout_seconds for s in specs] == [300, 300, 120, 180, 300, 300]
    spec = registry.get_scanner('osv')
    assert spec is not None
    assert spec.binary == 'osv-scanner'
    assert spec.config_selectable is True
    assert registry.get_scanner('grype') is specs[-1]
    assert (ROOT / 'pipeline' / 'scanners' / 'grype_runner.py').exists()
    assert hasattr(registry, 'execute_osv')
    assert hasattr(registry, 'execute_grype')
    assert not hasattr(registry, 'run_grype')


def test_osv_default_argv_is_fixed_private_constant():
    cmd = registry.osv_command('/repo', '/private/osv.json', '/private/empty.toml')
    assert cmd == [
        'osv-scanner', 'scan', 'source', '--format', 'json',
        '--output-file', '/private/osv.json', '--config', '/private/empty.toml',
        '--no-ignore', '--recursive', '/repo',
    ]
    assert '--allow-no-lockfiles' not in cmd
    assert '--offline' not in cmd
    assert '--all-vulns' not in cmd
    assert cmd[-1] == '/repo'


def test_osv_options_are_constant_fragments_and_recursive_is_fixed():
    ids = [o.id for o in registry.get_scanner('osv').options]
    assert ids == ['allow_no_lockfiles', 'all_vulns']
    assert registry.options_args('osv', [
        'allow_no_lockfiles', 'all_vulns']) == [
        '--allow-no-lockfiles', '--all-vulns']
    assert registry.osv_command('/repo', '/out.json', '/cfg.toml', options=[
        'all_vulns']) == [
        'osv-scanner', 'scan', 'source', '--format', 'json',
        '--output-file', '/out.json', '--config', '/cfg.toml',
        '--no-ignore', '--recursive', '--all-vulns', '/repo']
    by_id = {o.id: o for o in registry.get_scanner('osv').options}
    assert 'offline_cached_db' not in by_id
    with pytest.raises(ValueError):
        registry.options_args('osv', ['recursive'])
    with pytest.raises(ValueError):
        registry.options_args('osv', ['--allow-no-lockfiles'])


# ── Runner outcomes ──────────────────────────────────────────────────

def fake_run_capturing(monkeypatch, runner, report=None, rc=0, stderr='',
                       exc=None):
    seen = {}

    def fake(cmd, timeout, cwd, env=None):
        seen.update(cmd=list(cmd), timeout=timeout, cwd=cwd, env=env)
        cfg = cmd[cmd.index('--config') + 1]
        seen['cfg_path'] = cfg
        with open(cfg, 'rb') as handle:
            seen['cfg_bytes'] = handle.read()
        seen['cfg_mode'] = os.stat(cfg).st_mode & 0o777
        if report is not None:
            out = cmd[cmd.index('--output-file') + 1]
            with open(out, 'w', encoding='utf-8') as handle:
                json.dump(report, handle)
        if exc is not None:
            raise exc
        return types.SimpleNamespace(returncode=rc, stdout='', stderr=stderr)

    monkeypatch.setattr(runner, 'run_capped', fake)
    return seen


def test_osv_rc1_valid_report_is_success_from_private_dir(tmp_path, monkeypatch):
    runner = osv_runner()
    repo = tmp_path / 'repo'
    repo.mkdir()
    (repo / 'osv-scanner.toml').write_text('[[IgnoredVulns]]\n', encoding='utf-8')
    report = sample_report()
    seen = fake_run_capturing(monkeypatch, runner, report=report, rc=1,
                              stderr='found vulnerabilities')

    outcome = runner.execute_osv(str(repo))

    assert outcome.status == SUCCESS
    assert outcome.exit_code == 1
    assert outcome.findings == report['results']
    assert seen['cmd'] == [
        'osv-scanner', 'scan', 'source', '--format', 'json',
        '--output-file', os.path.join(seen['cwd'], 'osv.json'),
        '--config', seen['cfg_path'], '--no-ignore', '--recursive', str(repo),
    ]
    assert seen['timeout'] == 300
    assert seen['cfg_bytes'] == b''
    assert seen['cfg_mode'] == 0o600
    assert os.path.dirname(seen['cfg_path']) == seen['cwd']
    assert os.path.commonpath([seen['cwd'], str(repo)]) != str(repo)
    assert not os.path.exists(seen['cwd'])
    assert sorted(p.name for p in repo.iterdir()) == ['osv-scanner.toml']


def test_osv_rc0_empty_report_is_success(tmp_path, monkeypatch):
    runner = osv_runner()
    fake_run_capturing(monkeypatch, runner, report={'results': []}, rc=0)
    outcome = runner.execute_osv(str(tmp_path))
    assert outcome.status == SUCCESS
    assert outcome.findings == []
    assert outcome.exit_code == 0


def test_osv_no_sources_rc128_is_not_applicable(tmp_path, monkeypatch):
    runner = osv_runner()
    fake_run_capturing(monkeypatch, runner, rc=128,
                       stderr='No package sources found, --help for usage information.')
    outcome = runner.execute_osv(str(tmp_path))
    assert outcome.status == NOT_APPLICABLE
    assert outcome.findings == []
    assert outcome.exit_code == 128


def test_osv_extraction_error_is_never_not_applicable(tmp_path, monkeypatch):
    runner = osv_runner()
    fake_run_capturing(monkeypatch, runner, rc=128,
                       stderr="Error during extraction: invalid character 'h'")
    first = runner.execute_osv(str(tmp_path))
    assert first.status in (FAILED, PARSE_FAILED)
    assert first.status != NOT_APPLICABLE

    fake_run_capturing(monkeypatch, runner, report={'results': []}, rc=127,
                       stderr='Error during extraction: could not extract')
    second = runner.execute_osv(str(tmp_path))
    assert second.status in (FAILED, PARSE_FAILED)
    assert second.status != NOT_APPLICABLE
    assert second.findings == []


def test_osv_bad_report_is_parse_failed(tmp_path, monkeypatch):
    runner = osv_runner()
    fake_run_capturing(monkeypatch, runner, report={'not_results': []}, rc=1)
    first = runner.execute_osv(str(tmp_path))
    assert first.status == PARSE_FAILED
    assert first.findings == []

    seen = {}

    def bad_json(cmd, timeout, cwd, env=None):
        seen['cwd'] = cwd
        out = cmd[cmd.index('--output-file') + 1]
        with open(out, 'w', encoding='utf-8') as handle:
            handle.write('{not json')
        return types.SimpleNamespace(returncode=1, stdout='', stderr='')

    monkeypatch.setattr(runner, 'run_capped', bad_json)
    second = runner.execute_osv(str(tmp_path))
    assert second.status == PARSE_FAILED


@pytest.mark.parametrize(('exc_kind', 'expected'), [
    ('timeout', TIMEOUT),
    ('cap', FAILED),
])
def test_osv_timeout_and_caps_are_explicit(tmp_path, monkeypatch, exc_kind,
                                           expected):
    runner = osv_runner()
    if exc_kind == 'timeout':
        exc = subprocess.TimeoutExpired('osv-scanner', 300)
    else:
        exc = runner.OutputTooLarge('captured output cap exceeded: 1')
    fake_run_capturing(monkeypatch, runner, exc=exc)
    outcome = runner.execute_osv(str(tmp_path))
    assert outcome.status == expected
    assert outcome.findings == []


def test_osv_missing_binary_message_matches_patch23(tmp_path, monkeypatch):
    runner = osv_runner()
    monkeypatch.setattr(registry.shutil, 'which', lambda name: None)
    outcome = runner.execute_osv(str(tmp_path))
    assert outcome.status == NOT_INSTALLED
    assert outcome.error == 'osv not found on PATH; see README, Installing scanners'


# ── Parser ───────────────────────────────────────────────────────────

def test_normalize_osv_folds_duplicate_advisories_and_canonicalizes_id():
    parser = osv_parser()
    findings = parser.normalize_osv(sample_report()['results'])
    assert len(findings) == 2
    by_id = {f['rule_id']: f for f in findings}
    assert set(by_id) == {'CVE-2020-1234', 'GHSA-other'}
    flask = by_id['CVE-2020-1234']
    assert set(flask) == {
        'tool', 'rule_id', 'file_path', 'line_number', 'message',
        'raw_severity', 'normalized_severity',
    }
    assert flask['tool'] == 'osv'
    assert flask['file_path'] == 'flask'
    assert flask['line_number'] is None
    assert flask['raw_severity'] == 'HIGH'
    assert flask['normalized_severity'] == pytest.approx(8.7)
    assert '0.5' in flask['message']
    assert '1.0' in flask['message']
    assert 'requirements.txt' in flask['message']
    assert '/home/jarvis' not in flask['message']
    assert 'aliases' not in flask


def test_normalize_osv_package_name_rules():
    parser = osv_parser()
    fn = parser.normalize_package_name
    assert fn('Pillow', 'PyPI') == 'pillow'
    assert fn('zope.interface', 'PyPI') == 'zope-interface'
    assert fn('My_Package', 'PyPI') == 'my-package'
    assert fn('@Babel/Traverse', 'npm') == '@babel/traverse'
    assert fn('org.apache.logging.log4j:log4j-core', 'Maven') == (
        'org.apache.logging.log4j:log4j-core')


def test_osv_maven_name_keeps_group_and_artifact():
    parser = osv_parser()
    raw = [{
        'source': {'path': '/tmp/pom.xml', 'type': 'lockfile'},
        'packages': [{
            'package': {'name': 'org.apache.logging.log4j:log4j-core',
                        'version': '2.14.1', 'ecosystem': 'Maven'},
            'vulnerabilities': [{
                'id': 'CVE-2021-44228', 'aliases': [],
                'summary': 'Log4Shell', 'details': 'bad',
                'database_specific': {'severity': 'CRITICAL'},
                'affected': [],
            }],
            'groups': [{
                'ids': ['CVE-2021-44228'], 'aliases': ['CVE-2021-44228'],
                'max_severity': '10.0',
            }],
        }],
    }]
    findings = parser.normalize_osv(raw)
    assert len(findings) == 1
    assert findings[0]['file_path'] == 'org.apache.logging.log4j:log4j-core'
    assert findings[0]['rule_id'] == 'CVE-2021-44228'


# ── Engine / dedupe ──────────────────────────────────────────────────

def test_osv_options_only_reach_enabled_osv(monkeypatch, tmp_path):
    from pipeline import scan_engine as engine
    calls = []

    def fake_osv(path, options=None):
        calls.append(options)
        return ScannerOutcome('osv', SUCCESS)

    monkeypatch.setattr(engine, '_SCANNERS', (
        ('osv', 'run_osv', fake_osv, lambda raw: raw),
    ))
    config = {'run_osv': True,
              'scanner_options': {'osv': ['all_vulns']}}
    result = engine.run_scanners_detailed(str(tmp_path), config)
    assert calls == [['all_vulns']]
    assert result.options_used == {'osv': ['all_vulns']}
    assert result.outcomes['osv'].status == SUCCESS

    calls.clear()
    disabled = dict(config, run_osv=False)
    result = engine.run_scanners_detailed(str(tmp_path), disabled)
    assert calls == []
    assert result.outcomes['osv'].status == SKIPPED


def test_all_not_applicable_run_is_failed_with_message():
    from pipeline import scan_engine as engine
    result = engine.ScanRunResult(outcomes={
        'osv': ScannerOutcome('osv', NOT_APPLICABLE),
        'bandit': ScannerOutcome('bandit', NOT_APPLICABLE),
    })
    assert result.assessed_outcomes == []
    assert result.overall_status == engine.SCAN_FAILED
    assert result.overall_message == engine.NO_SCANNER_APPLIED_MESSAGE


def test_sca_dedupe_normalizes_names_but_not_different_packages():
    from pipeline.dedupe import plan_duplicates
    findings = [
        types.SimpleNamespace(id=1, tool='osv', file_path='Pillow',
                              rule_id='CVE-2024-0001', normalized_severity=7.0,
                              duplicate_of_id=None, line_number=None, cwe=None),
        types.SimpleNamespace(id=2, tool='trivy', file_path='pillow',
                              rule_id='CVE-2024-0001', normalized_severity=9.0,
                              duplicate_of_id=None, line_number=None, cwe=None),
        types.SimpleNamespace(id=3, tool='osv', file_path='requests',
                              rule_id='CVE-2024-0001', normalized_severity=6.0,
                              duplicate_of_id=None, line_number=None, cwe=None),
    ]
    plan = plan_duplicates(findings)
    assert plan.get(1) == 2
    assert 3 not in plan


def test_maven_sca_names_stay_unlinked_across_tools(monkeypatch):
    from pipeline.dedupe import plan_duplicates
    specs = (types.SimpleNamespace(id='osv', category='sca'),
             types.SimpleNamespace(id='sca_other', category='sca'))
    monkeypatch.setattr(registry, 'list_scanners', lambda: specs)
    findings = [
        types.SimpleNamespace(
            id=1, tool='osv', file_path='org.apache.logging.log4j:log4j-core',
            rule_id='CVE-2021-44228', normalized_severity=10.0,
            duplicate_of_id=None, line_number=None, cwe=None),
        types.SimpleNamespace(
            id=2, tool='sca_other', file_path='log4j-core',
            rule_id='CVE-2021-44228', normalized_severity=10.0,
            duplicate_of_id=None, line_number=None, cwe=None),
    ]
    assert plan_duplicates(findings) == {}


# ── Config / model / schema ──────────────────────────────────────────

def test_scan_config_includes_osv_run_field_and_options():
    from pipeline.scan_config import (
        SCANNER_RUN_FIELDS, any_scanner_enabled, build_scan_config,
    )
    assert 'run_osv' in SCANNER_RUN_FIELDS
    cfg = build_scan_config(None)
    assert cfg['run_osv'] is True
    assert any_scanner_enabled({'run_osv': True}) is True
    assert build_scan_config({'run_osv': False})['run_osv'] is False
    stored = build_scan_config({
        'run_osv': True,
        'scanner_options': {'osv': ['allow_no_lockfiles', 'bogus']},
    })
    assert stored['scanner_options'] == {'osv': ['allow_no_lockfiles']}


def test_repo_config_model_has_non_null_osv_flag():
    from shared.models import RepoConfig
    column = RepoConfig.__table__.c.run_osv
    assert column.type.python_type is bool
    assert column.nullable is False
    assert column.default.arg is True
    assert 'true' in str(column.server_default.arg).lower()


def test_schema_upgrade_adds_run_osv_additively():
    from shared import schema
    assert 'run_osv' in schema.REPO_CONFIGS_UPGRADE_COLUMNS
    sql = schema._repo_config_add_column_sql(
        types.SimpleNamespace(dialect=types.SimpleNamespace(
            name='sqlite', identifier_preparer=types.SimpleNamespace(
                quote=lambda name: f'"{name}"'))),
        'repo_configs', 'run_osv', 'BOOLEAN')
    assert sql == 'ALTER TABLE "repo_configs" ADD COLUMN "run_osv" BOOLEAN NOT NULL DEFAULT 1'


# ── Routes / templates ───────────────────────────────────────────────

@pytest.fixture
def app(monkeypatch):
    from dashboard.app import create_app
    from shared.models import Group, GroupMember, Repo, RepoConfig, User, db
    monkeypatch.setenv('DATABASE_URL', 'sqlite:///:memory:')
    monkeypatch.setenv('SECRET_KEY', 'patch25a-test-secret')
    application = create_app()
    application.config['TESTING'] = True
    with application.app_context():
        db.drop_all()
        db.create_all()
        admin = User(username='admin', is_admin=True)
        admin.set_password('password123')
        reader = User(username='reader', is_admin=False)
        reader.set_password('password123')
        db.session.add_all([admin, reader])
        db.session.commit()
        group = Group(owner_id=admin.id, name='team', name_key='team')
        db.session.add(group)
        db.session.commit()
        db.session.add_all([
            GroupMember(group_id=group.id, user_id=admin.id,
                        role='manage', is_owner=True),
            GroupMember(group_id=group.id, user_id=reader.id,
                        role='read', is_owner=False),
        ])
        repo = Repo(name='r1', github_url='https://github.com/o/r1.git',
                    group_id=group.id)
        db.session.add(repo)
        db.session.commit()
        values = dict(repo_id=repo.id, run_semgrep=True, run_trivy=True,
                      run_gitleaks=True, run_bandit=True,
                      severity_threshold=0.0)
        if hasattr(RepoConfig, 'run_osv'):
            values['run_osv'] = True
        db.session.add(RepoConfig(**values))
        db.session.commit()
    yield application


def login(client, username):
    page = client.get('/login')
    token = re.search(r'name="csrf_token" value="([^"]+)"',
                      page.get_data(as_text=True)).group(1)
    response = client.post('/login', data={
        'username': username, 'password': 'password123', 'csrf_token': token,
    })
    assert response.status_code == 302
    with client.session_transaction() as sess:
        return sess['_dg_csrf_token']


def repo_id(app):
    from shared.models import Repo
    with app.app_context():
        return Repo.query.first().id


def test_config_page_has_osv_card_options_before_grype(app):
    client = app.test_client()
    csrf = login(client, 'admin')
    rid = repo_id(app)
    body = client.get(f'/repositories/{rid}/config').get_data(as_text=True)
    assert 'id="run_osv"' in body
    assert 'name="run_osv"' in body
    assert 'OSV-SCANNER' in body
    assert 'id="opt__osv__allow_no_lockfiles"' in body
    assert 'id="opt__osv__offline_cached_db"' not in body
    assert 'id="opt__osv__all_vulns"' in body
    assert 'id="run_grype"' in body
    assert csrf


def test_save_route_reads_osv_flag_and_options(app):
    from pipeline.scan_config import build_scan_config
    from shared.models import RepoConfig, db
    client = app.test_client()
    csrf = login(client, 'admin')
    rid = repo_id(app)
    response = client.post(f'/repositories/{rid}/config/save', data={
        'csrf_token': csrf, 'run_osv': 'on', 'severity_threshold': '0',
        'opt__osv__all_vulns': 'on',
    })
    assert response.status_code == 302
    with app.app_context():
        cfg = RepoConfig.query.filter_by(repo_id=rid).one()
        assert cfg.run_osv is True
        assert json.loads(cfg.scanner_options) == {'osv': ['all_vulns']}
        assert build_scan_config(cfg)['scanner_options'] == {
            'osv': ['all_vulns']}
        db.session.rollback()


def test_s7_accepts_osv_only_and_rejects_all_off(app):
    from shared.models import RepoConfig
    client = app.test_client()
    csrf = login(client, 'admin')
    rid = repo_id(app)
    assert client.post(f'/repositories/{rid}/config/save', data={
        'csrf_token': csrf, 'run_osv': 'on', 'severity_threshold': '0',
    }).status_code == 302
    with app.app_context():
        assert RepoConfig.query.filter_by(repo_id=rid).one().run_osv is True

    response = client.post(f'/repositories/{rid}/config/save', data={
        'csrf_token': csrf, 'severity_threshold': '0',
    }, follow_redirects=True)
    assert b'At least one scanner must be enabled' in response.data


def test_read_member_osv_toggle_is_disabled(app):
    client = app.test_client()
    login(client, 'reader')
    rid = repo_id(app)
    body = client.get(f'/repositories/{rid}/config').get_data(as_text=True)
    assert 'You have read access' in body
    match = re.search(r'<input[^>]*id="run_osv"[^>]*>', body)
    assert match and 'disabled' in match.group(0)
    assert 'Save Configuration' not in body


def test_form_value_never_becomes_osv_argv(app):
    from shared.models import RepoConfig
    assert registry.get_scanner('osv') is not None
    with pytest.raises(ValueError):
        registry.options_args('osv', ['--config /etc/passwd'])
    client = app.test_client()
    csrf = login(client, 'admin')
    rid = repo_id(app)
    response = client.post(f'/repositories/{rid}/config/save', data={
        'csrf_token': csrf, 'run_semgrep': 'on', 'run_osv': 'on',
        'opt__osv__all_vulns': '--all-vulns',
        'severity_threshold': '0',
    }, follow_redirects=True)
    assert b'Invalid scanner option selection' in response.data
    with app.app_context():
        cfg = RepoConfig.query.filter_by(repo_id=rid).one()
        assert cfg.scanner_options is None


def _seed_scan(app, *, osv_status='success', options=None):
    from datetime import datetime
    from shared.models import (Finding, PostureScore, Repo, Scan,
                               ScanScannerRun, db)
    with app.app_context():
        repo = Repo.query.first()
        scan = Scan(repo_id=repo.id, commit_hash='a' * 40,
                    status='completed', started_at=datetime(2026, 11, 30),
                    completed_at=datetime(2026, 11, 30, 0, 1))
        db.session.add(scan)
        db.session.flush()
        db.session.add(Finding(
            scan_id=scan.id, tool='osv', rule_id='CVE-2024-0001',
            file_path='pillow', message='OSV finding', raw_severity='HIGH',
            normalized_severity=7.5, confidence_label='Confirmed',
            confidence_score=8.0,
        ))
        db.session.add(ScanScannerRun(
            scan_id=scan.id, scanner='osv', status=osv_status,
            error_message=None, exit_code=1 if osv_status == 'success' else 128,
            duration_seconds=1.2, finding_count=1,
            raw_finding_count=1 if osv_status == 'success' else None,
            options_used=json.dumps(options) if options else None,
        ))
        db.session.add(PostureScore(scan_id=scan.id, repo_id=repo.id, score=8.0))
        db.session.commit()
        return scan.id


def test_scan_detail_has_osv_row_and_options_label(app):
    client = app.test_client()
    login(client, 'admin')
    sid = _seed_scan(app, options=['all_vulns'])
    body = client.get(f'/scans/{sid}').get_data(as_text=True)
    assert 'OSV' in body
    assert 'Completed' in body
    assert 'Include all vulnerabilities' in body
    assert 'tool-osv' in body
    assert 'scan-incomplete-warning' not in body


def test_not_applicable_osv_row_is_neutral_in_scan_detail(app):
    client = app.test_client()
    login(client, 'admin')
    sid = _seed_scan(app, osv_status='not_applicable')
    body = client.get(f'/scans/{sid}').get_data(as_text=True)
    assert 'Not applicable' in body
    assert 'scan-incomplete-warning' not in body


def test_findings_filter_and_repo_card_accept_osv(app):
    client = app.test_client()
    login(client, 'admin')
    sid = _seed_scan(app)
    body = client.get(f'/findings?tool=osv&scan_id={sid}').get_data(as_text=True)
    assert 'value="osv"' in body
    assert 'tool-osv' in body
    repos = client.get('/repositories').get_data(as_text=True)
    assert 'tool-osv' in repos
    assert 'OSV' in repos


def test_csv_and_pdf_exports_include_osv(monkeypatch, app):
    from reportlab import rl_config
    monkeypatch.setattr(rl_config, 'pageCompression', 0)
    client = app.test_client()
    login(client, 'admin')
    sid = _seed_scan(app, options=['all_vulns'])
    csv_response = client.get(f'/export/csv/{sid}')
    assert csv_response.status_code == 200
    assert b'OSV' in csv_response.data
    assert b'CVE-2024-0001' in csv_response.data
    pdf_response = client.get(f'/export/pdf/{sid}')
    assert pdf_response.status_code == 200
    assert pdf_response.data.startswith(b'%PDF')
    assert b'OSV' in pdf_response.data


def test_css_has_theme_aware_osv_badge():
    css = (ROOT / 'dashboard' / 'static' / 'css' / 'main.css').read_text(
        encoding='utf-8')
    match = re.search(r'\.tool-osv\s*\{([^}]*)\}', css)
    assert match
    assert 'var(--' in match.group(1)


def test_readme_documents_osv_before_grype():
    readme = (ROOT / 'README.md').read_text(encoding='utf-8')
    assert 'osv-scanner --version' in readme
    assert '--recursive' in readme
    assert '--no-ignore' in readme
    assert 'CVE alias' in readme
    assert 'XDG_CACHE_HOME' in readme
    assert 'grype' in readme.lower()
