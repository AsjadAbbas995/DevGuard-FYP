"""Patch 25b failing-first tests for the sixth registry scanner, Grype only.

All tests use SQLite or mocked subprocesses. No .env file, PostgreSQL database,
scanner download or repository-controlled option value is used.
"""
import importlib
import json
import os
import re
import types
from pathlib import Path

import pytest

from pipeline.scanners import parser as parser_module
from pipeline.scanners import registry
from pipeline.scan_config import (
    SCANNER_RUN_FIELDS, build_scan_config, normalize_scanner_options,
)
from tests.test_patch25a_osv import app, login, repo_id  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]

SIX_IDS = ['semgrep', 'trivy', 'gitleaks', 'bandit', 'osv', 'grype']
SIX_CATEGORIES = ['sast', 'sca', 'secrets', 'sast', 'sca', 'sca']
SIX_NAMES = ['Semgrep', 'Trivy', 'Gitleaks', 'Bandit', 'OSV-Scanner', 'Grype']
SIX_TIMEOUTS = [300, 300, 120, 180, 300, 300]


def grype_module():
    return importlib.import_module('pipeline.scanners.grype_runner')


def match(vuln_id, related=(), name='flask', purl='pkg:pypi/flask@1.0',
          language='python', severity='HIGH', versions=None, source='requirements.txt'):
    return {
        'vulnerability': {
            'id': vuln_id,
            'severity': severity,
            'description': 'A dependency advisory',
            'fix': {'state': 'fixed', 'versions': versions or []},
        },
        'relatedVulnerabilities': [{'id': value} for value in related],
        'artifact': {
            'name': name,
            'version': '1.0',
            'purl': purl,
            'language': language,
            'type': language,
        },
        'locations': [{'path': source}],
    }


def fake_grype(monkeypatch, *, report=None, rc=0, stderr='', status='valid',
               exc=None, status_exc=None):
    """Patch runner.run_capped and return captured calls."""
    calls = []
    runner = grype_module()

    def fake(cmd, timeout, cwd, env=None):
        calls.append({
            'cmd': list(cmd), 'timeout': timeout, 'cwd': cwd,
            'env': dict(env) if env is not None else None,
        })
        if len(cmd) >= 3 and cmd[1] == 'db' and cmd[2] == 'status':
            if status_exc is not None:
                raise status_exc
            if status == 'missing':
                return types.SimpleNamespace(
                    returncode=1, stdout='Status: invalid\n',
                    stderr='[0000] ERROR database does not exist\n')
            if status == 'invalid':
                return types.SimpleNamespace(
                    returncode=1, stdout='Status: invalid\n',
                    stderr='[0000] ERROR database is corrupt\n')
            return types.SimpleNamespace(
                returncode=0, stdout='Status: valid\n', stderr='')
        config = cmd[cmd.index('-c') + 1]
        calls[-1]['config_path'] = config
        with open(config, 'rb') as handle:
            calls[-1]['config_bytes'] = handle.read()
        calls[-1]['config_mode'] = os.stat(config).st_mode & 0o777
        if report is not None:
            out = cmd[cmd.index('--file') + 1]
            with open(out, 'w', encoding='utf-8') as handle:
                json.dump(report, handle)
        if exc is not None:
            raise exc
        return types.SimpleNamespace(returncode=rc, stdout='', stderr=stderr)

    monkeypatch.setattr(runner, 'run_capped', fake)
    return calls


# ── Registry, command and option contract ─────────────────────────────

def test_grype_registered_as_appended_sca_entry():
    specs = registry.list_scanners()
    assert [s.id for s in specs] == SIX_IDS
    assert [s.category for s in specs] == SIX_CATEGORIES
    assert [s.display_name for s in specs] == SIX_NAMES
    assert [s.languages for s in specs] == [
        None, None, None, frozenset({'python'}), None, None]
    assert [s.timeout_seconds for s in specs] == SIX_TIMEOUTS
    spec = registry.get_scanner('grype')
    assert spec is not None
    assert spec.binary == 'grype'
    assert spec.config_selectable is True
    assert spec.command is registry.grype_command
    assert spec.run is registry.execute_grype
    assert spec.parse is parser_module.normalize_grype
    assert hasattr(registry, 'execute_grype')


def test_grype_default_argv_is_fixed_private_constant():
    cmd = registry.grype_command(
        '/repo', '/private/grype.json', '/private/empty.yaml')
    assert cmd == [
        'grype', 'dir:/repo', '-o', 'json', '--file', '/private/grype.json',
        '-c', '/private/empty.yaml',
    ]
    assert '--by-cve' not in cmd
    assert '--only-fixed' not in cmd
    assert '--fail-on' not in cmd
    assert cmd[1] == 'dir:/repo'


def test_grype_options_are_constant_fragments_and_conflict_rejected():
    ids = [o.id for o in registry.get_scanner('grype').options]
    assert ids == ['by_cve', 'only_fixed', 'only_not_fixed']
    assert registry.options_args('grype', ['by_cve', 'only_fixed']) == [
        '--by-cve', '--only-fixed']
    assert registry.grype_command(
        '/repo', '/out.json', '/cfg.yaml', options=['by_cve']) == [
        'grype', 'dir:/repo', '-o', 'json', '--file', '/out.json',
        '-c', '/cfg.yaml', '--by-cve']
    with pytest.raises(ValueError):
        registry.options_args('grype', ['only_fixed', 'only_not_fixed'])
    with pytest.raises(ValueError):
        registry.options_args('grype', ['--by-cve'])
    with pytest.raises(ValueError):
        registry.options_args('grype', ['--fail-on high'])


# ── Runner outcomes and security ──────────────────────────────────────

def test_grype_success_uses_private_empty_config_and_allowlisted_env(
        tmp_path, monkeypatch):
    report = {'matches': [match('CVE-2024-0001')]}
    calls = fake_grype(monkeypatch, report=report, rc=0)
    monkeypatch.setenv('GRYPE_TEST_SECRET', 'must-not-leak')
    monkeypatch.setenv('HOME', str(tmp_path / 'home'))

    outcome = grype_module().execute_grype('/clone')
    assert outcome.status == 'success'
    assert outcome.findings == report['matches']
    assert outcome.exit_code == 0
    scan = calls[-1]
    assert scan['cwd'] != '/clone'
    assert os.path.basename(scan['cwd']).startswith('devguard_grype_')
    assert os.path.dirname(scan['config_path']) == scan['cwd']
    assert scan['config_bytes'] == b''
    assert scan['config_mode'] == 0o600
    assert scan['env'] is not None
    assert 'GRYPE_TEST_SECRET' not in scan['env']
    assert 'SECRET_KEY' not in scan['env']
    assert '--fail-on' not in scan['cmd']
    assert calls[0]['cmd'] == ['grype', 'db', 'status']


def test_grype_missing_db_fails_before_any_download(tmp_path, monkeypatch):
    calls = fake_grype(
        monkeypatch, status='missing',
        report={'matches': []}, rc=0)
    outcome = grype_module().execute_grype('/clone')
    assert outcome.status == 'failed'
    assert outcome.error == (
        'Grype vulnerability database is not installed; run '
        '`grype db update` once (see README, Installing scanners)')
    assert len(calls) == 1
    assert calls[0]['cmd'] == ['grype', 'db', 'status']


def test_grype_invalid_db_is_reported_as_corruption(tmp_path, monkeypatch):
    calls = fake_grype(monkeypatch, status='invalid')
    outcome = grype_module().execute_grype('/clone')
    assert outcome.status == 'failed'
    assert 'invalid' in outcome.error.lower()
    assert 'grype db update' in outcome.error
    assert len(calls) == 1


def test_grype_db_status_exit_code_is_the_usability_decision(monkeypatch):
    calls = []
    runner = grype_module()

    def fake(cmd, timeout, cwd, env=None):
        calls.append(list(cmd))
        if cmd[1:3] == ['db', 'status']:
            return types.SimpleNamespace(
                returncode=1, stdout='Status: valid\n',
                stderr='[0000] ERROR database is corrupt\n')
        raise AssertionError('a scan must not start after a non-zero DB status')

    monkeypatch.setattr(runner, 'run_capped', fake)
    result = runner.execute_grype('/clone')
    assert result.status == 'failed'
    assert 'invalid or corrupt' in result.error
    assert calls == [['grype', 'db', 'status']]


def test_grype_empty_matches_is_success_with_zero_findings(monkeypatch):
    fake_grype(monkeypatch, report={'matches': []}, rc=0)
    outcome = grype_module().execute_grype('/clone')
    assert outcome.status == 'success'
    assert outcome.findings == []
    assert outcome.exit_code == 0


def test_grype_unexpected_exit_code_is_failed(monkeypatch):
    fake_grype(monkeypatch, report={'matches': []}, rc=2,
               stderr='[0000] ERROR bad invocation')
    outcome = grype_module().execute_grype('/clone')
    assert outcome.status == 'failed'
    assert 'exit code 2' in outcome.error
    assert '[0000] ERROR bad invocation' in outcome.error


def test_grype_malformed_report_is_parse_failed(monkeypatch):
    calls = fake_grype(monkeypatch)
    runner = grype_module()

    def fake(cmd, timeout, cwd, env=None):
        if cmd[1:3] == ['db', 'status']:
            return types.SimpleNamespace(
                returncode=0, stdout='Status: valid\n', stderr='')
        out = cmd[cmd.index('--file') + 1]
        with open(out, 'w', encoding='utf-8') as handle:
            handle.write('{not json')
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')

    monkeypatch.setattr(runner, 'run_capped', fake)
    outcome = runner.execute_grype('/clone')
    assert outcome.status == 'parse_failed'
    assert 'invalid JSON' in outcome.error


def test_grype_timeout_and_missing_binary_outcomes(monkeypatch):
    calls = fake_grype(monkeypatch, status_exc=subprocess_timeout())
    outcome = grype_module().execute_grype('/clone')
    assert outcome.status == 'failed'
    assert 'db status' in outcome.error
    assert 'timed out after 60s' in outcome.error
    assert len(calls) == 1
    assert calls[0]['cmd'] == ['grype', 'db', 'status']

    runner = grype_module()
    monkeypatch.setattr(runner, 'run_capped', lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError()))
    missing = runner.execute_grype('/clone')
    assert missing.status == 'not_installed'
    assert missing.error == 'grype not found on PATH; see README, Installing scanners'


def subprocess_timeout():
    import subprocess
    return subprocess.TimeoutExpired(['grype', 'db', 'status'], 60)


def test_hostile_repo_config_cannot_suppress_grype_findings(tmp_path, monkeypatch):
    repo = tmp_path / 'clone'
    repo.mkdir()
    (repo / '.grype.yaml').write_text(
        'ignore:\n  - vulnerability: CVE-2024-0001\n', encoding='utf-8')
    report = {'matches': [match('CVE-2024-0001')]}
    calls = fake_grype(monkeypatch, report=report, rc=0)
    outcome = grype_module().execute_grype(str(repo))
    assert outcome.status == 'success'
    assert len(outcome.findings) == 1
    scan = calls[-1]
    cfg = Path(scan['config_path'])
    assert repo not in cfg.parents
    assert scan['config_bytes'] == b''
    assert os.path.basename(scan['cwd']).startswith('devguard_grype_')


def test_stored_grype_options_reach_argv_and_unknown_ids_are_dropped(monkeypatch):
    fake_grype(monkeypatch, report={'matches': []}, rc=0)
    stored = build_scan_config({
        'run_grype': True,
        'scanner_options': json.dumps({
            'grype': ['--by-cve', 'by_cve', 'only_fixed'],
        }),
    })
    assert stored['scanner_options'] == {'grype': ['by_cve', 'only_fixed']}
    calls = fake_grype(monkeypatch, report={'matches': []}, rc=0)
    outcome = grype_module().execute_grype(
        '/clone', options=stored['scanner_options']['grype'])
    assert outcome.status == 'success'
    cmd = calls[-1]['cmd']
    assert cmd[-2:] == ['--by-cve', '--only-fixed']
    assert '--by-cve --by-cve' not in ' '.join(cmd)


# ── Parser decisions ──────────────────────────────────────────────────

def test_grype_rule_id_is_smallest_cve_among_primary_and_related():
    findings = parser_module.normalize_grype([
        match('CVE-2024-9999', ['GHSA-xxxx-yyyy-zzzz', 'CVE-2022-0001']),
    ])
    assert len(findings) == 1
    assert findings[0]['rule_id'] == 'CVE-2022-0001'
    assert findings[0]['tool'] == 'grype'
    assert findings[0]['file_path'] == 'flask'


def test_grype_ghsa_primary_uses_cve_alias_and_falls_back_to_primary():
    findings = parser_module.normalize_grype([
        match('GHSA-aaaa-bbbb-cccc', ['CVE-2023-1234']),
        match('GHSA-dddd-eeee-ffff', ['GHSA-1111-2222-3333']),
    ])
    assert [f['rule_id'] for f in findings] == [
        'CVE-2023-1234', 'GHSA-dddd-eeee-ffff']


def test_grype_maven_name_uses_group_artifact_from_purl():
    findings = parser_module.normalize_grype([
        match('CVE-2021-44228', name='log4j-core',
              purl='pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
              language='java'),
    ])
    assert findings[0]['file_path'] == 'org.apache.logging.log4j:log4j-core'


def test_grype_maven_purl_strips_version_qualifiers_and_decodes():
    findings = parser_module.normalize_grype([
        match('CVE-2021-44228', name='log4j-core',
              purl='pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar',
              language='java'),
        match('CVE-2021-45046', name='log4j-core',
              purl='pkg:maven/org.apache.logging%2Elog4j/log4j-core@2.14.1?classifier=sources',
              language='java'),
    ])
    assert [f['file_path'] for f in findings] == [
        'org.apache.logging.log4j:log4j-core',
        'org.apache.logging.log4j:log4j-core']
    assert [f['rule_id'] for f in findings] == [
        'CVE-2021-44228', 'CVE-2021-45046']


def test_grype_python_name_is_normalized_and_duplicates_folded():
    raw = [
        match('CVE-2024-0001', name='Flask_PyYAML',
              purl='pkg:pypi/Flask_PyYAML@1.0', source='requirements.txt'),
        match('CVE-2024-0001', ['GHSA-xxxx-yyyy-zzzz'], name='flask-pyyaml',
              purl='pkg:pypi/flask-pyyaml@1.0', source='nested/requirements.txt'),
    ]
    findings = parser_module.normalize_grype(raw)
    assert len(findings) == 1
    assert findings[0]['file_path'] == 'flask-pyyaml'
    assert findings[0]['rule_id'] == 'CVE-2024-0001'


def test_grype_fixed_versions_are_distinct_limited_and_package_scoped():
    findings = parser_module.normalize_grype([
        match('CVE-2024-0001', versions=['1.0', '1.2', '1.2', '1.3', '1.4']),
    ])
    message = findings[0]['message']
    assert 'installed 1.0' in message
    assert 'fixed in 1.0 or 1.2 or 1.3' in message
    assert '1.4' not in message


def test_grype_reuses_trivy_severity_map_with_lowest_negligible_unknown():
    assert parser_module.GRYPE_SEVERITY_MAP['CRITICAL'] == 9.5
    assert parser_module.GRYPE_SEVERITY_MAP['HIGH'] == 7.5
    assert parser_module.GRYPE_SEVERITY_MAP['MEDIUM'] == 5.0
    assert parser_module.GRYPE_SEVERITY_MAP['LOW'] == 2.0
    assert parser_module.GRYPE_SEVERITY_MAP['NEGLIGIBLE'] == 0.5
    assert parser_module.GRYPE_SEVERITY_MAP['UNKNOWN'] == 1.0
    findings = parser_module.normalize_grype([
        match('CVE-2024-0001', severity='NEGLIGIBLE'),
        match('CVE-2024-0002', severity='UNKNOWN'),
    ])
    assert [f['normalized_severity'] for f in findings] == [0.5, 1.0]


# ── Config, schema and model ──────────────────────────────────────────

def test_run_grype_is_in_run_fields_and_defaults_enabled():
    assert 'run_grype' in SCANNER_RUN_FIELDS
    assert build_scan_config({})['run_grype'] is True
    assert build_scan_config({'run_grype': False})['run_grype'] is False


def test_repo_config_model_has_non_null_grype_flag():
    from shared.models import RepoConfig
    column = RepoConfig.__table__.c.run_grype
    assert column.type.python_type is bool
    assert column.nullable is False
    assert column.default.arg is True
    assert 'true' in str(column.server_default.arg).lower()


def test_schema_upgrade_adds_run_grype_additively():
    from shared import schema
    assert 'run_grype' in schema.REPO_CONFIGS_UPGRADE_COLUMNS
    quote = lambda name: f'"{name}"'
    engine = types.SimpleNamespace(dialect=types.SimpleNamespace(
        name='sqlite', identifier_preparer=types.SimpleNamespace(quote=quote)))
    sql = schema._repo_config_add_column_sql(
        engine, 'repo_configs', 'run_grype', 'BOOLEAN')
    assert sql == (
        'ALTER TABLE "repo_configs" ADD COLUMN "run_grype" '
        'BOOLEAN NOT NULL DEFAULT 1')


def test_stored_unknown_grype_option_never_reaches_argv():
    cleaned = normalize_scanner_options({'grype': ['--fail-on high', 'by_cve']})
    assert cleaned == {'grype': ['by_cve']}
    assert registry.options_args('grype', cleaned['grype']) == ['--by-cve']


# ── Routes, templates, CSS, exports and README ────────────────────────

def test_config_page_has_grype_card_and_only_known_options(app):
    client = app.test_client()
    csrf = login(client, 'admin')
    rid = repo_id(app)
    body = client.get(f'/repositories/{rid}/config').get_data(as_text=True)
    assert 'id="run_grype"' in body
    assert 'name="run_grype"' in body
    assert 'GRYPE' in body
    assert 'id="opt__grype__by_cve"' in body
    assert 'id="opt__grype__only_fixed"' in body
    assert 'id="opt__grype__only_not_fixed"' in body
    assert 'opt__grype__--' not in body
    assert csrf


def test_save_route_reads_grype_flag_and_options(app):
    from shared.models import RepoConfig, db
    client = app.test_client()
    csrf = login(client, 'admin')
    rid = repo_id(app)
    response = client.post(f'/repositories/{rid}/config/save', data={
        'csrf_token': csrf, 'run_grype': 'on', 'severity_threshold': '0',
        'opt__grype__by_cve': 'on',
    })
    assert response.status_code == 302
    with app.app_context():
        cfg = RepoConfig.query.filter_by(repo_id=rid).one()
        assert cfg.run_grype is True
        assert json.loads(cfg.scanner_options) == {'grype': ['by_cve']}
        assert build_scan_config(cfg)['scanner_options'] == {
            'grype': ['by_cve']}
        db.session.rollback()


def test_grype_only_config_is_allowed_and_free_text_option_rejected(app):
    from shared.models import RepoConfig
    client = app.test_client()
    csrf = login(client, 'admin')
    rid = repo_id(app)
    assert client.post(f'/repositories/{rid}/config/save', data={
        'csrf_token': csrf, 'run_grype': 'on', 'severity_threshold': '0',
    }).status_code == 302
    with app.app_context():
        assert RepoConfig.query.filter_by(repo_id=rid).one().run_grype is True

    response = client.post(f'/repositories/{rid}/config/save', data={
        'csrf_token': csrf, 'run_grype': 'on',
        'opt__grype__by_cve': '--fail-on high',
        'severity_threshold': '0',
    }, follow_redirects=True)
    assert b'Invalid scanner option selection' in response.data
    with app.app_context():
        assert RepoConfig.query.filter_by(
            repo_id=rid).one().scanner_options is None


def _seed_grype_scan(app):
    from datetime import datetime
    from shared.models import Finding, PostureScore, Scan, ScanScannerRun, db
    with app.app_context():
        repo_id_value = repo_id(app)
        scan = Scan(repo_id=repo_id_value, commit_hash='c' * 40,
                    status='completed', started_at=datetime(2026, 11, 30),
                    completed_at=datetime(2026, 11, 30, 0, 2))
        db.session.add(scan)
        db.session.flush()
        db.session.add(Finding(
            scan_id=scan.id, tool='grype', rule_id='CVE-2021-44228',
            file_path='org.apache.logging.log4j:log4j-core',
            message='Grype finding', raw_severity='CRITICAL',
            normalized_severity=9.5, confidence_label='Confirmed',
            confidence_score=9.5,
        ))
        db.session.add(ScanScannerRun(
            scan_id=scan.id, scanner='grype', status='success', exit_code=0,
            duration_seconds=11.9, finding_count=1, raw_finding_count=1,
            options_used=json.dumps(['by_cve']),
        ))
        db.session.add(PostureScore(
            scan_id=scan.id, repo_id=repo_id_value, score=8.0))
        db.session.commit()
        return scan.id


def test_scan_detail_and_filters_include_grype(app):
    client = app.test_client()
    login(client, 'admin')
    sid = _seed_grype_scan(app)
    body = client.get(f'/scans/{sid}').get_data(as_text=True)
    assert 'GRYPE' in body
    assert 'Options: Orient by CVE' in body
    assert 'tool-grype' in body
    findings = client.get(f'/findings?tool=grype&scan_id={sid}').get_data(
        as_text=True)
    assert 'value="grype"' in findings
    assert 'tool-grype' in findings
    repos = client.get('/repositories').get_data(as_text=True)
    assert 'tool-grype' in repos
    assert 'GRYPE' in repos


def test_csv_and_pdf_exports_include_grype(monkeypatch, app):
    from reportlab import rl_config
    monkeypatch.setattr(rl_config, 'pageCompression', 0)
    client = app.test_client()
    login(client, 'admin')
    sid = _seed_grype_scan(app)
    csv_response = client.get(f'/export/csv/{sid}')
    assert csv_response.status_code == 200
    assert b'GRYPE' in csv_response.data
    assert b'CVE-2021-44228' in csv_response.data
    pdf_response = client.get(f'/export/pdf/{sid}')
    assert pdf_response.status_code == 200
    assert pdf_response.data.startswith(b'%PDF')
    assert b'GRYPE' in pdf_response.data


def test_grype_badge_uses_neutral_tokens_in_all_theme_blocks():
    css = (ROOT / 'dashboard' / 'static' / 'css' / 'main.css').read_text(
        encoding='utf-8')
    badge = re.search(r'\.tool-grype\s*\{([^}]*)\}', css)
    assert badge
    assert 'var(--tool-grype-bg)' in badge.group(1)
    assert 'var(--tool-grype-text)' in badge.group(1)
    for token in ('--critical', '--high', '--medium', '--low', '--ok'):
        assert token not in badge.group(1)
    blocks = [
        re.search(r'(?m)^:root\s*\{([^}]*)\}', css).group(1),
        re.search(r'\[data-theme="light"\]\s*\{([^}]*)\}', css).group(1),
        re.search(r':root\[data-theme="dark"\]\s*\{([^}]*)\}', css).group(1),
        re.search(
            r'@media \(prefers-color-scheme: dark\)\s*\{\s*'
            r':root:not\(\[data-theme="light"\]\)\s*\{([^}]*)\}', css).group(1),
    ]
    for block in blocks:
        assert '--tool-grype-bg:' in block
        assert '--tool-grype-text:' in block


def test_readme_documents_grype_install_db_policy_and_options():
    readme = (ROOT / 'README.md').read_text(encoding='utf-8')
    assert 'grype --version' in readme
    assert 'run_grype' in readme
    assert '`grype db update`' in readme
    assert 'Grype vulnerability database is not installed' in readme
    assert '104.20.39.210:443' in readme
    assert '127.0.0.53:53' in readme
    assert 'DNS hostname was decoded' in readme
    assert 'grype.anchore.io' not in readme
    assert 'toolbox-data.anchore.io' not in readme
    assert 'api.github.com' not in readme
    assert 'non-zero `grype db status` exit' in readme
    assert 'the DB changes only when an operator runs' in readme
    assert '--by-cve' in readme
    assert '--only-fixed' in readme
    assert '--only-notfixed' in readme
    assert 'NEGLIGIBLE' in readme
    assert '`--fail-on` is never used.' in readme
