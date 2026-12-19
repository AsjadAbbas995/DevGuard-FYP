"""Patch 25b-1 tests: Grype child-environment overrides and regressions.

All tests use SQLite or mocked subprocesses. No .env file, PostgreSQL database,
network access or scanner download is used.
"""
import hashlib
import json
import os
import types
from pathlib import Path

from pipeline.scanners import parser as parser_module
from pipeline.scanners import registry
from pipeline.scanners import runner_support
from tests.test_patch25b_grype import fake_grype, grype_module, match

ROOT = Path(__file__).resolve().parents[1]

# Values copied from /home/jarvis/Documents/dg_patch25b_argv_hashes.txt.
# Those four reference hashes cover the pre-existing argv assertion blocks.
REFERENCE_25B_BLOCK_HASHES = {
    'semgrep': '112a6cebbeb5609d408ad7a04b149940368a8507577aff59130be2bba1d6d4a4',
    'trivy': 'dfff8afc3615a8515fd472c0b47edb5dee9f131cd1c25a9e62b04b7be9cb6dc5',
    'gitleaks': '789e3237f851505885b52690db88fee6c4c2074664f084906e55dae0eb6a9dc9',
    'bandit': '0c22689e581292c7527d3642de0e61ff1e77465c108a515b1ccf104464ab9c5b',
}

# sha256 of json.dumps([basename(argv[0])] + argv[1:], separators=(',', ':')).
# Calculated from the accepted Patch 25b backup before this patch.
EXPECTED_25B_ARGV_HASHES = {
    'semgrep': 'a2c3b025499c5ee32984e8a1a9f40b5ae12f364afb7934296a290e05b1a2e8cc',
    'trivy': 'f5f96b5f76af5c1e41e95126a85cfbba114d74247c72a64902a81e18483db0d3',
    'gitleaks': 'cf767557623e54bc1b2785f0021c554395266d7f8910b8bb3b72a502d26a0bc5',
    'bandit': 'c117aabccaed4150d364ae3b9eb9d5bc8fa84e2e8b9856a53ad23684a54cb475',
    'osv': '12bd4c3b29f717cf653f8bb7af7bffce2eaba5174fd5c2bb2f63ae30a28fb9d7',
    'grype': 'f1f249de7a9c89ea95c19657e8819e20a8370370a5c078a4dc4b15d2cd5b7a50',
}


# ── T1/T2/T5: the private Grype environment ───────────────────────────

def test_t1_db_status_receives_db_auto_update_false(monkeypatch):
    calls = fake_grype(monkeypatch, report={'matches': []}, rc=0)
    result = grype_module().execute_grype('/clone')
    assert result.status == 'success'
    assert calls[0]['cmd'] == ['grype', 'db', 'status']
    assert calls[0]['env']['GRYPE_DB_AUTO_UPDATE'] == 'false'


def test_t2_scan_receives_db_auto_update_false(monkeypatch):
    calls = fake_grype(monkeypatch, report={'matches': []}, rc=0)
    result = grype_module().execute_grype('/clone')
    assert result.status == 'success'
    scan = calls[-1]
    assert scan['cmd'][:4] == ['grype', 'dir:/clone', '-o', 'json']
    assert scan['env']['GRYPE_DB_AUTO_UPDATE'] == 'false'


def test_t5_host_true_value_cannot_override_the_private_false(monkeypatch):
    monkeypatch.setenv('GRYPE_DB_AUTO_UPDATE', 'true')
    monkeypatch.setenv('GRYPE_CHECK_FOR_APP_UPDATE', 'true')
    calls = fake_grype(monkeypatch, report={'matches': []}, rc=0)
    result = grype_module().execute_grype('/clone')
    assert result.status == 'success'
    for call in calls:
        assert call['env']['GRYPE_DB_AUTO_UPDATE'] == 'false'
        assert 'GRYPE_CHECK_FOR_APP_UPDATE' not in call['env'] or (
            call['env']['GRYPE_CHECK_FOR_APP_UPDATE'] == 'false')
        assert call['env'].get('GRYPE_DB_AUTO_UPDATE') != 'true'


# ── T3/T4: other scanners and the shared allow-list ───────────────────

def test_t3_other_five_scanner_subprocess_env_is_exact(monkeypatch, tmp_path):
    monkeypatch.setenv('GRYPE_DB_AUTO_UPDATE', 'true')
    expected = runner_support.scanner_environment()
    captured = []

    def report_path(command, *flags):
        for flag in flags:
            if flag in command:
                return command[command.index(flag) + 1]
        raise AssertionError(command)

    def fake_run(command, **kwargs):
        captured.append(dict(kwargs.get('env') or {}))
        name = os.path.basename(command[0])
        if name == 'semgrep':
            stdout = json.dumps({'results': [], 'errors': []})
        elif name == 'trivy':
            stdout = ''
            Path(report_path(command, '--output')).write_text(
                '{"Results": []}', encoding='utf-8')
        elif name == 'gitleaks':
            stdout = ''
            Path(report_path(command, '--report-path')).write_text(
                '[]', encoding='utf-8')
        elif name == 'bandit':
            stdout = ''
            Path(report_path(command, '-o')).write_text(
                '{"results": [], "errors": []}', encoding='utf-8')
        elif name == 'osv-scanner':
            stdout = ''
            Path(report_path(command, '--output-file')).write_text(
                '{"results": []}', encoding='utf-8')
        else:
            raise AssertionError(command)
        return types.SimpleNamespace(returncode=0, stdout=stdout, stderr='')

    monkeypatch.setattr(runner_support.subprocess, 'run', fake_run)
    monkeypatch.setattr(registry, '_installed', lambda name: True)
    monkeypatch.setattr(registry, 'bandit_executable', lambda: '/fake/bandit')

    from pipeline.scanners import (
        bandit_runner, gitleaks_runner, osv_runner, semgrep_runner,
        trivy_runner,
    )
    repo = str(tmp_path / 'repo')
    semgrep_runner.execute_semgrep(repo)
    trivy_runner.execute_trivy(repo)
    gitleaks_runner.execute_gitleaks(repo)
    bandit_runner.execute_bandit(repo)
    osv_runner.execute_osv(repo)

    assert len(captured) == 5
    for env in captured:
        assert env == expected
        assert not any(key.startswith('GRYPE_') for key in env)


def test_t4_scanner_environment_has_no_grype_keys(monkeypatch):
    monkeypatch.setenv('GRYPE_DB_AUTO_UPDATE', 'true')
    monkeypatch.setenv('GRYPE_CHECK_FOR_APP_UPDATE', 'true')
    env = runner_support.scanner_environment()
    assert not any(key.startswith('GRYPE_') for key in env)
    assert 'GRYPE_DB_AUTO_UPDATE' not in runner_support.SCANNER_ENV_KEYS
    assert 'GRYPE_CHECK_FOR_APP_UPDATE' not in runner_support.SCANNER_ENV_KEYS


# ── T6: README policy wording and host-name discipline ────────────────

def test_t6_readme_reflects_disabled_auto_update_and_names_no_host():
    readme = (ROOT / 'README.md').read_text(encoding='utf-8')
    flat = ' '.join(readme.split())
    assert 'GRYPE_DB_AUTO_UPDATE=false' in flat
    assert 'GRYPE_CHECK_FOR_APP_UPDATE=false' in flat
    assert 'a scan does not download or update the vulnerability database' in flat
    assert 'the DB changes only when an operator runs' in flat
    assert 'An old database is still used as it is' in flat
    assert 'DevGuard does not refresh it' in flat
    assert 'does not create or update the local Grype vulnerability database' not in flat
    assert 'grype.anchore.io' not in readme
    assert 'toolbox-data.anchore.io' not in readme
    assert 'api.github.com' not in readme


# ── T7: no argv drift for any of the six scanners ─────────────────────

def test_t7_all_six_argv_hashes_match_the_25b_reference():
    commands = {
        'semgrep': registry.semgrep_command('/repo'),
        'trivy': registry.trivy_command('/repo', '/out.json'),
        'gitleaks': registry.gitleaks_command('/repo', '/out.json'),
        'bandit': registry.bandit_command('/repo', '/out.json', '/cfg.ini'),
        'osv': registry.osv_command('/repo', '/out.json', '/cfg.toml'),
        'grype': registry.grype_command('/repo', '/out.json', '/cfg.yaml'),
    }
    for name, command in commands.items():
        normalized = [os.path.basename(command[0])] + command[1:]
        raw = json.dumps(normalized, separators=(',', ':')).encode()
        assert hashlib.sha256(raw).hexdigest() == EXPECTED_25B_ARGV_HASHES[name]

    blocks = {
        'semgrep': ('tests/test_scanner_registry.py', 75, 78),
        'trivy': ('tests/test_scanner_registry.py', 79, 82),
        'gitleaks': ('tests/test_scanner_registry.py', 83, 86),
        'bandit': ('tests/test_bandit_scanner.py', 109, 129),
    }
    for name, (relative, start, end) in blocks.items():
        raw = ''.join((ROOT / relative).read_text(encoding='utf-8')
                      .splitlines(keepends=True)[start - 1:end]).encode()
        assert hashlib.sha256(raw).hexdigest() == REFERENCE_25B_BLOCK_HASHES[name]


# ── T8: parser output unchanged after removing the dead variable ──────

def test_t8_normalize_grype_output_is_unchanged():
    raw = [
        match('CVE-2021-44228', ['GHSA-xxxx-yyyy-zzzz'],
              name='log4j-core',
              purl='pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar',
              language='java', severity='CRITICAL', versions=['2.15.0']),
        match('GHSA-dddd-eeee-ffff', ['GHSA-1111-2222-3333'],
              name='Flask', purl='pkg:pypi/Flask@1.0',
              language='python', severity='HIGH'),
        match('CVE-2021-44228', ['GHSA-xxxx-yyyy-zzzz'],
              name='log4j-core',
              purl='pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
              language='java', severity='CRITICAL', versions=['2.15.0']),
    ]
    assert parser_module.normalize_grype(raw) == [
        {
            'tool': 'grype',
            'rule_id': 'CVE-2021-44228',
            'file_path': 'org.apache.logging.log4j:log4j-core',
            'line_number': None,
            'message': ('A dependency advisory; installed 1.0; fixed 2.15.0; '
                        'source requirements.txt'),
            'raw_severity': 'CRITICAL',
            'normalized_severity': 9.5,
        },
        {
            'tool': 'grype',
            'rule_id': 'GHSA-dddd-eeee-ffff',
            'file_path': 'flask',
            'line_number': None,
            'message': ('A dependency advisory; installed 1.0; no fixed '
                        'version; source requirements.txt'),
            'raw_severity': 'HIGH',
            'normalized_severity': 7.5,
        },
    ]
