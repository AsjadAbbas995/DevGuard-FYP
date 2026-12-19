import json
from dataclasses import replace
from types import SimpleNamespace

import pytest

import pipeline.scanners.registry as registry
import pipeline.scanners.runner_support as runner_support
from pipeline.scan_config import (
    build_scan_config, normalize_scanner_options, serialize_scanner_options,
)


@pytest.fixture(autouse=True)
def restore_registry():
    registry.reset_registry()
    yield
    registry.reset_registry()


def test_registry_exposes_option_metadata_and_bandit_selectable():
    bandit = registry.get_scanner('bandit')
    assert bandit.config_selectable is True
    assert [o.id for o in bandit.options] == [
        'min_severity_medium', 'high_confidence_only', 'skip_noise_tests']
    semgrep = registry.get_scanner('semgrep')
    assert [o.id for o in semgrep.options] == [
        'severity_error_only', 'pack_owasp_top_ten',
        'pack_security_audit', 'skip_test_dirs']


def test_resolve_options_rejects_unknown_duplicate_cross_tool_conflict():
    with pytest.raises(ValueError):
        registry.resolve_options('semgrep', ['nope'])
    with pytest.raises(ValueError):
        registry.resolve_options('semgrep', ['severity_error_only', 'severity_error_only'])
    # cross-tool id not present in semgrep
    with pytest.raises(ValueError):
        registry.resolve_options('semgrep', ['min_severity_medium'])
    # no conflicts currently defined, but API should reject malformed
    with pytest.raises(ValueError):
        registry.resolve_options('unknown', ['x'])


def test_resolve_options_rejects_registered_conflicts(monkeypatch):
    """S4: conflict rejection is still enforced even though no shipped pair conflicts."""
    spec = registry.get_scanner('trivy')
    first = registry.ScannerOption(
        id='fake_a', label='A', help='A', args=('--a',), conflicts=('fake_b',))
    second = registry.ScannerOption(
        id='fake_b', label='B', help='B', args=('--b',))
    monkeypatch.setattr(registry, '_REGISTRY',
                        [replace(spec, options=(first, second))])
    with pytest.raises(ValueError, match='Conflicting options'):
        registry.resolve_options('trivy', ['fake_a', 'fake_b'])


def test_options_args_are_constant_registry_tuples():
    args = registry.options_args('bandit', ['skip_noise_tests', 'min_severity_medium'])
    assert args == ['-ll', '-s', 'B404,B607']
    assert all(isinstance(a, str) for a in args)
    assert registry.options_args('semgrep', ['severity_error_only']) == [
        '--severity', 'ERROR']
    assert registry.options_args('trivy', ['include_dev_deps']) == [
        '--include-dev-deps']
    assert registry.options_args('gitleaks', ['max_file_5mb']) == [
        '--max-target-megabytes', '5']
    # History mode removes only the fixed --no-git token; it adds no user argv.
    history = registry.apply_option_args(
        registry.gitleaks_command('/repo', '/out.json'),
        'gitleaks', ['scan_history'])
    assert '--no-git' not in history
    assert history[:4] == ['gitleaks', 'detect', '--source', '/repo']


def test_s8_argv_is_list_only_and_runner_has_no_shell(monkeypatch):
    """S8: argv stays a list and the shared runner never enables a shell."""
    commands = [
        registry.semgrep_command('/repo'),
        registry.trivy_command('/repo', '/out.json'),
        registry.gitleaks_command('/repo', '/out.json'),
        registry.bandit_command('/repo', '/out.json', '/cfg.ini'),
    ]
    assert all(isinstance(command, list) for command in commands)

    captured = {}

    def fake_run(command, **kwargs):
        captured['command'] = command
        captured['kwargs'] = kwargs
        return SimpleNamespace(stdout='', stderr='', returncode=0)

    monkeypatch.setattr(runner_support.subprocess, 'run', fake_run)
    runner_support.run_capped(['bandit', '--version'], 5, '/tmp')
    assert captured['command'] == ['bandit', '--version']
    assert captured['kwargs'].get('shell') is not True
    assert captured['kwargs']['env'] == runner_support.scanner_environment()


def test_bandit_only_explicit_selection_stays_ignored():
    # Legacy explicit-list shape: Bandit is a Python-only gate, not a general
    # scanner. It is accepted alongside a general scanner, but never alone.
    assert registry.selected_scanner_ids({'scanners': ['bandit']}) == set()
    assert registry.selected_scanner_ids(
        {'scanners': ['semgrep', 'bandit']}) == {'semgrep', 'bandit'}


def test_command_builders_default_byte_identical_to_patch21b():
    assert registry.semgrep_command('/repo') == [
        'semgrep', '--config', 'auto', '--json', '--quiet',
        '--timeout', '60', '/repo']
    assert registry.trivy_command('/repo', '/out.json') == [
        'trivy', 'fs', '--format', 'json', '--output', '/out.json',
        '--quiet', '/repo']
    assert registry.gitleaks_command('/repo', '/out.json') == [
        'gitleaks', 'detect', '--source', '/repo',
        '--report-format', 'json', '--report-path', '/out.json',
        '--no-git', '--exit-code', '0']
    bandit = registry.bandit_command('/repo', '/out.json', '/cfg.ini')
    assert bandit[:8] == ['bandit', '-r', '-f', 'json', '-o', '/out.json', '-q', '--ignore-nosec'] or bandit[0].endswith('bandit')
    assert bandit[-2:] == ['--', '/repo']
    assert '--ini' in bandit and '/cfg.ini' in bandit


def test_normalize_scanner_options_ignores_unknown_stale_and_malformed(caplog):
    with caplog.at_level('WARNING'):
        out = normalize_scanner_options({
            'semgrep': ['severity_error_only', 'nope'],
            'bandit': ['min_severity_medium'],
            'unknown': ['x'],
        })
    assert out == {
        'semgrep': ['severity_error_only'],
        'bandit': ['min_severity_medium'],
    }
    assert 'unknown' in caplog.text.lower() or 'ignoring' in caplog.text.lower()


def test_build_scan_config_defaults_and_disables_inactive_options():
    cfg = build_scan_config(None)
    assert cfg['run_semgrep'] is True
    assert cfg['run_trivy'] is True
    assert cfg['run_gitleaks'] is True
    assert cfg['run_osv'] is True
    assert cfg['run_grype'] is True
    # Patch 21b job shapes are preserved when no repo row exists; the engine
    # still defaults Bandit to enabled.
    assert 'run_bandit' not in cfg
    assert cfg['severity_threshold'] == 0.0
    assert 'scanner_options' not in cfg
    assert build_scan_config({'run_bandit': False})['run_bandit'] is False

    cfg2 = build_scan_config({
        'run_semgrep': True, 'run_trivy': False, 'run_gitleaks': True, 'run_bandit': True,
        'scanner_options': json.dumps({'trivy': ['ignore_unfixed'], 'semgrep': ['severity_error_only']}),
        'severity_threshold': 2,
    })
    assert cfg2['scanner_options'] == {'semgrep': ['severity_error_only']}


def test_scanner_option_map_ignores_stale_ids():
    cfg = {'scanner_options': {'semgrep': ['severity_error_only', 'old_removed_option'], 'bogus': ['x']}}
    out = registry.scanner_option_map(cfg)
    assert out == {'semgrep': ['severity_error_only']}


# Patch 22a: literal no-option argv from DG_backup_before_patch22. These lists
# are copied, not regenerated, so an accidental default option is visible.
PATCH21B_SEMGREP = [
    'semgrep', '--config', 'auto', '--json', '--quiet', '--timeout', '60',
    '/repo']
PATCH21B_TRIVY = [
    'trivy', 'fs', '--format', 'json', '--output', '/out.json', '--quiet',
    '/repo']
PATCH21B_GITLEAKS = [
    'gitleaks', 'detect', '--source', '/repo', '--report-format', 'json',
    '--report-path', '/out.json', '--no-git', '--exit-code', '0']
PATCH21B_BANDIT = [
    '/venv/bin/bandit', '-r', '-f', 'json', '-o', '/out.json', '-q',
    '--ignore-nosec', '--ini', '/cfg.ini', '-x',
    '.git,node_modules,vendor,venv,.venv,env,site-packages,dist,build,'
    '__pycache__,.tox', '--', '/repo']


@pytest.fixture(autouse=True)
def fixed_bandit_executable(monkeypatch):
    """Make the patched Bandit argv fully literal."""
    monkeypatch.setattr(registry, 'bandit_executable', lambda: '/venv/bin/bandit')


def test_no_option_argv_is_literally_identical_to_patch21b():
    assert registry.semgrep_command('/repo') == PATCH21B_SEMGREP
    assert registry.trivy_command('/repo', '/out.json') == PATCH21B_TRIVY
    assert registry.gitleaks_command('/repo', '/out.json') == PATCH21B_GITLEAKS
    assert registry.bandit_command('/repo', '/out.json', '/cfg.ini') == PATCH21B_BANDIT


@pytest.mark.parametrize('scanner,option_id,expected', [
    ('semgrep', 'severity_error_only', [
        'semgrep', '--config', 'auto', '--json', '--quiet', '--timeout', '60',
        '--severity', 'ERROR', '/repo']),
    ('semgrep', 'pack_owasp_top_ten', [
        'semgrep', '--config', 'auto', '--json', '--quiet', '--timeout', '60',
        '--config', 'p/owasp-top-ten', '/repo']),
    ('semgrep', 'pack_security_audit', [
        'semgrep', '--config', 'auto', '--json', '--quiet', '--timeout', '60',
        '--config', 'p/security-audit', '/repo']),
    ('semgrep', 'skip_test_dirs', [
        'semgrep', '--config', 'auto', '--json', '--quiet', '--timeout', '60',
        '--exclude', 'tests', '--exclude', 'test', '--exclude', '*_test.py',
        '--exclude', 'test_*.py', '--exclude', '*_test.go',
        '--exclude', '*.spec.*', '--exclude', '*.test.*', '/repo']),
    ('trivy', 'severity_high_critical', [
        'trivy', 'fs', '--format', 'json', '--output', '/out.json', '--quiet',
        '--severity', 'HIGH,CRITICAL', '/repo']),
    ('trivy', 'ignore_unfixed', [
        'trivy', 'fs', '--format', 'json', '--output', '/out.json', '--quiet',
        '--ignore-unfixed', '/repo']),
    ('trivy', 'include_dev_deps', [
        'trivy', 'fs', '--format', 'json', '--output', '/out.json', '--quiet',
        '--include-dev-deps', '/repo']),
    ('trivy', 'skip_db_update', [
        'trivy', 'fs', '--format', 'json', '--output', '/out.json', '--quiet',
        '--skip-db-update', '/repo']),
    ('gitleaks', 'scan_history', [
        'gitleaks', 'detect', '--source', '/repo', '--report-format', 'json',
        '--report-path', '/out.json', '--exit-code', '0']),
    ('gitleaks', 'max_file_5mb', [
        'gitleaks', 'detect', '--source', '/repo', '--report-format', 'json',
        '--report-path', '/out.json', '--no-git', '--exit-code', '0',
        '--max-target-megabytes', '5']),
    ('bandit', 'min_severity_medium', [
        '/venv/bin/bandit', '-r', '-f', 'json', '-o', '/out.json', '-q',
        '--ignore-nosec', '--ini', '/cfg.ini', '-x',
        '.git,node_modules,vendor,venv,.venv,env,site-packages,dist,build,'
        '__pycache__,.tox', '-ll', '--', '/repo']),
    ('bandit', 'high_confidence_only', [
        '/venv/bin/bandit', '-r', '-f', 'json', '-o', '/out.json', '-q',
        '--ignore-nosec', '--ini', '/cfg.ini', '-x',
        '.git,node_modules,vendor,venv,.venv,env,site-packages,dist,build,'
        '__pycache__,.tox', '-iii', '--', '/repo']),
    ('bandit', 'skip_noise_tests', [
        '/venv/bin/bandit', '-r', '-f', 'json', '-o', '/out.json', '-q',
        '--ignore-nosec', '--ini', '/cfg.ini', '-x',
        '.git,node_modules,vendor,venv,.venv,env,site-packages,dist,build,'
        '__pycache__,.tox', '-s', 'B404,B607', '--', '/repo']),
])
def test_each_registry_option_has_one_exact_argv_difference(
        scanner, option_id, expected):
    if scanner == 'semgrep':
        actual = registry.semgrep_command('/repo', options=[option_id])
    elif scanner == 'trivy':
        actual = registry.trivy_command('/repo', '/out.json',
                                        options=[option_id])
    elif scanner == 'gitleaks':
        actual = registry.gitleaks_command('/repo', '/out.json',
                                           options=[option_id])
    else:
        actual = registry.bandit_command('/repo', '/out.json', '/cfg.ini',
                                         options=[option_id])
    assert actual == expected
