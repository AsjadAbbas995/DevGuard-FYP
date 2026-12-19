"""Patch 25b named security checks S1-S9 (Grype only).

Every check is offline, uses SQLite or mocks, and never reads a .env file.
The names S1-S9 are stable evidence labels used by the final report.
"""
import os
import subprocess
from hashlib import sha256
from pathlib import Path

import pytest

from pipeline.scan_config import normalize_scanner_options
from pipeline.scanners import registry, runner_support
from pipeline.scanners.outcome import FAILED, NOT_INSTALLED, PARSE_FAILED
from tests.test_patch25b_grype import fake_grype, match, grype_module

ROOT = Path(__file__).resolve().parents[1]
BACKUP = Path('/home/jarvis/Documents/DG_backup_before_patch25b')


# ── S1: no shell evaluation in any scanner subprocess path ────────────

def test_s1_no_shell_evaluation_in_pipeline():
    forbidden = ('shell=True', 'os.system(', 'os.popen(')
    hits = []
    for path in (ROOT / 'pipeline').rglob('*.py'):
        text = path.read_text(encoding='utf-8')
        for token in forbidden:
            if token in text:
                hits.append(f'{path.relative_to(ROOT)}:{token}')
    assert hits == []


# ── S2: fixed argv, positional repo path, no free-text flags ──────────

def test_s2_grype_argv_is_fixed_list_with_no_user_flags():
    spec = registry.get_scanner('grype')
    command = spec.command('/clone/repo', '/private/report.json',
                           '/private/empty.yaml')
    assert command == [
        'grype', 'dir:/clone/repo', '-o', 'json', '--file',
        '/private/report.json', '-c', '/private/empty.yaml',
    ]
    assert all(isinstance(part, str) for part in command)
    assert command.count('dir:/clone/repo') == 1
    assert '/clone/repo' not in command
    assert '--fail-on' not in command
    assert '--config' not in command
    with pytest.raises(ValueError, match='Unknown option id'):
        registry.options_args('grype', ['--by-cve', '-o', 'json'])
    with pytest.raises(ValueError):
        registry.resolve_options('grype', ['--by-cve'])


# ── S3: private cwd/config/report; hostile repository config ignored ───

def test_s3_hostile_repo_config_and_private_paths(tmp_path, monkeypatch):
    clone = tmp_path / 'clone'
    clone.mkdir()
    hostile = clone / '.grype.yaml'
    hostile.write_text('ignore:\n  - vulnerability: CVE-2024-0001\n',
                       encoding='utf-8')
    calls = fake_grype(monkeypatch,
                       report={'matches': [match('CVE-2024-0001')]}, rc=0)
    result = grype_module().execute_grype(str(clone))
    scan = calls[1]
    assert result.status == 'success'
    assert len(result.findings) == 1
    assert Path(scan['cwd']).name != clone.name
    assert Path(scan['cwd']).name.startswith('devguard_grype_')
    config = Path(scan['config_path'])
    assert config.parent == Path(scan['cwd'])
    assert config != hostile
    assert scan['config_bytes'] == b''
    assert scan['config_mode'] == 0o600
    report = Path(scan['cmd'][scan['cmd'].index('--file') + 1])
    assert report.parent == Path(scan['cwd'])
    assert not report.exists()  # runner removes the private directory


# ── S4: bounded child environment never carries secrets ───────────────

def test_s4_child_env_is_allow_list_only(monkeypatch):
    for key in ('DATABASE_URL', 'SECRET_KEY', 'GITHUB_TOKEN',
                'SEMGREP_APP_TOKEN', 'BLOCKED_PUSH_SECRET', 'AWS_SECRET_ACCESS_KEY'):
        monkeypatch.setenv(key, 'must-not-reach-a-scanner')
    env = runner_support.scanner_environment()
    assert set(env) <= set(runner_support.SCANNER_ENV_KEYS)
    assert not ({'DATABASE_URL', 'SECRET_KEY', 'GITHUB_TOKEN',
                 'SEMGREP_APP_TOKEN', 'BLOCKED_PUSH_SECRET',
                 'AWS_SECRET_ACCESS_KEY'} & set(env))
    calls = fake_grype(monkeypatch, report={'matches': []}, rc=0)
    runner = grype_module()
    runner.execute_grype('/clone')
    assert len(calls) == 2
    expected = dict(env)
    expected.update(runner.GRYPE_ENV_OVERRIDES)
    assert calls[0]['env'] == calls[1]['env'] == expected
    assert set(expected) - set(runner_support.SCANNER_ENV_KEYS) == set(
        runner.GRYPE_ENV_OVERRIDES)
    assert all('DATABASE_URL' not in call['env'] for call in calls)


# ── S5: DB pre-flight failures never start a scan ─────────────────────

@pytest.mark.parametrize('kwargs, allowed_status', [
    ({'status': 'missing'}, (FAILED,)),
    ({'status': 'invalid'}, (FAILED,)),
    ({'status_exc': subprocess.TimeoutExpired(['grype', 'db', 'status'], 60)},
     (FAILED,)),
])
def test_s5_db_preflight_never_starts_scan(kwargs, allowed_status, monkeypatch):
    calls = fake_grype(monkeypatch, report={'matches': []}, rc=0, **kwargs)
    result = grype_module().execute_grype('/clone')
    assert result.status in allowed_status
    assert result.error and '\n' not in result.error
    assert len(calls) == 1
    assert calls[0]['cmd'] == ['grype', 'db', 'status']
    assert not any('--file' in call['cmd'] for call in calls)


def test_s5_missing_binary_starts_no_subprocess(monkeypatch):
    calls = fake_grype(monkeypatch, report={'matches': []}, rc=0)
    monkeypatch.setattr(registry, '_installed', lambda name: False)
    result = grype_module().execute_grype('/clone')
    assert result.status == NOT_INSTALLED
    assert result.error == 'grype not found on PATH; see README, Installing scanners'
    assert calls == []


# ── S6: conflicts and unknown options are rejected ────────────────────

def test_s6_conflicting_and_unknown_grype_options_rejected():
    with pytest.raises(ValueError, match='Conflicting options'):
        registry.resolve_options('grype', ['only_fixed', 'only_not_fixed'])
    normalized = normalize_scanner_options(
        {'grype': ['only_fixed', 'only_not_fixed', '--fail-on']})
    assert normalized == {}
    assert registry.options_args('grype', ['by_cve']) == ['--by-cve']


# ── S7: malformed reports and unbounded stderr never look clean ───────

@pytest.mark.parametrize('kwargs, status', [
    ({'rc': 1, 'report': None}, FAILED),
    ({'report': None}, PARSE_FAILED),
    ({'report': {'matches': 'not-a-list'}}, PARSE_FAILED),
])
def test_s7_bad_grype_reports_are_never_success(kwargs, status, monkeypatch):
    fake_grype(monkeypatch, **kwargs)
    result = grype_module().execute_grype('/clone')
    assert result.status == status
    assert result.error


def test_s7_stderr_detail_is_bounded_and_redacted():
    detail = runner_support.first_stderr_line(
        '\x00' + ('/home/jarvis/' + 'x' * 900), limit=500)
    assert '<home>' in detail
    assert '/home/jarvis' not in detail
    assert '\x00' not in detail
    assert len(detail) <= 500
    assert runner_support.display_scanner_error('/home/jarvis/' + 'y' * 900).startswith('<home>')


# ── S8: SQLite-only, no .env, no dotenv in the test process ───────────

def test_s8_sqlite_only_and_no_dotenv_file():
    assert os.environ['DATABASE_URL'] == 'sqlite://'
    assert os.environ['PYTHON_DOTENV_DISABLED'] == '1'
    assert 'postgresql' not in os.environ['DATABASE_URL']
    conftest = (ROOT / 'tests' / 'conftest.py').read_text(encoding='utf-8')
    assert '_disabled_load_dotenv' in conftest
    assert 'DummyDBSocketAttempt' in conftest


# ── S9: pre-existing scanner argv assertions remain byte-identical ───

def test_s9_preexisting_argv_assertion_blocks_are_byte_identical():
    blocks = {
        'semgrep': ('tests/test_scanner_registry.py', 75, 78),
        'trivy': ('tests/test_scanner_registry.py', 79, 82),
        'gitleaks': ('tests/test_scanner_registry.py', 83, 86),
        'bandit': ('tests/test_bandit_scanner.py', 109, 129),
    }
    expected = {
        'semgrep': '112a6cebbeb5609d408ad7a04b149940368a8507577aff59130be2bba1d6d4a4',
        'trivy': 'dfff8afc3615a8515fd472c0b47edb5dee9f131cd1c25a9e62b04b7be9cb6dc5',
        'gitleaks': '789e3237f851505885b52690db88fee6c4c2074664f084906e55dae0eb6a9dc9',
        'bandit': '0c22689e581292c7527d3642de0e61ff1e77465c108a515b1ccf104464ab9c5b',
    }
    for name, (relative, start, end) in blocks.items():
        digests = {}
        for label, root in (('backup', BACKUP), ('working', ROOT)):
            raw = ''.join((root / relative).read_text(encoding='utf-8')
                          .splitlines(keepends=True)[start - 1:end]).encode()
            digests[label] = sha256(raw).hexdigest()
        assert digests['backup'] == digests['working'], name
        assert digests['working'] == expected[name], name
