"""Patch 22 engine/option tests. SQLite/no network; optional real Bandit only."""
import json
import shutil
import sys
from pathlib import Path

import pytest

import pipeline.scanners.registry as registry
from pipeline.scanners.outcome import ScannerOutcome, SUCCESS, FAILED, SKIPPED
from pipeline.scan_engine import ScanRunResult, run_scanners_detailed
from tests.test_scanner_outcomes import app, fake_clone, job


@pytest.fixture(autouse=True)
def restore_registry():
    registry.reset_registry()
    yield
    registry.reset_registry()


def make_option(scanner_id, option_id):
    return registry.ScannerOption(
        id=option_id, label=option_id, help='test option', args=('--flag', option_id))


def make_spec(scanner_id, run, options=(), config_selectable=True):
    return registry.ScannerSpec(
        id=scanner_id, display_name=scanner_id, category='sast', languages=None,
        binary=scanner_id, is_installed=lambda: True, timeout_seconds=5,
        command=lambda *a, **k: [scanner_id], run=run,
        parse=lambda raw: [{'tool': scanner_id, 'message': str(raw)}],
        config_selectable=config_selectable, options=tuple(options))


def ok_run(scanner_id):
    def run(path, options=None):
        return ScannerOutcome(scanner_id, SUCCESS, [{'raw': scanner_id}],
                              None, 0, 0.01)
    return run


def test_type_error_inside_runner_is_not_retried_without_options(tmp_path):
    calls = []

    def bad_run(path, options=None):
        calls.append(list(options or []))
        raise TypeError('internal TypeError from runner')

    spec = make_spec('badopts', bad_run,
                     options=[make_option('badopts', 'flag_one')])
    registry._REGISTRY[:] = [spec]
    config = {
        'scanners': ['badopts'],
        'scanner_options': {'badopts': ['flag_one']},
    }

    result = run_scanners_detailed(str(tmp_path), config)
    outcome = result.outcomes['badopts']
    assert outcome.status == FAILED
    assert 'internal TypeError from runner' in outcome.error
    assert calls == [['flag_one']], 'runner must not be retried without options'
    assert result.options_used == {'badopts': ['flag_one']}
    assert result.findings == []


def test_options_only_reach_enabled_scanners(tmp_path):
    seen = {}

    def run_a(path, options=None):
        seen['a'] = list(options or [])
        return ScannerOutcome('a', SUCCESS, [{'raw': 'a'}], None, 0, 0.01)

    def run_b(path, options=None):
        seen['b'] = list(options or [])
        return ScannerOutcome('b', SUCCESS, [{'raw': 'b'}], None, 0, 0.01)

    registry._REGISTRY[:] = [
        make_spec('a', run_a, options=[make_option('a', 'opt_a')]),
        make_spec('b', run_b, options=[make_option('b', 'opt_b')]),
    ]
    config = {
        'run_a': True, 'run_b': False,
        'scanner_options': {'a': ['opt_a'], 'b': ['opt_b']},
    }
    result = run_scanners_detailed(str(tmp_path), config)
    assert seen == {'a': ['opt_a']}
    assert result.outcomes['b'].status == SKIPPED
    assert result.options_used == {'a': ['opt_a']}


def test_one_arg_runner_without_options_still_works(tmp_path):
    def one_arg(path):
        return ScannerOutcome('legacy', SUCCESS, [{'raw': 'legacy'}],
                              None, 0, 0.01)

    registry._REGISTRY[:] = [make_spec('legacy', one_arg)]
    result = run_scanners_detailed(str(tmp_path), {'run_legacy': True})
    assert result.outcomes['legacy'].status == SUCCESS


def test_default_argv_all_four_byte_identical_to_patch21b(monkeypatch):
    monkeypatch.setattr(registry, 'bandit_executable', lambda: 'bandit')
    assert registry.semgrep_command('/repo') == [
        'semgrep', '--config', 'auto', '--json', '--quiet',
        '--timeout', '60', '/repo']
    assert registry.trivy_command('/repo', '/out.json') == [
        'trivy', 'fs', '--format', 'json', '--output', '/out.json',
        '--quiet', '/repo']
    assert registry.gitleaks_command('/repo', '/out.json') == [
        'gitleaks', 'detect', '--source', '/repo', '--report-format', 'json',
        '--report-path', '/out.json', '--no-git', '--exit-code', '0']
    assert registry.bandit_command('/repo', '/out.json', '/cfg.ini') == [
        'bandit', '-r', '-f', 'json', '-o', '/out.json', '-q',
        '--ignore-nosec', '--ini', '/cfg.ini', '-x',
        ','.join(registry.BANDIT_EXCLUDED_DIRS), '--', '/repo']


def test_both_registered_pack_options_are_accepted():
    """Both packs are valid together; real Semgrep accepts both --config flags."""
    resolved = registry.resolve_options(
        'semgrep', ['pack_owasp_top_ten', 'pack_security_audit'])
    assert [option.id for option in resolved] == [
        'pack_owasp_top_ten', 'pack_security_audit']
    assert registry.semgrep_command('/repo', options=[
        'pack_owasp_top_ten', 'pack_security_audit']) == [
        'semgrep', '--config', 'auto', '--json', '--quiet', '--timeout', '60',
        '--config', 'p/owasp-top-ten', '--config', 'p/security-audit', '/repo']


_BANDIT_EXE = Path(sys.executable).parent / 'bandit'
@pytest.mark.skipif(
    shutil.which('bandit') is None and not _BANDIT_EXE.is_file(),
    reason='optional real-Bandit test: bandit not installed')
def test_optional_real_bandit_option_flags_change_output(tmp_path):
    """Real Bandit 1.9.4: -ll, -iii and -s B404,B607 all affect output."""
    repo = tmp_path / 'fixture'
    repo.mkdir()
    (repo / 'app.py').write_text(
        'import subprocess\n'
        'password = "not_a_real_secret_here"\n'
        'subprocess.run("ls", shell=True)\n')
    spec = registry.get_scanner('bandit')
    assert spec is not None

    def ids(options):
        result = registry.get_scanner('bandit').run(str(repo), options)
        assert result.status == SUCCESS, result.error
        return {finding.get('test_id') for finding in result.findings}

    baseline = ids(None)
    assert {'B105', 'B404', 'B607', 'B602'} <= baseline
    assert ids(['min_severity_medium']) == set()
    high_confidence = ids(['high_confidence_only'])
    assert 'B105' not in high_confidence
    assert {'B404', 'B607', 'B602'} <= high_confidence
    no_noise = ids(['skip_noise_tests'])
    assert 'B404' not in no_noise and 'B607' not in no_noise
    assert 'B105' in no_noise


def test_worker_persists_options_used_per_scanner(app, fake_clone, monkeypatch):
    import pipeline.worker as worker
    from shared.models import ScanScannerRun, db

    fake = ScanRunResult(
        outcomes={
            'semgrep': ScannerOutcome('semgrep', SUCCESS, [], None, 0, 0.01),
            'trivy': ScannerOutcome('trivy', SKIPPED,
                                    error='disabled in config'),
        },
        findings=[],
        options_used={'semgrep': ['severity_error_only']},
    )
    monkeypatch.setattr(worker, 'run_scanners_detailed',
                        lambda *a, **k: fake)
    worker.process_job(job(), app)
    with app.app_context():
        runs = {r.scanner: r for r in ScanScannerRun.query.all()}
        assert json.loads(runs['semgrep'].options_used) == [
            'severity_error_only']
        assert runs['trivy'].options_used is None
