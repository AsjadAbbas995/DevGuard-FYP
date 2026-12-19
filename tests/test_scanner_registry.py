"""Patch 19: registry-backed scanning, with fakes only (no binaries/network)."""
import json
import logging
import os
import subprocess

import pytest

import pipeline.scan_engine as engine
import pipeline.scanners.gitleaks_runner as gl
import pipeline.scanners.registry as registry
import pipeline.scanners.runner_support as runner_support
import pipeline.scanners.semgrep_runner as sg
import pipeline.scanners.trivy_runner as tv
import pipeline.worker as worker
from pipeline.scanners.outcome import (
    ScannerOutcome, SUCCESS, FAILED, TIMEOUT, NOT_INSTALLED, NOT_APPLICABLE,
)
from tests.test_scanner_outcomes import (
    app, fake_clone, job, proc, semgrep_json,
)
from tests.test_dgc01_corrections import login, seed_scan


@pytest.fixture(autouse=True)
def restore_registry():
    registry.reset_registry()
    yield
    registry.reset_registry()


def make_spec(scanner_id, *, languages=None, run=None, parse=None,
              installed=True, binary=None):
    return registry.ScannerSpec(
        id=scanner_id,
        display_name=scanner_id,
        category='sast',
        languages=frozenset(languages) if languages is not None else None,
        binary=binary or scanner_id,
        is_installed=lambda: installed,
        timeout_seconds=5,
        command=lambda repo_path, output_file=None: [binary or scanner_id, repo_path],
        run=run or (lambda repo_path: ScannerOutcome(
            scanner_id, SUCCESS, [{'raw': scanner_id}])),
        parse=parse or (lambda raw: [{
            'tool': scanner_id,
            'rule_id': 'fake-rule',
            'file_path': 'fake.py',
            'line_number': 1,
            'message': 'fake finding',
            'raw_severity': 'INFO',
            'normalized_severity': 2.0,
        }]),
    )


def test_registry_order_and_categories_are_stable():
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
    assert registry.get_scanner('semgrep') is specs[0]
    assert registry.get_scanner('does-not-exist') is None


def test_real_command_lines_timeouts_and_child_safety(monkeypatch):
    repo = '/clone'
    report = '/tmp/report.json'
    assert registry.semgrep_command(repo) == [
        'semgrep', '--config', 'auto', '--json', '--quiet',
        '--timeout', '60', repo,
    ]
    assert registry.trivy_command(repo, report) == [
        'trivy', 'fs', '--format', 'json', '--output', report,
        '--quiet', repo,
    ]
    assert registry.gitleaks_command(repo, report) == [
        'gitleaks', 'detect', '--source', repo, '--report-format', 'json',
        '--report-path', report, '--no-git', '--exit-code', '0',
    ]
    assert [s.timeout_seconds for s in registry.list_scanners()] == [
        300, 300, 120, 180, 300, 300]

    seen = {}

    def fake_run(cmd, **kwargs):
        seen['cmd'] = list(cmd)
        seen['kwargs'] = kwargs
        if '--report-path' in cmd:
            with open(cmd[cmd.index('--report-path') + 1], 'w') as handle:
                handle.write('[]')
        elif '--output' in cmd:
            with open(cmd[cmd.index('--output') + 1], 'w') as handle:
                handle.write('{}')
        return proc(0, semgrep_json())

    monkeypatch.setattr(runner_support.subprocess, 'run', fake_run)

    assert sg.execute_semgrep(repo).status == SUCCESS
    assert seen['cmd'] == registry.semgrep_command(repo)
    assert seen['kwargs']['cwd'] == repo
    assert seen['kwargs']['timeout'] == 300
    assert 'shell' not in seen['kwargs']

    assert tv.execute_trivy(repo).status == SUCCESS
    assert seen['cmd'][:5] == registry.trivy_command(repo, report)[:5]
    assert seen['cmd'][6:] == ['--quiet', repo]
    assert seen['cmd'][5].startswith('/tmp/devguard_trivy_')
    assert seen['kwargs']['cwd'] == repo
    assert seen['kwargs']['timeout'] == 300

    assert gl.execute_gitleaks(repo).status == SUCCESS
    assert seen['cmd'][:4] == ['gitleaks', 'detect', '--source', repo]
    assert seen['cmd'][4:6] == ['--report-format', 'json']
    assert seen['cmd'][8:] == ['--no-git', '--exit-code', '0']
    assert seen['cmd'][7].startswith('/tmp/devguard_gitleaks_')
    assert seen['kwargs']['cwd'] == repo
    assert seen['kwargs']['timeout'] == 120


def test_one_registry_entry_runs_and_stores_findings(app, fake_clone, monkeypatch):
    spec = make_spec('fake_one')
    monkeypatch.setattr(registry, '_REGISTRY', [spec])

    worker.process_job(job(scanners=['fake_one']), app)

    from shared.models import Finding, Scan, ScanScannerRun
    with app.app_context():
        scan = Scan.query.one()
        run = ScanScannerRun.query.filter_by(scanner='fake_one').one()
        findings = Finding.query.filter_by(scan_id=scan.id).all()
        assert scan.status == 'completed'
        assert (run.status, run.finding_count, run.raw_finding_count) == (
            SUCCESS, 1, 1)
        assert [(f.tool, f.rule_id) for f in findings] == [
            ('fake_one', 'fake-rule')]


def test_failure_isolation_covers_raise_timeout_missing_and_cap(monkeypatch):
    def raising(path):
        raise RuntimeError('fake crash')

    def timing_out(path):
        return ScannerOutcome('fake_timeout', TIMEOUT, error='fake timeout')

    def missing(path):
        return ScannerOutcome('fake_missing', NOT_INSTALLED, error='no binary')

    def over_cap(path):
        try:
            runner_support.run_capped(['fake_cap', path], timeout=5, cwd=path)
        except runner_support.OutputTooLarge as exc:
            return ScannerOutcome('fake_cap', FAILED,
                                  error=f'output cap exceeded: {exc}')
        return ScannerOutcome('fake_cap', SUCCESS, [{'raw': 'too big'}])

    specs = [
        make_spec('fake_ok'),
        make_spec('fake_raise', run=raising),
        make_spec('fake_timeout', run=timing_out),
        make_spec('fake_missing', run=missing, installed=False),
        make_spec('fake_cap', run=over_cap),
    ]
    monkeypatch.setattr(registry, '_REGISTRY', specs)
    monkeypatch.setattr(runner_support.subprocess, 'run',
                        lambda cmd, **kw: proc(
                            0, 'x' * (runner_support.MAX_CAPTURED_OUTPUT_BYTES + 1)))

    result = engine.run_scanners_detailed(
        '/clone', {'scanners': [s.id for s in specs]})

    assert result.outcomes['fake_ok'].status == SUCCESS
    assert result.outcomes['fake_raise'].status == FAILED
    assert result.outcomes['fake_timeout'].status == TIMEOUT
    assert result.outcomes['fake_missing'].status == NOT_INSTALLED
    assert result.outcomes['fake_cap'].status == FAILED
    assert 'output cap exceeded' in result.outcomes['fake_cap'].error
    assert [f['tool'] for f in result.findings] == ['fake_ok']


def test_python_only_scanner_gate_and_not_applicable_label(app, tmp_path, monkeypatch):
    py_repo = tmp_path / 'py_repo'
    py_repo.mkdir()
    (py_repo / 'app.py').write_text('x = 1\n')
    empty_repo = tmp_path / 'empty_repo'
    empty_repo.mkdir()
    (empty_repo / 'README.md').write_text('nothing\n')

    spec = make_spec('py_only', languages=['python'])
    monkeypatch.setattr(registry, '_REGISTRY', [spec])
    config = {'scanners': ['py_only']}

    applied = engine.run_scanners_detailed(str(py_repo), config)
    skipped = engine.run_scanners_detailed(str(empty_repo), config)
    assert applied.outcomes['py_only'].status == SUCCESS
    assert [f['tool'] for f in applied.findings] == ['py_only']
    assert skipped.outcomes['py_only'].status == NOT_APPLICABLE
    assert skipped.findings == []
    assert skipped.overall_status == 'failed'      # never a clean assessment

    from shared.models import ScanScannerRun, db
    scan_id = seed_scan(app, 'failed', 0)
    with app.app_context():
        db.session.add(ScanScannerRun(
            scan_id=scan_id, scanner='py_only', status=NOT_APPLICABLE,
            error_message='no detected language applies to this scanner',
            finding_count=0, raw_finding_count=None))
        db.session.commit()

    client = login(app)
    detail = client.get(f'/scans/{scan_id}').get_data(as_text=True)
    assert 'PY_ONLY' in detail and 'Not applicable' in detail
    assert 'Completed' not in detail.split('PY_ONLY', 1)[1][:300]
    home = client.get('/dashboard').get_data(as_text=True)
    assert 'PY_ONLY' in home and 'Not applicable' in home
    assert '0 findings' not in home.split('PY_ONLY', 1)[1][:200]


def test_detect_languages_skips_vendor_trees_symlinks_and_caps(tmp_path, monkeypatch):
    root = tmp_path / 'repo'
    (root / 'node_modules').mkdir(parents=True)
    (root / '.git').mkdir()
    (root / 'vendor').mkdir()
    (root / 'nested').mkdir()
    (root / 'app.py').write_text('x=1')
    (root / 'node_modules' / 'lib.js').write_text('x=1')
    (root / '.git' / 'hook.rb').write_text('x=1')
    (root / 'vendor' / 'lib.php').write_text('x=1')
    (root / 'nested' / 'main.go').write_text('package main')
    (root / 'loop').symlink_to(root, target_is_directory=True)

    assert registry.detect_languages(root) == {'python', 'go'}

    calls = []
    real_scandir = os.scandir

    def counting(path):
        calls.append(path)
        return real_scandir(path)

    monkeypatch.setattr(registry, 'MAX_LANGUAGE_FILES', 2)
    monkeypatch.setattr(os, 'scandir', counting)
    assert isinstance(registry.detect_languages(root), set)
    assert len(calls) <= 2


def test_unknown_scanner_ids_are_ignored_and_logged(caplog):
    with caplog.at_level(logging.WARNING):
        assert registry.selected_scanner_ids(
            {'run_semgrep': True, 'run_bandit': True,
             'run_bandit_legacy': True}) is None
        assert registry.selected_scanner_ids(
            {'scanners': ['semgrep', 'bandit', 'unknown_scanner']}) == {
                'semgrep', 'bandit'}
    assert 'bandit' in caplog.text

    result = engine.run_scanners_detailed(
        '/clone', {'scanners': ['bandit']})
    assert result.outcomes and result.overall_status == 'failed'
    assert all(o.status == 'skipped' for o in result.outcomes.values())


def test_scanner_environment_excludes_secrets(monkeypatch):
    for name in ('DATABASE_URL', 'SECRET_KEY', 'WEBHOOK_SECRET',
                 'BLOCKED_PUSH_SECRET'):
        monkeypatch.setenv(name, f'super-secret-{name}')
    monkeypatch.setenv('PATH', '/usr/bin:/bin')

    env = runner_support.scanner_environment()
    assert env['PATH'] == '/usr/bin:/bin'
    for name in ('DATABASE_URL', 'SECRET_KEY', 'WEBHOOK_SECRET',
                 'BLOCKED_PUSH_SECRET'):
        assert name not in env
        assert f'super-secret-{name}' not in json.dumps(env)
