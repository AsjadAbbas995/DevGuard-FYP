"""Patch 20: Bandit as the fourth scanner.

SQLite only, no network and no real scanner binary: command construction,
discovery, runner outcomes, parsing, relativization, selection, confidence
scoring and rendering are all exercised with recorded JSON and fakes.
"""
import json
import logging
import os
import shutil
import subprocess
import tempfile
from dataclasses import replace
from datetime import datetime

import pytest
from reportlab import rl_config

import pipeline.confidence_filter as cf
import pipeline.scan_engine as engine
import pipeline.scanners.bandit_runner as br
import pipeline.scanners.parser as parser
import pipeline.scanners.registry as registry
import pipeline.scanners.runner_support as runner_support
import pipeline.worker as worker
from pipeline.scanners.outcome import (
    ScannerOutcome, SUCCESS, FAILED, TIMEOUT, NOT_INSTALLED, PARSE_FAILED,
)
from tests.test_dgc01_corrections import login, seed_scan
from tests.test_pdf_export import pdf as pdf_response, tokens as pdf_tokens
from tests.test_scanner_outcomes import (
    app, fake_clone, job, proc, fake_run_writing,
)


@pytest.fixture(autouse=True)
def restore_registry():
    registry.reset_registry()
    yield
    registry.reset_registry()


@pytest.fixture(autouse=True)
def uncompressed_pdf(monkeypatch):
    monkeypatch.setattr(rl_config, 'pageCompression', 0)


# A recorded Bandit JSON report. `code` holds a source snippet on purpose:
# the normalizer must never copy it into the database.
BANDIT_REPORT = {
    'errors': [],
    'generated_at': '2026-11-20T12:00:00Z',
    'metrics': {'_totals': {'loc': 10, 'nosec': 1}},
    'results': [
        {
            'code': 'PASSWORD = "secret-value-should-not-be-stored"',
            'filename': '/clone/src/app.py',
            'issue_confidence': 'HIGH',
            'issue_severity': 'HIGH',
            'issue_text': 'Call to subprocess with shell=True',
            'line_number': 7,
            'line_range': [7],
            'test_id': 'B602',
            'test_name': 'subprocess_popen_with_shell_equals_true',
        },
        {
            'code': 'assert condition',
            'filename': '/clone/tests/test_app.py',
            'issue_confidence': 'HIGH',
            'issue_severity': 'LOW',
            'issue_text': 'Assert used',
            'line_number': 12,
            'line_range': [12],
            'test_id': 'B101',
            'test_name': 'assert_used',
        },
    ],
}


def bandit_finding(**overrides):
    finding = {
        'tool': 'bandit',
        'rule_id': 'B602',
        'file_path': '/clone/src/app.py',
        'line_number': 7,
        'message': 'Call to subprocess with shell=True',
        'raw_severity': 'HIGH',
        'normalized_severity': 8.5,
    }
    finding.update(overrides)
    return finding


# ───────────────────── registry / command / discovery ─────────────────────

def test_registry_entry_has_required_shape():
    spec = registry.get_scanner('bandit')
    assert spec is not None
    assert (spec.id, spec.display_name, spec.category) == (
        'bandit', 'Bandit', 'sast')
    assert spec.languages == frozenset({'python'})
    assert spec.timeout_seconds == 180
    assert spec.config_selectable is True
    assert spec.parse is parser.normalize_bandit
    assert spec.run is br.execute_bandit


def test_bandit_command_is_exact_and_has_no_repo_controlled_flags(monkeypatch):
    monkeypatch.setattr(registry, 'bandit_executable',
                        lambda: '/venv/bin/bandit')
    command = registry.bandit_command(
        '/clone', '/private/bandit_output.json', '/private/bandit.ini')
    assert command == [
        '/venv/bin/bandit', '-r', '-f', 'json', '-o',
        '/private/bandit_output.json', '-q', '--ignore-nosec', '--ini',
        '/private/bandit.ini', '-x',
        ','.join([
            '.git', 'node_modules', 'vendor', 'venv', '.venv', 'env',
            'site-packages', 'dist', 'build', '__pycache__', '.tox',
        ]),
        '--', '/clone',
    ]
    assert '--ignore-nosec' in command        # deliberate, documented in README
    assert command[command.index('--ini') + 1] == '/private/bandit.ini'
    assert '-c' not in command                # no repository config file is read
    assert all(isinstance(part, str) for part in command)


def test_bandit_executable_prefers_sibling_of_sys_executable(monkeypatch):
    monkeypatch.setattr(registry.sys, 'executable', '/venv/bin/python')
    monkeypatch.setattr(registry.os.path, 'isfile',
                        lambda path: path == '/venv/bin/bandit')
    monkeypatch.setattr(registry.os, 'access', lambda path, mode: True)

    def no_path_lookup(name):
        pytest.fail(f'PATH lookup must not run when a sibling exists: {name}')

    monkeypatch.setattr(registry.shutil, 'which', no_path_lookup)
    assert registry.bandit_executable() == '/venv/bin/bandit'


def test_bandit_executable_falls_back_to_path(monkeypatch):
    monkeypatch.setattr(registry.sys, 'executable', '/venv/bin/python')
    monkeypatch.setattr(registry.os.path, 'isfile', lambda path: False)
    seen = []

    def fake_which(name):
        seen.append(name)
        return '/usr/bin/bandit'

    monkeypatch.setattr(registry.shutil, 'which', fake_which)
    assert registry.bandit_executable() == '/usr/bin/bandit'
    assert seen == ['bandit']


def test_bandit_executable_returns_none_when_not_installed(monkeypatch):
    monkeypatch.setattr(registry.os.path, 'isfile', lambda path: False)
    monkeypatch.setattr(registry.shutil, 'which', lambda name: None)
    assert registry.bandit_executable() is None


# ───────────────────── runner outcomes ─────────────────────

@pytest.mark.parametrize('rc', [0, 1])
def test_runner_accepts_exit_0_and_1(monkeypatch, rc):
    monkeypatch.setattr(registry, 'bandit_executable',
                        lambda: '/venv/bin/bandit')
    seen = {}
    content = json.dumps(BANDIT_REPORT)

    def fake_run(cmd, **kwargs):
        seen['cmd'] = list(cmd)
        seen['kwargs'] = kwargs
        return fake_run_writing('-o', rc=rc, content=content)(cmd, **kwargs)

    monkeypatch.setattr(runner_support.subprocess, 'run', fake_run)
    outcome = br.execute_bandit('/clone')

    assert outcome.status == SUCCESS
    assert outcome.exit_code == rc
    assert outcome.findings == BANDIT_REPORT['results']
    ini_path = seen['cmd'][seen['cmd'].index('--ini') + 1]
    assert seen['cmd'] == registry.bandit_command(
        '/clone', seen['cmd'][5], ini_path)
    assert seen['cmd'][5].startswith('/tmp/devguard_bandit_')
    assert seen['kwargs']['cwd'] == os.path.dirname(seen['cmd'][5])
    assert seen['kwargs']['cwd'].startswith('/tmp/devguard_bandit_')
    assert seen['kwargs']['timeout'] == 180
    assert 'shell' not in seen['kwargs']
    assert not os.path.exists(seen['cmd'][5])  # private dir cleaned up
    assert not os.path.exists(ini_path)        # private ini cleaned up too


def test_private_ini_is_empty_outside_clone_and_removed(tmp_path, monkeypatch):
    """The --ini file exists at run time only, outside the scanned clone."""
    repo = tmp_path / 'clone'
    repo.mkdir()
    monkeypatch.setattr(registry, 'bandit_executable',
                        lambda: '/venv/bin/bandit')
    seen = {}

    def fake_run(cmd, **kwargs):
        ini = cmd[cmd.index('--ini') + 1]
        repo_real = os.path.realpath(str(repo))
        ini_real = os.path.realpath(ini)
        seen.update(
            ini=ini,
            exists=os.path.isfile(ini),
            size=os.path.getsize(ini) if os.path.isfile(ini) else None,
            parent=os.path.dirname(ini),
            cwd=kwargs['cwd'],
            under_clone=(os.path.commonpath([repo_real, ini_real]) ==
                         repo_real),
        )
        return fake_run_writing(
            '-o', rc=0, content='{"errors": [], "results": []}')(cmd, **kwargs)

    monkeypatch.setattr(runner_support.subprocess, 'run', fake_run)
    outcome = br.execute_bandit(str(repo))

    assert outcome.status == SUCCESS
    assert seen['exists'] is True
    assert seen['size'] == 0
    assert os.path.basename(seen['parent']).startswith('devguard_bandit_')
    assert seen['parent'].startswith(tempfile.gettempdir())
    assert seen['cwd'] == seen['parent']  # keeps -x names literal
    assert seen['under_clone'] is False
    assert not os.path.exists(seen['ini'])   # removed with the private dir
    assert not os.path.exists(seen['parent'])


def test_command_uses_private_ini_even_when_clone_has_bandit_config(
        tmp_path, monkeypatch):
    """A repository .bandit file must not replace the private --ini path."""
    repo = tmp_path / 'clone'
    repo.mkdir()
    (repo / '.bandit').write_text('[bandit]\nskips: B101,B602\n')
    monkeypatch.setattr(registry, 'bandit_executable',
                        lambda: '/venv/bin/bandit')
    seen = {}

    def fake_run(cmd, **kwargs):
        seen['cmd'] = list(cmd)
        return fake_run_writing(
            '-o', rc=1, content=json.dumps(BANDIT_REPORT))(cmd, **kwargs)

    monkeypatch.setattr(runner_support.subprocess, 'run', fake_run)
    outcome = br.execute_bandit(str(repo))

    assert outcome.status == SUCCESS
    command = seen['cmd']
    ini = command[command.index('--ini') + 1]
    assert os.path.normcase(os.path.realpath(ini)) != os.path.normcase(
        os.path.realpath(str(repo / '.bandit')))
    assert os.path.commonpath([os.path.realpath(str(repo)),
                               os.path.realpath(ini)]) != os.path.realpath(
        str(repo))
    assert not os.path.exists(ini)  # removed with the private directory


# OPTIONAL REAL-BINARY TEST. This is the only test in this module that runs a
# real scanner binary; it skips cleanly on CI machines without Bandit.
_OPTIONAL_REAL_BANDIT = registry.bandit_executable()


@pytest.mark.skipif(_OPTIONAL_REAL_BANDIT is None,
                    reason='OPTIONAL REAL-BINARY TEST: Bandit not installed')
def test_optional_real_bandit_ini_beats_repo_config_nosec_and_exclusions(
        tmp_path):
    repo = tmp_path / 'real_repo'
    repo.mkdir()
    (repo / 'app.py').write_text(
        'import subprocess\n\n\n'
        'def check(value):\n'
        '    assert value\n'
        '    subprocess.run("ls", shell=True)  # nosec\n'
    )
    (repo / '.bandit').write_text('[bandit]\nskips: B101,B602\n')
    (repo / 'setup.cfg').write_text('[bandit]\nskips: B101,B602\n')
    (repo / 'pyproject.toml').write_text(
        '[tool.bandit]\nskips = ["B101", "B602"]\n')
    (repo / 'tox.ini').write_text('[bandit]\nskips: B101,B602\n')
    (repo / 'vendor').mkdir()
    (repo / 'vendor' / 'excluded.py').write_text(
        'import subprocess\nsubprocess.run("ls", shell=True)\n')

    workdir = runner_support.private_report_dir('devguard_bandit_real_')
    try:
        ini = runner_support.create_empty_private_ini(
            os.path.join(workdir, 'bandit.ini'))
        output = os.path.join(workdir, 'bandit_output.json')
        command = registry.bandit_command(str(repo), output, ini)
        completed = subprocess.run(
            command, cwd=workdir, capture_output=True, text=True,
            env=runner_support.scanner_environment(), timeout=180)

        assert completed.returncode == 1
        assert 'Found project level .bandit file' not in completed.stderr
        # -f json / -o: the structured report was written to our private file.
        with open(output, encoding='utf-8') as handle:
            report = json.load(handle)
        test_ids = {item['test_id'] for item in report['results']}
        assert {'B101', 'B602'} <= test_ids   # .bandit skips and # nosec ignored
        # -x: the excluded vendor tree produced no finding even with --ini.
        assert all('vendor' not in item['filename']
                   for item in report['results']), [
            item['filename'] for item in report['results']]
        assert report['errors'] == []
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


@pytest.mark.parametrize('rc', [2, 3, -9])
def test_runner_rejects_other_exit_codes(monkeypatch, rc):
    monkeypatch.setattr(registry, 'bandit_executable',
                        lambda: '/venv/bin/bandit')
    monkeypatch.setattr(runner_support.subprocess, 'run',
                        fake_run_writing('-o', rc=rc, content='{}', err='boom'))
    outcome = br.execute_bandit('/clone')
    assert outcome.status == FAILED
    assert outcome.findings == []
    assert f'exit code {rc}' in outcome.error
    assert 'boom' in outcome.error


@pytest.mark.parametrize('content', ['', '{bad json', '[]', '{"results": {}}'])
def test_runner_empty_or_unparseable_output_is_parse_failed(
        monkeypatch, content):
    monkeypatch.setattr(registry, 'bandit_executable',
                        lambda: '/venv/bin/bandit')
    monkeypatch.setattr(runner_support.subprocess, 'run',
                        fake_run_writing('-o', rc=1, content=content))
    outcome = br.execute_bandit('/clone')
    assert outcome.status == PARSE_FAILED
    assert outcome.findings == []
    assert outcome.exit_code == 1


def test_runner_no_report_file_is_parse_failed(monkeypatch):
    monkeypatch.setattr(registry, 'bandit_executable',
                        lambda: '/venv/bin/bandit')
    monkeypatch.setattr(runner_support.subprocess, 'run',
                        lambda cmd, **kw: proc(0))
    outcome = br.execute_bandit('/clone')
    assert outcome.status == PARSE_FAILED
    assert 'no report file' in outcome.error


def test_runner_scan_errors_fail_with_count_and_first_three_files(monkeypatch):
    monkeypatch.setattr(registry, 'bandit_executable',
                        lambda: '/venv/bin/bandit')
    report = {
        'errors': [
            {'filename': 'a.py', 'reason': 'one'},
            {'filename': 'b.py', 'reason': 'two'},
            {'filename': 'c.py', 'reason': 'three'},
            {'filename': 'd.py', 'reason': 'four'},
        ],
        'results': [BANDIT_REPORT['results'][0]],
    }
    monkeypatch.setattr(runner_support.subprocess, 'run',
                        fake_run_writing('-o', rc=1, content=json.dumps(report)))
    outcome = br.execute_bandit('/clone')
    assert outcome.status == FAILED
    assert outcome.findings == []            # failed scanner findings not stored
    assert '4 scan error' in outcome.error
    for name in ('a.py', 'b.py', 'c.py'):
        assert name in outcome.error
    assert 'd.py' not in outcome.error       # only the first three are named


def test_runner_missing_binary_is_not_installed(monkeypatch):
    monkeypatch.setattr(registry, 'bandit_executable', lambda: None)
    called = []

    def forbidden(cmd, **kwargs):
        called.append(cmd)

    monkeypatch.setattr(runner_support.subprocess, 'run', forbidden)
    outcome = br.execute_bandit('/clone')
    assert outcome.status == NOT_INSTALLED
    assert outcome.findings == []
    assert called == []


def test_runner_timeout_is_explicit(monkeypatch):
    import subprocess as real_subprocess
    monkeypatch.setattr(registry, 'bandit_executable',
                        lambda: '/venv/bin/bandit')

    def timing_out(cmd, **kwargs):
        raise real_subprocess.TimeoutExpired(cmd, kwargs['timeout'])

    monkeypatch.setattr(runner_support.subprocess, 'run', timing_out)
    outcome = br.execute_bandit('/clone')
    assert outcome.status == TIMEOUT
    assert 'timed out after 180s' in outcome.error


# ───────────────────── normalization ─────────────────────

def test_normalize_bandit_maps_severities_and_stores_only_seven_keys(caplog):
    raw = [
        dict(BANDIT_REPORT['results'][0]),
        dict(BANDIT_REPORT['results'][1], issue_severity='MEDIUM'),
        dict(BANDIT_REPORT['results'][1], issue_severity='LOW'),
        dict(BANDIT_REPORT['results'][1], issue_severity='UNEXPECTED'),
    ]
    with caplog.at_level(logging.WARNING):
        findings = parser.normalize_bandit(raw)

    assert [f['normalized_severity'] for f in findings] == [8.5, 5.0, 2.0, 2.0]
    assert [f['raw_severity'] for f in findings] == [
        'HIGH', 'MEDIUM', 'LOW', 'UNEXPECTED']
    assert 'UNEXPECTED' in caplog.text
    expected_keys = {'tool', 'rule_id', 'file_path', 'line_number',
                     'message', 'raw_severity', 'normalized_severity'}
    for finding in findings:
        assert set(finding) == expected_keys
        assert 'code' not in finding
        assert 'secret-value-should-not-be-stored' not in json.dumps(finding)
    assert findings[0]['tool'] == 'bandit'
    assert findings[0]['rule_id'] == 'B602'
    assert findings[0]['file_path'] == '/clone/src/app.py'
    assert findings[0]['line_number'] == 7
    assert findings[0]['message'] == 'Call to subprocess with shell=True'


def test_recorded_report_flows_from_runner_to_normalizer(monkeypatch):
    monkeypatch.setattr(registry, 'bandit_executable',
                        lambda: '/venv/bin/bandit')
    monkeypatch.setattr(runner_support.subprocess, 'run',
                        fake_run_writing('-o', rc=1,
                                         content=json.dumps(BANDIT_REPORT)))
    normalized = parser.normalize_bandit(br.execute_bandit('/clone').findings)
    assert [(f['rule_id'], f['normalized_severity']) for f in normalized] == [
        ('B602', 8.5), ('B101', 2.0)]
    assert all(f['tool'] == 'bandit' for f in normalized)


# ───────────────────── selection, gate and relativization ─────────────────────

def _only_bandit_spec(**changes):
    """Isolate the real Bandit spec so no other binary can be invoked."""
    spec = replace(registry.get_scanner('bandit'), **changes)
    registry._REGISTRY[:] = [spec]
    return spec


def test_bandit_language_gate_and_flagless_selection(tmp_path, monkeypatch):
    py_repo = tmp_path / 'py_repo'
    py_repo.mkdir()
    (py_repo / 'app.py').write_text('x = 1\n')
    js_repo = tmp_path / 'js_repo'
    js_repo.mkdir()
    (js_repo / 'app.js').write_text('x = 1\n')

    _only_bandit_spec(
        run=lambda path: ScannerOutcome('bandit', SUCCESS, [bandit_finding()]))

    applied = engine.run_scanners_detailed(str(py_repo), {})
    assert applied.outcomes['bandit'].status == SUCCESS
    assert [f['tool'] for f in applied.findings] == ['bandit']

    not_applicable = engine.run_scanners_detailed(str(js_repo), {})
    assert not_applicable.outcomes['bandit'].status == 'not_applicable'
    assert not_applicable.findings == []

    # Bandit is config-selectable; an explicit False skips it on this path.
    still_on = engine.run_scanners_detailed(
        str(py_repo), {'run_bandit': False})
    assert still_on.outcomes['bandit'].status == 'skipped'

    # An explicit config list filters every entry, including flag-less ones.
    skipped = engine.run_scanners_detailed(
        str(py_repo), {'scanners': ['semgrep']})
    assert skipped.outcomes['bandit'].status == 'skipped'
    assert registry.selected_scanner_ids({'scanners': ['bandit']}) == set()


def test_worker_relativizes_bandit_paths(app, fake_clone, monkeypatch):
    captured = {}

    def fake_scan(path, config):
        captured['path'] = path
        return engine.ScanRunResult(
            outcomes={'bandit': ScannerOutcome('bandit', SUCCESS)},
            findings=[bandit_finding(
                file_path=os.path.join(path, 'src', 'app.py'))])

    monkeypatch.setattr(worker, 'run_scanners_detailed', fake_scan)
    worker.process_job(job(), app)

    from shared.models import Finding
    with app.app_context():
        stored = Finding.query.filter_by(tool='bandit').one()
        assert stored.file_path == os.path.join('src', 'app.py')
    assert captured['path']


# ───────────────────── confidence scoring ─────────────────────

@pytest.mark.parametrize('path,score,label', [
    ('src/app.py', 8.0, 'Confirmed'),
    ('tests/test_app.py', 5.0, 'Review Needed'),
])
def test_bandit_uses_generic_confidence_scoring(path, score, label):
    finding = bandit_finding(file_path=path)
    filtered = cf.apply_confidence_filter([dict(finding)])
    assert len(filtered) == 1                   # never dropped
    assert filtered[0]['confidence_score'] == score
    assert cf.get_confidence_label(score) == label
    assert filtered[0]['confidence_label'] == label
    # No tool-specific branch applies: no semgrep -1.5, no gitleaks +1.0,
    # no trivy path exemption or NVD +0.5.
    assert cf.score_finding(dict(finding), []) == score


# ───────────────────── UI and exports ─────────────────────

def seed_bandit_scan(app):
    from shared.models import Finding, ScanScannerRun, db
    scan_id = seed_scan(app, 'completed', 0, score=8.0)
    with app.app_context():
        db.session.add(ScanScannerRun(
            scan_id=scan_id, scanner='semgrep', status='success',
            finding_count=1, raw_finding_count=1))
        db.session.add(ScanScannerRun(
            scan_id=scan_id, scanner='bandit', status='success',
            finding_count=1, raw_finding_count=1))
        db.session.add(Finding(
            scan_id=scan_id, tool='semgrep', rule_id='S1', file_path='a.py',
            line_number=1, message='semgrep-only finding',
            raw_severity='ERROR', normalized_severity=8.5,
            confidence_label='Confirmed', confidence_score=9.0))
        db.session.add(Finding(
            scan_id=scan_id, tool='bandit', rule_id='B602',
            file_path='src/app.py', line_number=7,
            message='bandit-only finding', raw_severity='HIGH',
            normalized_severity=8.5, confidence_label='Confirmed',
            confidence_score=8.0))
        db.session.commit()
    return scan_id


def test_tool_filter_accepts_bandit_and_renders_badge(app):
    client = login(app)
    scan_id = seed_bandit_scan(app)

    options = client.get('/findings').get_data(as_text=True)
    assert '<option value="bandit"' in options
    assert '>Bandit</option>' in options

    filtered = client.get('/findings?tool=bandit').get_data(as_text=True)
    assert 'bandit-only finding' in filtered
    assert 'semgrep-only finding' not in filtered
    assert 'class="tool-badge tool-bandit"' in filtered
    assert 'BANDIT' in filtered

    detail_options = client.get(f'/scans/{scan_id}').get_data(as_text=True)
    assert '<option value="bandit"' in detail_options
    detail = client.get(f'/scans/{scan_id}?tool=bandit').get_data(as_text=True)
    assert 'bandit-only finding' in detail
    assert 'semgrep-only finding' not in detail
    assert 'class="tool-badge tool-bandit"' in detail

    dashboard = client.get('/dashboard').get_data(as_text=True)
    assert 'class="tool-badge tool-bandit"' in dashboard
    assert 'BANDIT' in dashboard


def test_csv_and_pdf_exports_include_bandit(app):
    client = login(app)
    scan_id = seed_bandit_scan(app)

    csv_text = client.get(f'/export/csv/{scan_id}').get_data().decode(
        'utf-8-sig')
    assert 'BANDIT' in csv_text
    assert 'bandit-only finding' in csv_text

    tokens = pdf_tokens(pdf_response(client, scan_id))
    assert 'BANDIT' in tokens
    assert 'bandit-only finding' in ' '.join(tokens)


def test_css_has_a_tokenised_bandit_badge_for_both_themes():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    css = open(os.path.join(root, 'dashboard', 'static', 'css', 'main.css'),
               encoding='utf-8').read()
    start = css.index('.tool-bandit {')
    rule = css[start:css.index('}', start)]
    assert 'background: var(--medium-bg)' in rule
    assert 'color: var(--badge-medium-text)' in rule
    assert '#[0-9a-fA-F]' not in rule
    # Tokens are redefined under [data-theme="light"], so one token-driven
    # rule covers the dark default and the opt-in light theme.
    assert '[data-theme="light"]' in css
