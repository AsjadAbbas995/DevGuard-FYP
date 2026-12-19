"""Patch 19a: neutral not_applicable status and proxy/cert allow-list."""
import json

import pytest

import pipeline.scan_engine as engine
import pipeline.scanners.registry as registry
import pipeline.scanners.runner_support as runner_support
import pipeline.worker as worker
from pipeline.scanners.outcome import (
    ScannerOutcome, SUCCESS, FAILED, TIMEOUT, NOT_APPLICABLE, SKIPPED,
)
from tests.test_scanner_outcomes import app, fake_clone, job
from tests.test_dgc01_corrections import login


@pytest.fixture(autouse=True)
def restore_registry():
    registry.reset_registry()
    yield
    registry.reset_registry()


def outcome(name, status):
    return ScannerOutcome(name, status, [])


def make_spec(scanner_id, *, languages=None, run=None, parse=None):
    return registry.ScannerSpec(
        id=scanner_id,
        display_name=scanner_id,
        category='sast',
        languages=frozenset(languages) if languages is not None else None,
        binary=scanner_id,
        is_installed=lambda: True,
        timeout_seconds=5,
        command=lambda repo_path, output_file=None: [scanner_id, repo_path],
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


def test_neutral_status_combinations():
    na = outcome('na', NOT_APPLICABLE)
    ok = outcome('ok', SUCCESS)
    bad = outcome('bad', FAILED)

    assert engine.ScanRunResult({'ok': ok, 'na': na}).overall_status == 'completed'
    assert engine.ScanRunResult({'na': na}).overall_status == 'failed'
    assert engine.ScanRunResult({'na': na}).overall_message == \
        engine.NO_SCANNER_APPLIED_MESSAGE
    assert engine.ScanRunResult({'bad': bad, 'na': na}).overall_status == \
        engine.ScanRunResult({'bad': bad}).overall_status == 'failed'
    assert engine.ScanRunResult(
        {'ok': ok, 'bad': bad, 'na': na}).overall_status == \
        engine.ScanRunResult({'ok': ok, 'bad': bad}).overall_status == 'partial'

    # Skipped keeps its Patch-19 behaviour: neutral, not changed by this patch.
    skipped = outcome('skipped', SKIPPED)
    assert engine.ScanRunResult({'ok': ok, 'skipped': skipped}).overall_status == \
        'completed'
    assert engine.ScanRunResult({'skipped': skipped}).overall_status == 'failed'


def test_only_not_applicable_stores_clear_message(app, fake_clone, monkeypatch):
    spec = make_spec('py_only', languages=['python'])
    monkeypatch.setattr(registry, '_REGISTRY', [spec])

    worker.process_job(job(scanners=['py_only']), app)

    from shared.models import Scan, ScanScannerRun
    with app.app_context():
        scan = Scan.query.one()
        run = ScanScannerRun.query.filter_by(scanner='py_only').one()
        assert scan.status == 'failed'
        assert run.status == NOT_APPLICABLE
        assert run.error_message == engine.NO_SCANNER_APPLIED_MESSAGE
        assert run.finding_count == 0
        assert run.raw_finding_count is None


def test_completed_scan_with_not_applicable_row_renders_neutral(
        app, fake_clone, monkeypatch):
    specs = [
        make_spec('fake_ok'),
        make_spec('fake_py', languages=['python']),
    ]
    monkeypatch.setattr(registry, '_REGISTRY', specs)

    worker.process_job(job(scanners=[s.id for s in specs]), app)

    from shared.models import Scan, ScanScannerRun
    with app.app_context():
        scan = Scan.query.one()
        assert scan.status == 'completed'
        rows = {r.scanner: r for r in ScanScannerRun.query.filter_by(
            scan_id=scan.id)}
        assert rows['fake_ok'].status == SUCCESS
        assert rows['fake_py'].status == NOT_APPLICABLE
        assert rows['fake_py'].finding_count == 0
        assert rows['fake_py'].raw_finding_count is None
        scan_id = scan.id

    client = login(app)
    detail = client.get(f'/scans/{scan_id}').get_data(as_text=True)
    dashboard = client.get('/dashboard').get_data(as_text=True)
    scans = client.get('/scans').get_data(as_text=True)

    assert 'Completed' in detail and 'Not applicable' in detail
    py_row = detail.split('FAKE_PY', 1)[1][:300]
    assert 'Not applicable' in py_row and 'status-completed' in py_row
    assert 'id="scan-incomplete-warning"' not in detail
    assert 'Incomplete scan' not in detail
    assert 'not a complete assessment' not in detail
    assert 'incomplete assessment' not in detail

    assert 'Completed' in dashboard and 'Not applicable' in dashboard
    assert 'id="latest-attempt-banner"' not in dashboard

    assert 'Completed' in scans
    assert 'All scanners completed' in scans


def test_posture_and_counts_ignore_not_applicable(app, fake_clone, monkeypatch):
    from shared.models import Finding, PostureScore, Scan, ScanScannerRun
    specs = [
        make_spec('fake_ok'),
        make_spec('fake_py', languages=['python']),
    ]
    monkeypatch.setattr(registry, '_REGISTRY', specs)

    worker.process_job(job(scanners=['fake_ok']), app)
    worker.process_job(job(scanners=['fake_ok', 'fake_py']), app)

    with app.app_context():
        scans = Scan.query.order_by(Scan.id).all()
        assert len(scans) == 2
        first, second = scans
        assert (first.status, second.status) == ('completed', 'completed')
        counts = [Finding.query.filter_by(scan_id=s.id).count() for s in scans]
        scores = [PostureScore.query.filter_by(scan_id=s.id).first().score
                  for s in scans]
        assert counts[0] == counts[1]
        assert scores[0] == scores[1]
        na_row = ScanScannerRun.query.filter_by(
            scan_id=second.id, scanner='fake_py').one()
        assert na_row.status == NOT_APPLICABLE
        assert na_row.finding_count == 0
        assert na_row.raw_finding_count is None


ALLOWED_ENV_NAMES = (
    'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY', 'ALL_PROXY',
    'http_proxy', 'https_proxy', 'no_proxy', 'all_proxy',
    'SSL_CERT_FILE', 'SSL_CERT_DIR', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE',
    'XDG_CACHE_HOME', 'XDG_CONFIG_HOME',
    'TRIVY_CACHE_DIR', 'TRIVY_DB_REPOSITORY', 'TRIVY_JAVA_DB_REPOSITORY',
    'TRIVY_SKIP_DB_UPDATE', 'TRIVY_OFFLINE_SCAN',
)

FORBIDDEN_ENV_NAMES = (
    'DATABASE_URL', 'SECRET_KEY', 'WEBHOOK_SECRET', 'BLOCKED_PUSH_SECRET',
    'GITHUB_TOKEN', 'SEMGREP_APP_TOKEN', 'AWS_SECRET_ACCESS_KEY',
)


def test_scanner_environment_allows_proxy_cert_and_cache_names(monkeypatch):
    for name in ALLOWED_ENV_NAMES:
        monkeypatch.setenv(name, f'allowed-{name.lower()}')

    env = runner_support.scanner_environment()
    for name in ALLOWED_ENV_NAMES:
        assert env[name] == f'allowed-{name.lower()}'


def test_scanner_environment_excludes_all_secrets_and_tokens(monkeypatch):
    for name in FORBIDDEN_ENV_NAMES:
        monkeypatch.setenv(name, f'forbidden-{name.lower()}')

    env = runner_support.scanner_environment()
    for name in FORBIDDEN_ENV_NAMES:
        assert name not in env
        assert f'forbidden-{name.lower()}' not in json.dumps(env)
