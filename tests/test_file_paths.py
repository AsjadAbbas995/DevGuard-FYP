"""Finding paths must be repository-relative, never clone-directory paths."""
import logging
import os

import pytest
from reportlab import rl_config

import pipeline.scan_engine as engine
import pipeline.worker as worker
from pipeline.scanners.outcome import ScannerOutcome, SUCCESS
from shared.paths import relativize_path
from tests.test_dgc01_corrections import login
from tests.test_scanner_outcomes import (  # noqa: F401 - shared fixtures/helpers
    app, fake_clone, job, set_scanners,
)

SEMGREP_REL = 'src/api/app.py'
GITLEAKS_REL = 'config/secrets/.env.example'
TRIVY_PKG = './flask-core'   # deliberately would change if the helper touched Trivy


# ───────────────────────── helper unit tests ─────────────────────────

def test_relativize_absolute_inside_repo():
    assert relativize_path('/repo/src/api/app.py', '/repo') == 'src/api/app.py'


@pytest.mark.parametrize('value, expected', [
    ('a/b.py', 'a/b.py'),
    ('./a/b.py', 'a/b.py'),
    ('a/./b.py', 'a/b.py'),
    ('a/../b.py', 'a/../b.py'),  # non-escaping '..' is preserved
])
def test_relativize_relative_paths(value, expected):
    assert relativize_path(value, '/repo') == expected


def test_relativize_nested_path_is_preserved():
    assert relativize_path('/repo/a/b/c/d.py', '/repo') == 'a/b/c/d.py'


def test_relativize_root_itself_becomes_dot():
    assert relativize_path('/repo', '/repo') == '.'


def test_relativize_outside_root_returns_basename_and_warns(caplog):
    with caplog.at_level(logging.WARNING):
        result = relativize_path('/server/private/clone/app.py', '/repo')
    assert result == 'app.py'
    assert '/' not in result
    assert '/server/private/clone' not in caplog.text


def test_relativize_dotdot_escape_is_contained():
    result = relativize_path('../../etc/passwd', '/repo')
    assert result == 'passwd'
    assert '..' not in result


def test_relativize_prefix_sibling_is_not_inside(caplog):
    with caplog.at_level(logging.WARNING):
        result = relativize_path('/x/scan_1_abcd/file.py', '/x/scan_1_abc')
    assert result == 'file.py'
    assert 'outside the repository root' in caplog.text


def test_relativize_empty_none_and_non_string():
    assert relativize_path('', '/repo') == ''
    assert relativize_path(None, '/repo') == ''
    assert relativize_path(42, '/repo') == 42


def test_relativize_windows_backslashes_are_treated_as_separators():
    # Choice: scanner JSON from Windows uses '\' separators, so all backslashes
    # are normalised to '/'. A literal backslash in a POSIX filename is not
    # preserved; this function only produces display/stored paths.
    assert relativize_path(r'a\\b\\c.py', '/repo') == 'a/b/c.py'
    assert relativize_path(r'C:\\repo\\src\\app.py', 'C:/repo') == 'src/app.py'


def test_relativize_symlinked_root(tmp_path):
    real_root = tmp_path / 'real_repo'
    real_root.mkdir()
    linked_root = tmp_path / 'linked_repo'
    linked_root.symlink_to(real_root, target_is_directory=True)

    real_location = str(real_root / 'src' / 'app.py')
    linked_location = str(linked_root / 'src' / 'app.py')

    assert relativize_path(real_location, str(linked_root)) == 'src/app.py'
    assert relativize_path(linked_location, str(real_root)) == 'src/app.py'


# ─────────────────────── worker integration tests ───────────────────────

def _outcome(name, raw):
    return ScannerOutcome(name, SUCCESS, raw, None, 0, 0.1)


def _semgrep_with_absolute_path(repo_path):
    return _outcome('semgrep', [{
        'check_id': 'py.sqli',
        'path': os.path.join(repo_path, *SEMGREP_REL.split('/')),
        'start': {'line': 3},
        'extra': {'message': 'sql injection', 'severity': 'ERROR'},
    }])


def _trivy_with_package_name(repo_path):
    return _outcome('trivy', [{
        'VulnerabilityID': 'CVE-2024-0001', 'Severity': 'HIGH',
        'PkgName': TRIVY_PKG, 'Title': 'bad',
    }])


def _gitleaks_with_absolute_path(repo_path):
    return _outcome('gitleaks', [{
        'RuleID': 'aws-key',
        'File': os.path.join(repo_path, *GITLEAKS_REL.split('/')),
        'StartLine': 1,
        'Description': 'AWS key',
    }])


def _run_scan(app, fake_clone, monkeypatch):
    set_scanners(monkeypatch, _semgrep_with_absolute_path,
                 _trivy_with_package_name, _gitleaks_with_absolute_path)
    worker.process_job(job(), app)
    from shared.models import Scan
    with app.app_context():
        return Scan.query.order_by(Scan.id.desc()).first().id


def test_worker_stores_relative_paths_and_exports_show_them(
        app, fake_clone, monkeypatch):
    from shared.models import Finding

    scan_id = _run_scan(app, fake_clone, monkeypatch)

    with app.app_context():
        by_tool = {
            f.tool: f.file_path for f in
            Finding.query.filter_by(scan_id=scan_id).all()
        }
    assert by_tool == {
        'semgrep': SEMGREP_REL,
        'gitleaks': GITLEAKS_REL,
        'trivy': TRIVY_PKG,
    }
    for value in by_tool.values():
        assert not value.startswith('/')
        assert 'tmp_scans' not in value
        assert f'scan_{scan_id}_' not in value

    client = login(app)
    pages = {
        'findings': client.get('/findings').get_data(as_text=True),
        'scan_detail': client.get(f'/scans/{scan_id}').get_data(as_text=True),
        'csv': client.get(f'/export/csv/{scan_id}').get_data(as_text=True),
    }
    # Uncompressed ReportLab output keeps the literal text searchable.
    monkeypatch.setattr(rl_config, 'pageCompression', 0)
    pages['pdf'] = client.get(f'/export/pdf/{scan_id}').get_data().decode('latin-1')

    for name, text in pages.items():
        for expected in (SEMGREP_REL, GITLEAKS_REL, TRIVY_PKG):
            assert expected in text, name
        assert 'tmp_scans' not in text, name
        assert f'scan_{scan_id}_' not in text, name
