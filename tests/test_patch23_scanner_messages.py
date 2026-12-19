"""Patch 23: actionable scanner-install messages and bounded crash details.

Every test is deterministic: missing tools are simulated with an empty PATH,
and crashing tools with a tiny fake executable that writes stderr and exits.
No real scanner binary, .env file or non-SQLite database is used.
"""
import sys
from datetime import datetime
from pathlib import Path

import pytest

import pipeline.scanners.bandit_runner as br
import pipeline.scanners.gitleaks_runner as gl
import pipeline.scanners.registry as registry
import pipeline.scanners.semgrep_runner as sg
import pipeline.scanners.trivy_runner as tv
from pipeline.scanners.outcome import NOT_INSTALLED, PARSE_FAILED
from tests.test_patch22_repo_config import app, login  # noqa: F401 (fixture)


NOT_FOUND_TAIL = 'not found on PATH; see README, Installing scanners'
TOOLS = ('semgrep', 'trivy', 'gitleaks', 'bandit')


def _repo_dir(tmp_path):
    """A real directory, so subprocess cwd errors cannot masquerade as PATH."""
    repo = tmp_path / 'repo'
    repo.mkdir(exist_ok=True)
    return str(repo)


def _empty_path(monkeypatch, tmp_path):
    """Make every PATH lookup fail without changing the current directory."""
    empty = tmp_path / 'empty-bin'
    empty.mkdir()
    monkeypatch.setenv('PATH', str(empty))
    return empty


def _fake_semgrep(monkeypatch, tmp_path, stderr, rc=2):
    """Install a fake `semgrep` executable that fails with known stderr."""
    fake_bin = tmp_path / 'fake-bin'
    fake_bin.mkdir(exist_ok=True)
    script = fake_bin / 'semgrep'
    script.write_text(
        f'#!{sys.executable}\n'
        'import sys\n'
        f'sys.stderr.write({stderr!r})\n'
        'sys.stderr.flush()\n'
        f'sys.exit({rc})\n',
        encoding='utf-8',
    )
    script.chmod(0o755)
    monkeypatch.setenv('PATH', str(fake_bin))
    return script


def _seed_scan_run(app, status, error, exit_code=None):
    """Store one scanner run and return its scan id."""
    from shared.models import Repo, Scan, ScanScannerRun, db
    with app.app_context():
        repo = Repo.query.first()
        scan = Scan(repo_id=repo.id, commit_hash='abcdef1234567890',
                    status='completed',
                    started_at=datetime(2026, 11, 30, 12, 0))
        db.session.add(scan)
        db.session.commit()
        db.session.add(ScanScannerRun(
            scan_id=scan.id, scanner='semgrep', status=status,
            error_message=error, exit_code=exit_code,
            duration_seconds=0.1, finding_count=0, raw_finding_count=0))
        db.session.commit()
        return scan.id


def _visible_text(fragment):
    import html as html_lib
    import re
    return html_lib.unescape(re.sub(r'<[^>]+>', ' ', fragment))


# ── missing tools ───────────────────────────────────────────────────

def test_missing_tools_report_actionable_path_message(app, monkeypatch, tmp_path):
    _empty_path(monkeypatch, tmp_path)
    monkeypatch.setattr(registry, 'bandit_executable', lambda: None)

    repo = _repo_dir(tmp_path)
    outcomes = {
        'semgrep': sg.execute_semgrep(repo),
        'trivy': tv.execute_trivy(repo),
        'gitleaks': gl.execute_gitleaks(repo),
        'bandit': br.execute_bandit(repo),
    }
    for tool, outcome in outcomes.items():
        assert outcome.status == NOT_INSTALLED, (tool, outcome)
        assert outcome.error == f'{tool} {NOT_FOUND_TAIL}', (tool, outcome.error)


def test_configure_page_names_every_missing_tool(app, monkeypatch, tmp_path):
    _empty_path(monkeypatch, tmp_path)
    monkeypatch.setattr(registry, 'bandit_executable', lambda: None)
    client = app.test_client()
    with app.app_context():
        from shared.models import Repo
        repo_id = Repo.query.first().id
    login(client, 'writer')
    body = client.get(f'/repositories/{repo_id}/config').get_data(as_text=True)
    for tool in TOOLS:
        assert f'{tool} {NOT_FOUND_TAIL}' in body, tool


def test_scan_detail_shows_actionable_not_found_message(app, monkeypatch, tmp_path):
    _empty_path(monkeypatch, tmp_path)
    outcome = sg.execute_semgrep(_repo_dir(tmp_path))
    assert outcome.status == NOT_INSTALLED
    scan_id = _seed_scan_run(app, outcome.status, outcome.error, outcome.exit_code)

    client = app.test_client()
    login(client, 'admin')
    body = client.get(f'/scans/{scan_id}').get_data(as_text=True)
    assert f'semgrep {NOT_FOUND_TAIL}' in body


# ── crashing tools ──────────────────────────────────────────────────

def test_crash_keeps_output_unreadable_row_with_first_stderr_line(
        app, monkeypatch, tmp_path):
    home = str(Path.home())
    first = f'CRASH {home}/venv/bin/semgrep: fatal error '
    _fake_semgrep(monkeypatch, tmp_path,
                  first + 'X' * 240 + '\nSECOND LINE MUST NOT APPEAR\n')

    outcome = sg.execute_semgrep(_repo_dir(tmp_path))
    assert outcome.status == PARSE_FAILED, outcome
    assert '<home>/venv/bin/semgrep' in outcome.error
    assert home not in outcome.error
    assert 'SECOND LINE MUST NOT APPEAR' not in outcome.error
    assert 'CRASH' in outcome.error

    scan_id = _seed_scan_run(app, outcome.status, outcome.error, outcome.exit_code)
    client = app.test_client()
    login(client, 'admin')
    body = client.get(f'/scans/{scan_id}').get_data(as_text=True)
    rows = [row for row in body.split('</tr>') if 'SEMGREP' in row.upper()]
    assert rows, body
    row_text = _visible_text(rows[0])
    assert 'Output could not be read' in row_text
    assert 'CRASH <home>/venv/bin/semgrep' in row_text
    assert 'SECOND LINE MUST NOT APPEAR' not in row_text


def test_crash_stderr_line_is_truncated_to_200_chars(monkeypatch, tmp_path):
    _fake_semgrep(monkeypatch, tmp_path, 'E' * 260 + '\nlater\n')
    outcome = sg.execute_semgrep(_repo_dir(tmp_path))
    assert outcome.status == PARSE_FAILED
    shown = outcome.error.split('stderr: ', 1)[1]
    assert len(shown) == 200, (len(shown), shown)
    assert set(shown) == {'E'}
    assert 'later' not in outcome.error
