"""Patch 24 failing-first tests: safe scanner errors, docs and toggle CSS.

All page tests use the SQLite app fixture from the Patch 23 tests. No real
.env, PostgreSQL database, scanner binary or network is used.
"""
import html
import re
from pathlib import Path

from tests.test_patch23_scanner_messages import (  # noqa: F401 (fixture)
    _seed_scan_run, app,
)

ROOT = Path(__file__).resolve().parents[1]


def _error_cell(body):
    match = re.search(r'<td class="scanner-error">(.*?)</td>', body, re.S)
    assert match, 'no scanner error cell in page'
    return html.unescape(match.group(1)).strip()


def _body_with_error(app, message):
    scan_id = _seed_scan_run(app, 'failed', message)
    client = app.test_client()
    from tests.test_patch22_repo_config import login
    login(client, 'admin')
    response = client.get(f'/scans/{scan_id}')
    assert response.status_code == 200
    return response.get_data(as_text=True)


# ── 1. stored scanner error messages ────────────────────────────────

def test_stored_home_path_error_message_is_redacted(app):
    home = str(Path.home())
    body = _body_with_error(app, f'error at {home}/x while scanning')
    text = _error_cell(body)
    assert '<home>/x' in text, text
    assert home not in text, text


def test_stored_error_message_is_capped_at_400_chars(app):
    body = _body_with_error(app, 'E' * 600)
    text = _error_cell(body)
    assert len(text) == 400, (len(text), text[:80])
    assert set(text) == {'E'}, text[:80]


# ── 2. README scanner installation instructions ──────────────────────

def test_readme_makes_pipx_symlink_conditional():
    readme = (ROOT / 'README.md').read_text(encoding='utf-8')
    assert 'pipx environment --value PIPX_BIN_DIR' in readme
    assert re.search(
        r'if\s+\[\s+"\$\(pipx environment --value PIPX_BIN_DIR\)"\s+!=\s+'
        r'"\$HOME/\.local/bin"\s*\];\s*then', readme), readme
    assert re.search(
        r'ln -sf "\$\(pipx environment --value PIPX_BIN_DIR\)/semgrep" '
        r'~/\.local/bin/semgrep', readme), readme


def test_readme_explains_how_to_remove_a_venv_semgrep():
    readme = (ROOT / 'README.md').read_text(encoding='utf-8')
    assert re.search(r'\./venv/bin/pip uninstall semgrep', readme), readme
    assert 'which semgrep' in readme
    assert re.search(r'outside', readme, re.I), readme


# ── 3. disabled scanner toggle styling ───────────────────────────────

def test_disabled_scanner_toggle_is_dimmed_without_dimming_label():
    css = (ROOT / 'dashboard/static/css/main.css').read_text(encoding='utf-8')
    assert re.search(
        r'\.scanner-toggle-input:disabled\s*~\s*\.scanner-card-header\s*'
        r'\.toggle-slider\s*\{[^}]*opacity:\s*0\.6', css), css
    assert re.search(
        r'\.scanner-toggle-input:disabled\s*~\s*\.scanner-card-header\s*'
        r'\.toggle\s*\{[^}]*cursor:\s*not-allowed', css), css
    assert re.search(
        r'\.scanner-toggle-input:disabled\s*~\s*\.scanner-card-header\s*'
        r'\.toggle-label\s*\{[^}]*color:\s*var\(--text-2\)', css), css


def test_every_scan_detail_error_location_uses_the_same_filter():
    template = (ROOT / 'dashboard/templates/scan_detail.html').read_text(
        encoding='utf-8')
    assert '{{ (r.error_message or \'\')|scanner_error }}' in template
    assert '{{ scanner_runs_error|scanner_error }}' in template
    assert template.count('|scanner_error') == 2
