"""Patch 25a-1 failing-first tests for the accepted Patch 25a follow-up.

These tests use the in-memory SQLite fixtures from tests/conftest.py and read
static files only. No .env, PostgreSQL database, commit, push or tag is used.
"""
import re
from pathlib import Path

import pytest

from pipeline.scanners import registry

ROOT = Path(__file__).resolve().parents[1]


def parser_module():
    import importlib
    return importlib.import_module('pipeline.scanners.parser')


def osv_report(vulnerability, *, name='Flask', version='0.5',
               ecosystem='PyPI'):
    return {'results': [{
        'source': {'path': '/repo/requirements.txt', 'type': 'lockfile'},
        'packages': [{
            'package': {'name': name, 'version': version,
                        'ecosystem': ecosystem},
            'vulnerabilities': [vulnerability],
            'groups': [{
                'ids': [vulnerability['id']],
                'aliases': list(vulnerability.get('aliases') or []),
                'max_severity': None,
            }],
        }],
    }]}


def vulnerability(*affected, vuln_id='PYSEC-2026-1',
                  aliases=('CVE-2026-0001',)):
    return {
        'id': vuln_id,
        'aliases': list(aliases),
        'summary': 'Example advisory',
        'details': 'Example advisory details.',
        'affected': list(affected),
    }


def affected(name, ecosystem, *fixed_values):
    return {
        'package': {'name': name, 'ecosystem': ecosystem},
        'ranges': [{'events': [{'fixed': value} for value in fixed_values]}],
    }


def osv_message(*affected_entries):
    findings = parser_module().normalize_osv(
        osv_report(vulnerability(*affected_entries))['results'])
    assert len(findings) == 1
    return findings[0]['message']


# ── Task 1: offline option decision ───────────────────────────────────

def test_offline_cached_db_removed_from_registry_and_docs():
    ids = [option.id for option in registry.get_scanner('osv').options]
    assert ids == ['allow_no_lockfiles', 'all_vulns']
    by_id = {option.id: option for option in registry.get_scanner('osv').options}
    assert 'offline_cached_db' not in by_id
    options = registry.options_args(
        'osv', ['allow_no_lockfiles', 'all_vulns'])
    assert options == ['--allow-no-lockfiles', '--all-vulns']
    with pytest.raises(ValueError):
        registry.options_args('osv', ['offline_cached_db'])
    command = registry.osv_command(
        '/repo', '/out.json', '/cfg.toml',
        options=['allow_no_lockfiles', 'all_vulns'])
    assert '--offline' not in command
    assert '--offline-vulnerabilities' not in command
    ids_all = [spec.id for spec in registry.list_scanners()]
    assert ids_all == ['semgrep', 'trivy', 'gitleaks', 'bandit', 'osv', 'grype']

    readme = (ROOT / 'README.md').read_text(encoding='utf-8')
    assert 'offline_cached_db' not in readme
    assert '--offline-vulnerabilities' not in readme
    template = (ROOT / 'dashboard' / 'templates' / 'repo_config.html').read_text(
        encoding='utf-8')
    assert 'opt__osv__offline_cached_db' not in template


def test_stored_offline_cached_db_is_dropped_and_never_reaches_argv(caplog):
    from pipeline.scan_config import build_scan_config, normalize_scanner_options

    raw = {'osv': ['offline_cached_db', 'all_vulns']}
    with caplog.at_level('WARNING'):
        normalized = normalize_scanner_options(raw)
    assert normalized == {'osv': ['all_vulns']}
    assert 'Ignoring unknown/stale option id for osv: offline_cached_db' \
        in caplog.text

    stored = build_scan_config({
        'run_osv': True,
        'scanner_options': '{"osv": ["offline_cached_db", "all_vulns"]}',
    })
    assert stored['scanner_options'] == {'osv': ['all_vulns']}
    command = registry.osv_command(
        '/repo', '/out.json', '/cfg.toml',
        options=stored['scanner_options']['osv'])
    assert '--offline' not in command
    assert '--offline-vulnerabilities' not in command
    assert '--all-vulns' in command
    assert command[-1] == '/repo'


# ── Task 2: neutral OSV badge tokens ──────────────────────────────────

SEVERITY_TOKENS = (
    '--critical', '--critical-bg', '--badge-critical-text',
    '--high', '--high-bg', '--badge-high-text',
    '--medium', '--medium-bg', '--badge-medium-text',
    '--low', '--low-bg', '--badge-ok-text', '--ok',
)


def css_block(pattern):
    css = (ROOT / 'dashboard' / 'static' / 'css' / 'main.css').read_text(
        encoding='utf-8')
    match = re.search(pattern, css)
    assert match, pattern
    return match.group(1)


def test_osv_badge_uses_neutral_tokens_in_both_themes():
    badge = css_block(r'\.tool-osv\s*\{([^}]*)\}')
    assert 'var(--tool-osv-bg)' in badge
    assert 'var(--tool-osv-text)' in badge
    for token in SEVERITY_TOKENS:
        assert token not in badge, token

    dark_default = css_block(r'(?m)^:root\s*\{([^}]*)\}')
    light = css_block(r'\[data-theme="light"\]\s*\{([^}]*)\}')
    dark_explicit = css_block(r':root\[data-theme="dark"\]\s*\{([^}]*)\}')
    dark_media = css_block(
        r'@media \(prefers-color-scheme: dark\)\s*\{\s*'
        r':root:not\(\[data-theme="light"\]\)\s*\{([^}]*)\}')
    for block in (dark_default, light, dark_explicit, dark_media):
        assert '--tool-osv-bg:' in block
        assert '--tool-osv-text:' in block
    assert '--tool-osv-bg:' not in badge
    assert '--tool-osv-text:' not in badge


# ── Task 3: fixed version must match the finding package ──────────────

def test_osv_fixed_version_ignores_different_package():
    message = osv_message(
        affected('other-lib', 'npm', '9.9.9'),
        affected('flask', 'PyPI', '1.0'),
    )
    assert 'fixed 1.0' in message
    assert '9.9.9' not in message


def test_osv_fixed_version_none_when_only_other_package_has_fixed():
    message = osv_message(affected('other-lib', 'npm', '9.9.9'))
    assert 'no fixed version' in message
    assert '9.9.9' not in message


def test_osv_fixed_version_lists_matching_distinct_values_in_order():
    message = osv_message(
        affected('other-lib', 'npm', '9.9.9'),
        affected('Flask', 'PyPI', '1.0', '1.2', '1.2'),
    )
    assert 'fixed in 1.0 or 1.2' in message
    assert '9.9.9' not in message


def test_osv_fixed_version_shows_at_most_three_values():
    message = osv_message(
        affected('Flask', 'PyPI', '1.0', '1.2', '1.3', '1.4'),
    )
    assert 'fixed in 1.0 or 1.2 or 1.3' in message
    assert '1.4' not in message


# ── Tasks 4 and 5: verified network hint and README limitation ────────

def test_readme_and_card_mention_verified_network_use():
    readme = (ROOT / 'README.md').read_text(encoding='utf-8')
    card = (ROOT / 'dashboard' / 'templates' / 'repo_config.html').read_text(
        encoding='utf-8')
    sentence = (
        'OSV-Scanner sends package names and versions (not source code) '
        'to external OSV / deps.dev services to look up advisories.')
    assert sentence in readme
    assert sentence in card
    assert 'api.osv.dev' in readme
    assert 'api.deps.dev' in readme


def test_readme_documents_sca_separator_limitation():
    readme = (ROOT / 'README.md').read_text(encoding='utf-8')
    sentence = (
        'SCA dedupe lower-cases package names and folds "_", "." and "-" '
        'for every ecosystem, so two different npm or Go packages whose names '
        'differ only by those separators could in theory be linked.')
    assert sentence in readme
