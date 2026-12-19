"""Single registry for the scanners DevGuard knows how to run.

Patch 19 was a behaviour-preserving refactor; Patch 20 adds Bandit as a fourth
registry entry. Patch 22 adds per-repo scanner options: option definitions and
argv fragments are registry constants only, and user input selects known option
ids. Patch 25a appends OSV-Scanner as a fifth entry; Patch 25b appends Grype as
a sixth SCA entry.
"""
import json
import logging
import os
import shutil
import sys
from dataclasses import dataclass, field
from typing import Callable, FrozenSet, List, Optional, Sequence

from pipeline.scanners.bandit_runner import execute_bandit
from pipeline.scanners.gitleaks_runner import execute_gitleaks
from pipeline.scanners.grype_runner import execute_grype
from pipeline.scanners.osv_runner import execute_osv
from pipeline.scanners.outcome import ScannerOutcome
from pipeline.scanners.parser import (
    normalize_bandit, normalize_gitleaks, normalize_grype, normalize_osv,
    normalize_semgrep, normalize_trivy,
)
from pipeline.scanners.semgrep_runner import execute_semgrep
from pipeline.scanners.trivy_runner import execute_trivy

logger = logging.getLogger(__name__)

MAX_LANGUAGE_FILES = 50000

# Directory names are compared case-sensitively, as on the languages map.
SKIP_LANGUAGE_DIRS = frozenset({
    '.git', 'node_modules', 'vendor', 'venv', '.venv', 'dist', 'build',
})

LANGUAGE_SUFFIXES = {
    '.py': 'python',
    '.js': 'javascript',
    '.ts': 'javascript',
    '.jsx': 'javascript',
    '.tsx': 'javascript',
    '.go': 'go',
    '.java': 'java',
    '.rb': 'ruby',
    '.php': 'php',
}


@dataclass(frozen=True)
class ScannerOption:
    """One registry-defined, per-repo scanner option.

    Every argv fragment comes from this constant tuple. User input only selects
    known option ids; no free-text flags or values are ever interpolated.
    """
    id: str
    label: str
    help: str
    args: tuple = ()
    removes: tuple = ()
    conflicts: tuple = ()
    needs_network: bool = False


@dataclass(frozen=True)
class ScannerSpec:
    """One registry entry. `languages=None` means always applicable.

    `config_selectable=False` means there is no per-repo boolean flag: the
    engine's flag is None, the scanner runs whenever its language gate passes,
    and its id is not accepted in a config `scanners` list yet. No schema
    column is involved.
    """
    id: str
    display_name: str
    category: str                       # 'sast', 'sca' or 'secrets'
    languages: Optional[FrozenSet[str]]
    binary: str
    is_installed: Callable[[], bool]
    timeout_seconds: int
    command: Callable[..., List[str]]
    run: Callable[[str], ScannerOutcome]
    parse: Callable[[Sequence[dict]], List[dict]]
    config_selectable: bool = True
    options: tuple = ()


def _installed(binary):
    return shutil.which(binary) is not None


def bandit_executable():
    """Find Bandit beside sys.executable first, then fall back to PATH.

    A pip install into the same virtual environment as the app puts the
    console script next to the interpreter; checking that location first
    avoids accidentally picking up an unrelated global Bandit.
    """
    directory = os.path.dirname(sys.executable or '')
    for name in ('bandit', 'bandit.exe'):
        candidate = os.path.join(directory, name) if directory else name
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return shutil.which('bandit')


# Bandit's -x takes comma-separated directory names; these are fixed by us,
# never taken from the repository being scanned.
BANDIT_EXCLUDED_DIRS = (
    '.git', 'node_modules', 'vendor', 'venv', '.venv', 'env',
    'site-packages', 'dist', 'build', '__pycache__', '.tox',
)

# Semgrep skip-test fixed exclude patterns (constants only).
SEMGREP_SKIP_TEST_EXCLUDES = (
    '--exclude', 'tests',
    '--exclude', 'test',
    '--exclude', '*_test.py',
    '--exclude', 'test_*.py',
    '--exclude', '*_test.go',
    '--exclude', '*.spec.*',
    '--exclude', '*.test.*',
)


SEMGREP_OPTIONS = (
    ScannerOption(
        id='severity_error_only',
        label='Errors only',
        help='Report only Semgrep findings with ERROR severity.',
        args=('--severity', 'ERROR'),
    ),
    ScannerOption(
        id='pack_owasp_top_ten',
        label='OWASP Top Ten pack',
        help='Add Semgrep\'s OWASP Top Ten ruleset (requires network/registry access).',
        args=('--config', 'p/owasp-top-ten'),
        needs_network=True,
    ),
    ScannerOption(
        id='pack_security_audit',
        label='Security audit pack',
        help='Add Semgrep\'s security-audit ruleset (requires network/registry access).',
        args=('--config', 'p/security-audit'),
        needs_network=True,
    ),
    ScannerOption(
        id='skip_test_dirs',
        label='Skip test files',
        help='Exclude common test directories and test-file patterns from Semgrep.',
        args=SEMGREP_SKIP_TEST_EXCLUDES,
    ),
)

TRIVY_OPTIONS = (
    ScannerOption(
        id='severity_high_critical',
        label='High and Critical only',
        help='Report only HIGH and CRITICAL Trivy vulnerabilities.',
        args=('--severity', 'HIGH,CRITICAL'),
    ),
    ScannerOption(
        id='ignore_unfixed',
        label='Ignore unfixed',
        help='Show only vulnerabilities that have a fixed version available.',
        args=('--ignore-unfixed',),
    ),
    ScannerOption(
        id='include_dev_deps',
        label='Include development dependencies (npm, yarn, Gradle)',
        help='Include supported development dependencies in Trivy filesystem scans.',
        args=('--include-dev-deps',),
    ),
    ScannerOption(
        id='skip_db_update',
        label='Skip DB update',
        help='Skip Trivy vulnerability DB update. Faster, but may use stale data or fail if no cached DB exists.',
        args=('--skip-db-update',),
        needs_network=False,
    ),
)

GITLEAKS_OPTIONS = (
    ScannerOption(
        id='scan_history',
        label='Scan git history',
        help='Scan commit history instead of only the checked-out files. May take longer on large repositories.',
        removes=('--no-git',),
    ),
    ScannerOption(
        id='max_file_5mb',
        label='Skip files over 5 MB',
        help='Skip files larger than 5 megabytes during Gitleaks scanning.',
        args=('--max-target-megabytes', '5'),
    ),
)

BANDIT_OPTIONS = (
    ScannerOption(
        id='min_severity_medium',
        label='Medium severity and above',
        help='Report only Bandit findings with MEDIUM or HIGH severity (-ll).',
        args=('-ll',),
    ),
    ScannerOption(
        id='high_confidence_only',
        label='High confidence only',
        help='Report only Bandit findings with HIGH confidence (-iii).',
        args=('-iii',),
    ),
    ScannerOption(
        id='skip_noise_tests',
        label='Skip noisy tests',
        help='Skip Bandit B404 and B607 tests, which are often noisy in reviewed codebases.',
        args=('-s', 'B404,B607'),
    ),
)

# Patch 25a: every OSV flag is a constant fragment. `--recursive` and
# `--no-ignore` are always present and are not user options; no repository-
# derived text is ever added to the command line.
OSV_OPTIONS = (
    ScannerOption(
        id='allow_no_lockfiles',
        label='Allow no lockfiles',
        help='Let OSV report success when a repository has no supported lockfile.',
        args=('--allow-no-lockfiles',),
    ),
    ScannerOption(
        id='all_vulns',
        label='Include all vulnerabilities',
        help='Report every advisory, including uncalled or low-confidence vulnerabilities.',
        args=('--all-vulns',),
    ),
)

# Patch 25b: Grype option fragments are registry constants only. --by-cve
# changes the primary vulnerability id to CVE where one exists; only_fixed and
# only_not_fixed are mutually exclusive. --fail-on is never used.
GRYPE_OPTIONS = (
    ScannerOption(
        id='by_cve',
        label='Orient by CVE',
        help='Orient results by CVE instead of the original vulnerability ID when possible (--by-cve).',
        args=('--by-cve',),
    ),
    ScannerOption(
        id='only_fixed',
        label='Only fixed vulnerabilities',
        help='Ignore matches for vulnerabilities that are not fixed (--only-fixed).',
        args=('--only-fixed',),
        conflicts=('only_not_fixed',),
    ),
    ScannerOption(
        id='only_not_fixed',
        label='Only unfixed vulnerabilities',
        help='Ignore matches for vulnerabilities that are fixed (--only-notfixed).',
        args=('--only-notfixed',),
        conflicts=('only_fixed',),
    ),
)


def _normalize_option_ids(option_ids):
    if option_ids is None:
        return []
    if isinstance(option_ids, (str, bytes)) or not hasattr(option_ids, '__iter__'):
        return [option_ids]
    return list(option_ids)


def resolve_options(scanner_id, option_ids):
    """Validate and resolve option ids to registry ScannerOption objects.

    Unknown ids, duplicates, cross-tool ids, and conflicts are rejected with a
    ValueError. Returned options preserve registry order for the scanner.
    """
    spec = get_scanner(scanner_id)
    if spec is None:
        raise ValueError(f'Unknown scanner: {scanner_id}')

    known = {option.id: option for option in spec.options}
    raw = _normalize_option_ids(option_ids)
    selected = []
    seen = set()
    for option_id in raw:
        if not isinstance(option_id, str) or not option_id:
            raise ValueError(f'Invalid option id for {scanner_id}')
        if option_id in seen:
            raise ValueError(f'Duplicate option id: {option_id}')
        option = known.get(option_id)
        if option is None:
            raise ValueError(f'Unknown option id for {scanner_id}: {option_id}')
        seen.add(option_id)
        selected.append(option)

    selected_ids = {option.id for option in selected}
    for option in selected:
        for conflict in option.conflicts:
            if conflict in selected_ids:
                raise ValueError(
                    f'Conflicting options for {scanner_id}: {option.id}, {conflict}')
    # Return in registry order so argv composition is deterministic.
    return [option for option in spec.options if option.id in selected_ids]


def options_args(scanner_id, option_ids):
    """Return constant argv fragments for validated options, in registry order."""
    resolved = resolve_options(scanner_id, option_ids)
    args = []
    for option in resolved:
        args.extend(option.args)
    return args


def option_labels(scanner_id, option_ids):
    """Return display labels for option ids known to the scanner.

    Unknown ids are preserved as escaped-safe plain ids by callers when needed;
    this helper only resolves known registry options in registry order.
    """
    spec = get_scanner(scanner_id)
    if spec is None:
        return []
    raw = _normalize_option_ids(option_ids)
    wanted = {oid for oid in raw if isinstance(oid, str)}
    return [option.label for option in spec.options if option.id in wanted]


def _remove_args(command, removals):
    if not removals:
        return list(command)
    remove_set = set(removals)
    return [arg for arg in command if arg not in remove_set]


def apply_option_args(command, scanner_id, option_ids, *, insert_before=()):
    """Apply validated option args/removals to a command.

    Removals are applied first. Additions are inserted before the first matching
    insert_before token, or appended when no such token exists.
    """
    resolved = resolve_options(scanner_id, option_ids)
    removals = []
    additions = []
    for option in resolved:
        removals.extend(option.removes)
        additions.extend(option.args)
    cmd = _remove_args(command, removals)
    if not additions:
        return cmd
    idx = len(cmd)
    for token in insert_before:
        if token in cmd:
            idx = min(idx, cmd.index(token))
    return cmd[:idx] + additions + cmd[idx:]


def bandit_command(repo_path, output_file, ini_file, options=None):
    """Exact Patch-20 Bandit argument list, plus Patch 22 constant options.

    `--ignore-nosec` is deliberate: repository-controlled `# nosec` comments
    must not suppress a finding. The empty private `--ini` file replaces
    Bandit's automatic search for a `.bandit` file in the scanned repository,
    so neither can hide findings. No `-c` is passed. The `--` terminator keeps
    a repository-controlled name from ever being parsed as an option.
    """
    command = [bandit_executable() or 'bandit', '-r', '-f', 'json', '-o',
               output_file, '-q', '--ignore-nosec', '--ini', ini_file, '-x',
               ','.join(BANDIT_EXCLUDED_DIRS), '--', repo_path]
    return apply_option_args(command, 'bandit', options, insert_before=('--',))


def semgrep_command(repo_path, output_file=None, options=None):
    """Patch-18 Semgrep argument list, plus Patch 22 constant options.

    output_file is accepted for compatibility and unused.
    """
    command = ['semgrep', '--config', 'auto', '--json', '--quiet',
               '--timeout', '60']
    command = apply_option_args(command, 'semgrep', options)
    command.append(repo_path)
    return command


def trivy_command(repo_path, output_file, options=None):
    """Patch-18 Trivy argument list, plus Patch 22 constant options."""
    command = ['trivy', 'fs', '--format', 'json', '--output', output_file,
               '--quiet']
    command = apply_option_args(command, 'trivy', options)
    command.append(repo_path)
    return command


def gitleaks_command(repo_path, output_file, options=None):
    """Patch-18 Gitleaks argument list, plus Patch 22 constant options."""
    command = ['gitleaks', 'detect', '--source', repo_path,
               '--report-format', 'json', '--report-path', output_file,
               '--no-git', '--exit-code', '0']
    return apply_option_args(command, 'gitleaks', options)


def osv_command(repo_path, output_file, config_file, options=None):
    """Patch 25a fixed OSV argument list, plus constant option fragments.

    The private empty TOML replaces any osv-scanner.toml in the clone, and
    --no-ignore prevents a repository config from suppressing advisories.
    --recursive is fixed so nested lock files are discovered.
    """
    command = [
        'osv-scanner', 'scan', 'source', '--format', 'json',
        '--output-file', output_file, '--config', config_file,
        '--no-ignore', '--recursive',
    ]
    command = apply_option_args(command, 'osv', options)
    command.append(repo_path)
    return command


def grype_command(repo_path, output_file, config_file, options=None):
    """Patch 25b fixed Grype argument list, plus constant option fragments.

    The private empty YAML is passed with -c from a private cwd so a
    repository-controlled .grype.yaml cannot suppress findings. The repo path
    is only the dir:<repo> positional argument. --fail-on is never used.
    """
    command = [
        'grype', f'dir:{repo_path}', '-o', 'json', '--file', output_file,
        '-c', config_file,
    ]
    return apply_option_args(command, 'grype', options)


_DEFAULT_SPECS = (
    ScannerSpec(
        id='semgrep',
        display_name='Semgrep',
        category='sast',
        languages=None,
        binary='semgrep',
        is_installed=lambda: _installed('semgrep'),
        timeout_seconds=300,
        command=semgrep_command,
        run=execute_semgrep,
        parse=normalize_semgrep,
        options=SEMGREP_OPTIONS,
    ),
    ScannerSpec(
        id='trivy',
        display_name='Trivy',
        category='sca',
        languages=None,
        binary='trivy',
        is_installed=lambda: _installed('trivy'),
        timeout_seconds=300,
        command=trivy_command,
        run=execute_trivy,
        parse=normalize_trivy,
        options=TRIVY_OPTIONS,
    ),
    ScannerSpec(
        id='gitleaks',
        display_name='Gitleaks',
        category='secrets',
        languages=None,
        binary='gitleaks',
        is_installed=lambda: _installed('gitleaks'),
        timeout_seconds=120,
        command=gitleaks_command,
        run=execute_gitleaks,
        parse=normalize_gitleaks,
        options=GITLEAKS_OPTIONS,
    ),
    ScannerSpec(
        id='bandit',
        display_name='Bandit',
        category='sast',
        languages=frozenset({'python'}),
        binary='bandit',
        is_installed=lambda: bandit_executable() is not None,
        timeout_seconds=180,
        command=bandit_command,
        run=execute_bandit,
        parse=normalize_bandit,
        config_selectable=True,
        options=BANDIT_OPTIONS,
    ),
    ScannerSpec(
        id='osv',
        display_name='OSV-Scanner',
        category='sca',
        languages=None,
        binary='osv-scanner',
        is_installed=lambda: _installed('osv-scanner'),
        timeout_seconds=300,
        command=osv_command,
        run=execute_osv,
        parse=normalize_osv,
        config_selectable=True,
        options=OSV_OPTIONS,
    ),
    ScannerSpec(
        id='grype',
        display_name='Grype',
        category='sca',
        languages=None,
        binary='grype',
        is_installed=lambda: _installed('grype'),
        timeout_seconds=300,
        command=grype_command,
        run=execute_grype,
        parse=normalize_grype,
        config_selectable=True,
        options=GRYPE_OPTIONS,
    ),
)

_REGISTRY = list(_DEFAULT_SPECS)


def list_scanners():
    """Return the registered specs in their fixed, stable order."""
    return tuple(_REGISTRY)


def get_scanner(scanner_id):
    for spec in _REGISTRY:
        if spec.id == scanner_id:
            return spec
    return None


def reset_registry():
    """Restore the default registry (used by tests that swap in fakes)."""
    _REGISTRY[:] = list(_DEFAULT_SPECS)


def detect_languages(repo_path):
    """Walk the repo once with os.scandir; return a lower-case language set.

    No symlink following, fixed skip dir names, MAX_LANGUAGE_FILES cap.
    """
    languages = set()
    files_seen = 0
    stack = [repo_path]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    if entry.is_symlink():
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        if entry.name not in SKIP_LANGUAGE_DIRS:
                            stack.append(entry.path)
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    files_seen += 1
                    if files_seen > MAX_LANGUAGE_FILES:
                        logger.warning(
                            "[REGISTRY] Language detection cap reached at %s; "
                            "returning partial result", MAX_LANGUAGE_FILES)
                        return languages
                    ext = os.path.splitext(entry.name)[1].lower()
                    language = LANGUAGE_SUFFIXES.get(ext)
                    if language:
                        languages.add(language)
        except OSError as e:
            logger.warning("[REGISTRY] Could not scan %s: %s", current, e)
    return languages


def languages_apply(languages, detected_languages):
    if languages is None:
        return True
    return bool(set(languages) & set(detected_languages))


def applies_to_languages(spec, detected_languages):
    return languages_apply(spec.languages, detected_languages)


def selected_scanner_ids(config):
    """Return explicit registry ids from config, or None to use run_* flags.

    Current per-repo config stores `run_semgrep`, `run_trivy` and
    `run_gitleaks` booleans, so None is the today's-behaviour path. A future
    config may carry an explicit `scanners` list of registry ids. Unknown ids
    are logged and ignored in both forms; they never crash a scan.
    """
    config = config or {}
    installable = {spec.id: spec for spec in list_scanners()
                   if spec.config_selectable}
    known = set(installable)

    for key in config:
        if not isinstance(key, str) or not key.startswith('run_'):
            continue
        scanner_id = key[4:]
        if scanner_id and scanner_id not in known:
            logger.warning(
                "[REGISTRY] Ignoring unknown scanner id %r in stored config",
                scanner_id)

    explicit = config.get('scanners', config.get('enabled_scanners'))
    if explicit is None:
        return None
    if isinstance(explicit, str):
        explicit = [explicit]
    if not isinstance(explicit, (list, tuple, set, frozenset)):
        logger.warning("[REGISTRY] Ignoring malformed scanner selection %r",
                       type(explicit).__name__)
        return None

    selected = set()
    for scanner_id in explicit:
        if scanner_id in known:
            selected.add(scanner_id)
            # An explicit selection of an unavailable tool is accepted, but
            # must be visible: the engine will record a failed outcome.
            if not installable[scanner_id].is_installed():
                logger.warning(
                    "[REGISTRY] Scanner %r selected but not installed on this "
                    "server; scan outcome will report failure", scanner_id)
        else:
            logger.warning(
                "[REGISTRY] Ignoring unknown scanner id %r in stored config",
                scanner_id)
    # A Bandit-only explicit list is a legacy shape: Bandit is a Python-only
    # gate, not a general scanner, so it cannot by itself activate a run.
    # This keeps the Patch 21b `scanners` semantics while still accepting
    # Bandit alongside a general scanner.
    if selected == {'bandit'}:
        logger.warning(
            "[REGISTRY] Ignoring Bandit-only scanner selection; a general "
            "scanner must also be selected")
        return set()
    return selected


def scanner_option_map(config):
    """Return normalized {scanner_id: [option_id,...]} from config.

    Invalid shapes, unknown scanners, unknown option ids, duplicates, and
    conflicts are ignored with warnings. Returned ids are known registry ids in
    registry order.
    """
    config = config or {}
    raw = config.get('scanner_options')
    if raw is None:
        return {}
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except Exception:
            logger.warning("[REGISTRY] Ignoring malformed scanner_options JSON")
            return {}
    if not isinstance(raw, dict):
        logger.warning("[REGISTRY] Ignoring malformed scanner_options shape")
        return {}

    normalized = {}
    for scanner_id, option_ids in raw.items():
        if not isinstance(scanner_id, str):
            logger.warning("[REGISTRY] Ignoring non-string scanner_options key")
            continue
        spec = get_scanner(scanner_id)
        if spec is None or not spec.config_selectable:
            logger.warning("[REGISTRY] Ignoring unknown scanner in scanner_options: %r",
                           scanner_id)
            continue
        raw_ids = _normalize_option_ids(option_ids)
        seen = set()
        clean = []
        for option_id in raw_ids:
            if not isinstance(option_id, str):
                logger.warning("[REGISTRY] Ignoring non-string option id for %s",
                               scanner_id)
                continue
            if option_id in seen:
                logger.warning("[REGISTRY] Ignoring duplicate option id for %s: %s",
                               scanner_id, option_id)
                continue
            if option_id not in {o.id for o in spec.options}:
                logger.warning("[REGISTRY] Ignoring unknown/stale option id for %s: %s",
                               scanner_id, option_id)
                continue
            seen.add(option_id)
            clean.append(option_id)
        if not clean:
            continue
        try:
            resolved = resolve_options(scanner_id, clean)
        except ValueError as e:
            logger.warning("[REGISTRY] Ignoring invalid scanner_options for %s: %s",
                           scanner_id, e)
            continue
        ids = [option.id for option in resolved]
        if ids:
            normalized[scanner_id] = ids
    return normalized
