"""Shared safety helpers for scanner subprocesses.

Patch 19 keeps the existing scanner logic and command lines, but centralises
two safety rules that previously lived in each runner: a bounded child
environment and a hard cap on captured output.

No repository-controlled value is ever used as a flag. The command is always
a list built by the registry, and the clone path is passed as a positional
argument. Most children run with cwd in the clone; Bandit uses the private
report directory so its fixed -x directory names stay literal.
"""
import os
import re
import subprocess
import tempfile

MAX_CAPTURED_OUTPUT_BYTES = 20 * 1024 * 1024
STDERR_DETAIL_CHARS = 200
SCANNER_ERROR_DETAIL_CHARS = 400

# Patch 23: actionable install hint shared by every runner. The Configure page
# uses the same wording, so a missing tool gives one unambiguous instruction.
NOT_FOUND_HINT = 'not found on PATH; see README, Installing scanners'


def not_installed_message(tool):
    """Return the exact NOT_INSTALLED message for a scanner."""
    return f'{tool} {NOT_FOUND_HINT}'


_HOME_PATH_PATTERNS = (
    re.compile(r'(?<![\w/])/home/[^/\s]+'),
    re.compile(r'(?<![\w/])/Users/[^/\s]+'),
    re.compile(r'(?<![\w/])/root(?=/|\s|$)'),
    re.compile(r'[A-Za-z]:\\Users\\[^\\\s]+'),
)


def redact_home_paths(text):
    """Remove user home paths from text shown in the dashboard."""
    result = str(text or '')
    home = os.path.expanduser('~')
    if home and home != os.sep:
        result = result.replace(home, '<home>')
    for pattern in _HOME_PATH_PATTERNS:
        result = pattern.sub('<home>', result)
    return result


def first_stderr_line(stderr, limit=STDERR_DETAIL_CHARS):
    """Return one bounded, NUL-free, home-path-free stderr line."""
    text = str(stderr or '').replace('\x00', '').replace('\r\n', '\n')
    text = text.replace('\r', '\n')
    for line in text.split('\n'):
        line = line.strip()
        if line:
            return redact_home_paths(line)[:limit]
    return ''


def parse_failed_detail(message, stderr):
    """Attach the first stderr line to an unreadable-output message."""
    detail = first_stderr_line(stderr)
    return f'{message}; stderr: {detail}' if detail else message


def display_scanner_error(message):
    """Bound and redact any stored scanner error before showing it in a page.

    Patch 24 applies this to every scanner error rendered by scan_detail.html.
    Home paths are removed before truncation so a path cannot leak through a
    partially rendered prefix. The 200-character stderr capture rule in
    first_stderr_line() is deliberately left unchanged.
    """
    return redact_home_paths(message)[:SCANNER_ERROR_DETAIL_CHARS]

# Allow-list only. Scanner children need the base process settings plus proxy,
# certificate/cache and Trivy database settings to download rules or a database.
# Secrets and tokens (DATABASE_URL, SECRET_KEY, WEBHOOK_SECRET,
# BLOCKED_PUSH_SECRET, GITHUB_TOKEN, SEMGREP_APP_TOKEN, cloud credentials, ...)
# are deliberately absent and are never passed by this module.
SCANNER_ENV_KEYS = (
    'PATH', 'HOME', 'TMPDIR', 'LANG', 'LC_ALL',
    'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY', 'ALL_PROXY',
    'http_proxy', 'https_proxy', 'no_proxy', 'all_proxy',
    'SSL_CERT_FILE', 'SSL_CERT_DIR', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE',
    'XDG_CACHE_HOME', 'XDG_CONFIG_HOME',
    'TRIVY_CACHE_DIR', 'TRIVY_DB_REPOSITORY', 'TRIVY_JAVA_DB_REPOSITORY',
    'TRIVY_SKIP_DB_UPDATE', 'TRIVY_OFFLINE_SCAN',
)


class OutputTooLarge(Exception):
    """Raised when a scanner's captured output crosses the safety cap."""


def scanner_environment():
    """Return the minimal environment passed to scanner subprocesses."""
    return {name: os.environ[name] for name in SCANNER_ENV_KEYS
            if name in os.environ}


def _byte_length(value):
    if value is None:
        return 0
    if isinstance(value, bytes):
        return len(value)
    return len(str(value).encode('utf-8', 'replace'))


def check_captured_output(result, limit=MAX_CAPTURED_OUTPUT_BYTES):
    """Reject oversized stdout/stderr before any parser can see it."""
    total = (_byte_length(getattr(result, 'stdout', '')) +
             _byte_length(getattr(result, 'stderr', '')))
    if total > limit:
        raise OutputTooLarge(
            f'captured output exceeded {limit} bytes ({total} bytes)')
    return result


def run_capped(command, timeout, cwd, limit=MAX_CAPTURED_OUTPUT_BYTES,
               env=None):
    """Run one scanner with a list command, bounded cwd/env/output/timeout."""
    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=cwd,
        env=scanner_environment() if env is None else env,
    )
    return check_captured_output(result, limit)


def private_report_dir(prefix):
    """Create a private per-run directory so reports cannot be mixed up."""
    return tempfile.mkdtemp(prefix=prefix)


def create_empty_private_ini(path):
    """Create an empty, owner-only ini file outside the scanned repository.

    Bandit treats an explicit empty --ini as "no command-line overrides" and
    stops auto-discovering a repository-controlled .bandit file.
    """
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(descriptor)
    return path


def read_capped_report(path, limit=MAX_CAPTURED_OUTPUT_BYTES):
    """Read a scanner report only if the whole file is under the cap."""
    size = os.path.getsize(os.fspath(path))
    if size > limit:
        raise OutputTooLarge(
            f'report file exceeded {limit} bytes ({size} bytes)')
    with open(path, 'r', encoding='utf-8') as handle:
        return handle.read().strip()
