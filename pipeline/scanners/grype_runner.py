"""Grype runner (Patch 25b).

The command, timeout and option fragments are registry constants. The report
and an empty YAML config are created in a private per-run directory outside the
clone, so a repository-controlled .grype.yaml cannot suppress findings and two
concurrent runs cannot read each other's output. Only the shared allow-listed
child environment is used.

D1: 300s timeout (>=10.9x largest warm-DB run, below SCAN_STALE_MINUTES).
D2: a private `grype db status` pre-flight runs before every scan; Grype's own
DB auto-update and app-version checks are disabled through private child-
environment overrides, so the runner never starts a multi-minute DB download.
Missing DB returns the exact NOT_INSTALLED-style install message;
invalid/corrupt DB returns FAILED.
D3: exit 0 with a fresh well-formed JSON report containing `matches` is a
successful run even when `matches` is empty. Non-zero exits, missing/unreadable/
malformed reports are never treated as clean.
"""
import json
import logging
import os
import shutil
import subprocess
import time

from pipeline.scanners.outcome import (
    ScannerOutcome, SUCCESS, FAILED, TIMEOUT, NOT_INSTALLED, PARSE_FAILED,
)
from pipeline.scanners.runner_support import (
    OutputTooLarge, first_stderr_line, not_installed_message,
    parse_failed_detail, private_report_dir, read_capped_report, run_capped,
    scanner_environment,
)

logger = logging.getLogger(__name__)

GRYPE_TIMEOUT = 300
DB_STATUS_TIMEOUT = 60
DB_NOT_INSTALLED_ERROR = (
    'Grype vulnerability database is not installed; run '
    '`grype db update` once (see README, Installing scanners)'
)

# Patch 25b-1: Grype must not download or update its DB during a scan. The
# same private overrides are used for the status pre-flight and the scan.
GRYPE_ENV_OVERRIDES = {
    'GRYPE_DB_AUTO_UPDATE': 'false',
    'GRYPE_CHECK_FOR_APP_UPDATE': 'false',
}


def _grype_environment():
    """Return the shared allow-listed environment plus fixed Grype overrides."""
    env = scanner_environment()
    env.update(GRYPE_ENV_OVERRIDES)
    return env


def _create_empty_private_yaml(path):
    """Create an empty, owner-only config file outside the scanned clone."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(descriptor)
    return path


def _db_not_installed(outcome, rc, detail):
    return outcome(FAILED, DB_NOT_INSTALLED_ERROR, rc=rc)


def _db_invalid(outcome, rc, detail):
    message = 'Grype vulnerability database is invalid or corrupt'
    if detail:
        message += f'; stderr: {detail}'
    message += '; run `grype db update` once (see README, Installing scanners)'
    return outcome(FAILED, message, rc=rc)


def _check_grype_db(outcome, workdir):
    """Verify the Grype DB is present and valid before running a scan.

    D2: never allow a scan to trigger a multi-minute DB download. The status
    command runs with the same allow-listed environment and private cwd.
    """
    try:
        result = run_capped(
            ['grype', 'db', 'status'],
            timeout=DB_STATUS_TIMEOUT, cwd=workdir,
            env=_grype_environment(),
        )
    except subprocess.TimeoutExpired:
        return outcome(FAILED,
                       f'grype db status timed out after {DB_STATUS_TIMEOUT}s')
    except FileNotFoundError:
        return outcome(NOT_INSTALLED, not_installed_message('grype'))
    except OutputTooLarge as e:
        return outcome(FAILED, f'grype db status output cap exceeded: {e}')
    except Exception as e:
        return outcome(FAILED, f'could not run grype db status: {e}')

    rc = result.returncode
    text = '\n'.join([
        str(result.stdout or ''), str(result.stderr or '')]).strip()
    detail = first_stderr_line(text, limit=500)
    lower = text.lower()
    # D2/C: the exit code is the usability decision. Non-zero means the DB is
    # unusable for scanning; output text only selects the message.
    if rc != 0:
        if 'database does not exist' in lower or 'no vulnerability db' in lower:
            return _db_not_installed(outcome, rc, detail)
        return _db_invalid(outcome, rc, detail)
    return None


def execute_grype(repo_path, options=None):
    """Run Grype and return an explicit ScannerOutcome."""
    from pipeline.scanners.registry import get_scanner

    spec = get_scanner('grype')
    timeout = spec.timeout_seconds if spec is not None else GRYPE_TIMEOUT

    logger.info(f"[GRYPE] Starting scan on: {repo_path}")
    started = time.monotonic()

    def outcome(status, error=None, findings=None, rc=None):
        return ScannerOutcome('grype', status, findings or [], error, rc,
                              round(time.monotonic() - started, 3))

    if spec is not None and not spec.is_installed():
        logger.error("[GRYPE] Grype executable not found")
        return outcome(NOT_INSTALLED, not_installed_message('grype'))
    if spec is None and shutil.which('grype') is None:
        return outcome(NOT_INSTALLED, not_installed_message('grype'))

    workdir = private_report_dir('devguard_grype_')
    output_file = os.path.join(workdir, 'grype.json')
    config_file = _create_empty_private_yaml(
        os.path.join(workdir, 'empty.yaml'))
    try:
        db_problem = _check_grype_db(outcome, workdir)
        if db_problem is not None:
            return db_problem

        try:
            if spec is not None:
                command = (spec.command(
                    repo_path, output_file, config_file, options)
                    if options else
                    spec.command(repo_path, output_file, config_file))
            else:
                command = [
                    'grype', f'dir:{repo_path}', '-o', 'json',
                    '--file', output_file, '-c', config_file,
                ]
                if options:
                    from pipeline.scanners.registry import options_args
                    command.extend(options_args('grype', options))
            result = run_capped(
                command, timeout=timeout, cwd=workdir,
                env=_grype_environment())
        except subprocess.TimeoutExpired:
            logger.error("[GRYPE] Scan timed out")
            return outcome(TIMEOUT, f'timed out after {timeout}s')
        except FileNotFoundError:
            logger.error("[GRYPE] Grype not found")
            return outcome(NOT_INSTALLED, not_installed_message('grype'))
        except OutputTooLarge as e:
            logger.error("[GRYPE] Captured output cap exceeded")
            return outcome(FAILED, f'captured output cap exceeded: {e}')
        except Exception as e:
            return outcome(FAILED, f'could not run grype: {e}')

        rc = result.returncode
        stderr = (result.stderr or '').strip()
        detail = first_stderr_line(stderr, limit=500) or '(empty)'
        if rc != 0:
            return outcome(FAILED, f'exit code {rc}; stderr: {detail}', rc=rc)

        if not os.path.exists(output_file):
            return outcome(PARSE_FAILED, parse_failed_detail(
                'no report file was written', stderr), rc=rc)

        try:
            content = read_capped_report(output_file)
        except OutputTooLarge as e:
            return outcome(FAILED, f'report output cap exceeded: {e}', rc=rc)
        except (OSError, UnicodeDecodeError) as e:
            return outcome(PARSE_FAILED, parse_failed_detail(
                f'report unreadable: {e}', stderr), rc=rc)

        if not content:
            return outcome(PARSE_FAILED,
                           parse_failed_detail('report file is empty', stderr),
                           rc=rc)

        try:
            data = json.loads(content)
        except json.JSONDecodeError as e:
            return outcome(PARSE_FAILED,
                           parse_failed_detail(f'invalid JSON: {e}', stderr),
                           rc=rc)

        if not isinstance(data, dict) or not isinstance(data.get('matches'), list):
            return outcome(PARSE_FAILED, parse_failed_detail(
                'report is not an object with a "matches" list', stderr),
                rc=rc)
        for entry in data['matches']:
            if not isinstance(entry, dict):
                return outcome(PARSE_FAILED, parse_failed_detail(
                    'malformed entry in "matches"', stderr), rc=rc)

        logger.info(f"[GRYPE] Scan complete. Matches: {len(data['matches'])}")
        return outcome(SUCCESS, findings=data['matches'], rc=rc)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def run_grype(repo_path, options=None):
    """Legacy list-returning wrapper; new code must use execute_grype()."""
    return execute_grype(repo_path, options=options).findings