import json
import logging
import os
import shutil
import subprocess
import tempfile
import time

from pipeline.scanners.outcome import (
    ScannerOutcome, SUCCESS, FAILED, TIMEOUT, NOT_INSTALLED, PARSE_FAILED,
)
from pipeline.scanners.runner_support import (
    OutputTooLarge, first_stderr_line, not_installed_message,
    parse_failed_detail, read_capped_report, run_capped,
)

logger = logging.getLogger(__name__)

GITLEAKS_TIMEOUT = 120


def execute_gitleaks(repo_path, options=None):
    """
    Run Gitleaks and return an explicit ScannerOutcome.

    The command passes --exit-code 0, so any other exit code is a failure.
    The report goes to a private per-run directory (no stale reports).

    ASSUMPTION (UNVERIFIED on a real gitleaks binary): a successful run
    always writes a report file, "[]" or "null" when nothing is found. A
    missing or empty report is treated as parse_failed, never as clean.
    If a real gitleaks version does not write a report on a clean run,
    clean scans will be reported as partial/failed (fail-safe, visible).
    """
    from pipeline.scanners.registry import get_scanner
    spec = get_scanner('gitleaks')
    timeout = spec.timeout_seconds if spec is not None else GITLEAKS_TIMEOUT

    logger.info(f"[GITLEAKS] Starting scan on: {repo_path}")
    started = time.monotonic()

    def outcome(status, error=None, findings=None, rc=None):
        return ScannerOutcome('gitleaks', status, findings or [], error, rc,
                              round(time.monotonic() - started, 3))

    workdir = tempfile.mkdtemp(prefix='devguard_gitleaks_')
    output_file = os.path.join(workdir, 'gitleaks_output.json')
    try:
        try:
            if spec is not None:
                command = (spec.command(repo_path, output_file, options)
                           if options else
                           spec.command(repo_path, output_file))
            else:
                command = ['gitleaks', 'detect', '--source', repo_path,
                           '--report-format', 'json',
                           '--report-path', output_file, '--no-git',
                           '--exit-code', '0']
            result = run_capped(command, timeout=timeout, cwd=repo_path)
        except subprocess.TimeoutExpired:
            logger.error("[GITLEAKS] Scan timed out")
            return outcome(TIMEOUT, f'timed out after {timeout}s')
        except FileNotFoundError:
            logger.error("[GITLEAKS] Gitleaks not found")
            return outcome(NOT_INSTALLED, not_installed_message('gitleaks'))
        except OutputTooLarge as e:
            logger.error("[GITLEAKS] Captured output cap exceeded")
            return outcome(FAILED, f'captured output cap exceeded: {e}')
        except Exception as e:
            return outcome(FAILED, f'could not run gitleaks: {e}')

        rc = result.returncode
        stderr = (result.stderr or '').strip()
        if rc != 0:
            detail = first_stderr_line(stderr, limit=500) or '(empty)'
            if not os.path.exists(output_file):
                return outcome(PARSE_FAILED, parse_failed_detail(
                    'no report file was written', stderr), rc=rc)
            return outcome(FAILED, f'exit code {rc}; stderr: {detail}', rc=rc)

        if not os.path.exists(output_file):
            return outcome(PARSE_FAILED,
                           parse_failed_detail('no report file was written',
                                               stderr), rc=rc)

        try:
            content = read_capped_report(output_file)
        except OutputTooLarge as e:
            return outcome(FAILED, f'report output cap exceeded: {e}', rc=rc)
        except (OSError, UnicodeDecodeError) as e:
            return outcome(PARSE_FAILED,
                           parse_failed_detail(f'report unreadable: {e}',
                                               stderr), rc=rc)

        if not content:
            return outcome(PARSE_FAILED,
                           parse_failed_detail('report file is empty', stderr),
                           rc=rc)

        if content == 'null':
            return outcome(SUCCESS, findings=[], rc=rc)

        try:
            data = json.loads(content)
        except json.JSONDecodeError as e:
            return outcome(PARSE_FAILED,
                           parse_failed_detail(f'invalid JSON: {e}', stderr),
                           rc=rc)

        if not isinstance(data, list):
            return outcome(PARSE_FAILED,
                           parse_failed_detail('report is not a JSON list',
                                               stderr), rc=rc)

        logger.info(f"[GITLEAKS] Scan complete. Raw findings: {len(data)}")
        return outcome(SUCCESS, findings=data, rc=rc)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def run_gitleaks(repo_path, options=None):
    """Legacy list-returning wrapper. Cannot tell failure from clean;
    new code must use execute_gitleaks()."""
    return execute_gitleaks(repo_path, options=options).findings
