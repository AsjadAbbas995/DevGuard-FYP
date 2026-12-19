"""OSV-Scanner runner (Patch 25a).

The command, timeout and option fragments are registry constants. The report
and an empty TOML config are created in a private per-run directory outside the
clone, so a repository-controlled osv-scanner.toml cannot suppress findings and
two concurrent runs cannot read each other's output. Only the shared
allow-listed child environment is used.

OSV exits 0 for a clean scan and 1 when it reports vulnerabilities; both are
successful runs when a fresh, well-formed JSON report is present. A no-sources
message with exit code 128 is recorded as NOT_APPLICABLE; an extraction error,
an unexpected exit code, or an unreadable report is never treated as clean.
"""
import json
import logging
import os
import shutil
import subprocess
import time

from pipeline.scanners.outcome import (
    ScannerOutcome, SUCCESS, FAILED, TIMEOUT, NOT_INSTALLED, PARSE_FAILED,
    NOT_APPLICABLE,
)
from pipeline.scanners.runner_support import (
    OutputTooLarge, first_stderr_line, not_installed_message,
    parse_failed_detail, private_report_dir, read_capped_report, run_capped,
)

logger = logging.getLogger(__name__)

OSV_TIMEOUT = 300
NO_SOURCES_TEXT = 'No package sources found'
EXTRACTION_ERROR_TEXT = 'Error during extraction:'


def _create_empty_private_toml(path):
    """Create an empty, owner-only config file outside the scanned clone."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(descriptor)
    return path


def execute_osv(repo_path, options=None):
    """Run OSV-Scanner and return an explicit ScannerOutcome."""
    from pipeline.scanners.registry import get_scanner

    spec = get_scanner('osv')
    timeout = spec.timeout_seconds if spec is not None else OSV_TIMEOUT

    logger.info(f"[OSV] Starting scan on: {repo_path}")
    started = time.monotonic()

    def outcome(status, error=None, findings=None, rc=None):
        return ScannerOutcome('osv', status, findings or [], error, rc,
                              round(time.monotonic() - started, 3))

    if spec is not None and not spec.is_installed():
        logger.error("[OSV] OSV-Scanner executable not found")
        return outcome(NOT_INSTALLED, not_installed_message('osv'))
    if spec is None and shutil.which('osv-scanner') is None:
        return outcome(NOT_INSTALLED, not_installed_message('osv'))

    workdir = private_report_dir('devguard_osv_')
    output_file = os.path.join(workdir, 'osv.json')
    config_file = _create_empty_private_toml(os.path.join(workdir, 'empty.toml'))
    try:
        try:
            if spec is not None:
                command = (spec.command(repo_path, output_file, config_file, options)
                           if options else
                           spec.command(repo_path, output_file, config_file))
            else:
                command = [
                    'osv-scanner', 'scan', 'source', '--format', 'json',
                    '--output-file', output_file, '--config', config_file,
                    '--no-ignore', '--recursive',
                ]
                if options:
                    from pipeline.scanners.registry import options_args
                    command.extend(options_args('osv', options))
                command.append(repo_path)
            result = run_capped(command, timeout=timeout, cwd=workdir)
        except subprocess.TimeoutExpired:
            logger.error("[OSV] Scan timed out")
            return outcome(TIMEOUT, f'timed out after {timeout}s')
        except FileNotFoundError:
            logger.error("[OSV] OSV-Scanner not found")
            return outcome(NOT_INSTALLED, not_installed_message('osv'))
        except OutputTooLarge as e:
            logger.error("[OSV] Captured output cap exceeded")
            return outcome(FAILED, f'captured output cap exceeded: {e}')
        except Exception as e:
            return outcome(FAILED, f'could not run osv: {e}')

        rc = result.returncode
        stderr = (result.stderr or '').strip()
        detail = first_stderr_line(stderr, limit=500) or '(empty)'

        # Extraction failures take precedence over every other interpretation:
        # a partially written or empty report must never look like a clean run.
        if EXTRACTION_ERROR_TEXT in stderr:
            return outcome(
                FAILED, f'osv extraction error; stderr: {detail}', rc=rc)

        if rc == 128 and NO_SOURCES_TEXT in stderr:
            return outcome(
                NOT_APPLICABLE, first_stderr_line(stderr) or None, rc=rc)

        if rc not in (0, 1):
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

        if not isinstance(data, dict) or not isinstance(data.get('results'), list):
            return outcome(PARSE_FAILED, parse_failed_detail(
                'report is not an object with a "results" list', stderr), rc=rc)
        for entry in data['results']:
            if not isinstance(entry, dict):
                return outcome(PARSE_FAILED, parse_failed_detail(
                    'malformed entry in "results"', stderr), rc=rc)

        logger.info(f"[OSV] Scan complete. Raw result groups: "
                    f"{len(data['results'])}")
        return outcome(SUCCESS, findings=data['results'], rc=rc)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def run_osv(repo_path, options=None):
    """Legacy list-returning wrapper; new code must use execute_osv()."""
    return execute_osv(repo_path, options=options).findings
