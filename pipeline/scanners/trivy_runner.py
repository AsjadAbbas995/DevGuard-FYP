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

TRIVY_TIMEOUT = 300


def execute_trivy(repo_path, options=None):
    """
    Run Trivy and return an explicit ScannerOutcome.

    The report goes to a private per-run directory, so output from an
    earlier (or concurrent) run can never be ingested. Success requires
    exit code 0 and a freshly written report that parses as a JSON object.
    """
    from pipeline.scanners.registry import get_scanner
    spec = get_scanner('trivy')
    timeout = spec.timeout_seconds if spec is not None else TRIVY_TIMEOUT

    logger.info(f"[TRIVY] Starting scan on: {repo_path}")
    started = time.monotonic()

    def outcome(status, error=None, findings=None, rc=None):
        return ScannerOutcome('trivy', status, findings or [], error, rc,
                              round(time.monotonic() - started, 3))

    workdir = tempfile.mkdtemp(prefix='devguard_trivy_')
    output_file = os.path.join(workdir, 'trivy_output.json')
    try:
        try:
            if spec is not None:
                command = (spec.command(repo_path, output_file, options)
                           if options else
                           spec.command(repo_path, output_file))
            else:
                command = ['trivy', 'fs', '--format', 'json',
                           '--output', output_file, '--quiet', repo_path]
            result = run_capped(command, timeout=timeout, cwd=repo_path)
        except subprocess.TimeoutExpired:
            logger.error("[TRIVY] Scan timed out")
            return outcome(TIMEOUT, f'timed out after {timeout}s')
        except FileNotFoundError:
            logger.error("[TRIVY] Trivy not found")
            return outcome(NOT_INSTALLED, not_installed_message('trivy'))
        except OutputTooLarge as e:
            logger.error("[TRIVY] Captured output cap exceeded")
            return outcome(FAILED, f'captured output cap exceeded: {e}')
        except Exception as e:
            return outcome(FAILED, f'could not run trivy: {e}')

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

        try:
            data = json.loads(content)
        except json.JSONDecodeError as e:
            return outcome(PARSE_FAILED,
                           parse_failed_detail(f'invalid JSON: {e}', stderr),
                           rc=rc)

        if not isinstance(data, dict):
            return outcome(PARSE_FAILED,
                           parse_failed_detail('report is not a JSON object',
                                               stderr), rc=rc)

        results = data.get('Results')
        if results is None:
            results = []
        if not isinstance(results, list):
            return outcome(PARSE_FAILED,
                           parse_failed_detail('"Results" is not a list',
                                               stderr), rc=rc)

        all_vulns = []
        for scan_result in results:
            if not isinstance(scan_result, dict):
                return outcome(PARSE_FAILED, parse_failed_detail(
                    'malformed entry in "Results"', stderr), rc=rc)
            all_vulns.extend(scan_result.get('Vulnerabilities') or [])

        logger.info(f"[TRIVY] Scan complete. Raw findings: {len(all_vulns)}")
        return outcome(SUCCESS, findings=all_vulns, rc=rc)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def run_trivy(repo_path, options=None):
    """Legacy list-returning wrapper. Cannot tell failure from clean;
    new code must use execute_trivy()."""
    return execute_trivy(repo_path, options=options).findings
