"""Bandit runner for Python code (Patch 20).

The report and an empty private ini file are written to a private per-run
directory, the child gets the shared allow-listed environment, and every
subprocess call is a list with no shell. The empty --ini prevents Bandit from
reading a repository-controlled .bandit file. Bandit exits 1 when it finds
issues, so 0 and 1 are the only acceptable exit codes; anything else means the
scan did not complete.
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
    OutputTooLarge, create_empty_private_ini, first_stderr_line,
    not_installed_message, parse_failed_detail, private_report_dir,
    read_capped_report, run_capped,
)

logger = logging.getLogger(__name__)

BANDIT_TIMEOUT = 180
MAX_ERROR_FILE_NAMES = 3


def execute_bandit(repo_path, options=None):
    """Run Bandit and return an explicit ScannerOutcome."""
    from pipeline.scanners.registry import (
        BANDIT_EXCLUDED_DIRS, bandit_executable, get_scanner,
    )

    spec = get_scanner('bandit')
    timeout = spec.timeout_seconds if spec is not None else BANDIT_TIMEOUT

    logger.info(f"[BANDIT] Starting scan on: {repo_path}")
    started = time.monotonic()

    def outcome(status, error=None, findings=None, rc=None):
        return ScannerOutcome('bandit', status, findings or [], error, rc,
                              round(time.monotonic() - started, 3))

    if not bandit_executable():
        logger.error("[BANDIT] Bandit executable not found")
        return outcome(NOT_INSTALLED, not_installed_message('bandit'))

    workdir = private_report_dir('devguard_bandit_')
    output_file = os.path.join(workdir, 'bandit_output.json')
    ini_file = create_empty_private_ini(os.path.join(workdir, 'bandit.ini'))
    try:
        try:
            if spec is not None:
                command = (spec.command(repo_path, output_file, ini_file, options)
                           if options else
                           spec.command(repo_path, output_file, ini_file))
            else:
                command = ['bandit', '-r', '-f', 'json', '-o', output_file,
                           '-q', '--ignore-nosec', '--ini', ini_file,
                           '-x', ','.join(BANDIT_EXCLUDED_DIRS), '--', repo_path]
            # Run from the private directory, not the clone: Bandit turns an
            # -x name into "<name>/*" when that name is a directory in cwd,
            # which would stop fixed exclusions matching absolute clone paths.
            result = run_capped(command, timeout=timeout, cwd=workdir)
        except subprocess.TimeoutExpired:
            logger.error("[BANDIT] Scan timed out")
            return outcome(TIMEOUT, f'timed out after {timeout}s')
        except FileNotFoundError:
            logger.error("[BANDIT] Bandit not found")
            return outcome(NOT_INSTALLED, not_installed_message('bandit'))
        except OutputTooLarge as e:
            logger.error("[BANDIT] Captured output cap exceeded")
            return outcome(FAILED, f'captured output cap exceeded: {e}')
        except Exception as e:
            return outcome(FAILED, f'could not run bandit: {e}')

        rc = result.returncode
        stderr = (result.stderr or '').strip()
        if rc not in (0, 1):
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

        errors = data.get('errors') or []
        if not isinstance(errors, list):
            return outcome(PARSE_FAILED,
                           parse_failed_detail('"errors" is not a list',
                                               stderr), rc=rc)
        if errors:
            names = []
            for entry in errors[:MAX_ERROR_FILE_NAMES]:
                if isinstance(entry, dict):
                    names.append(str(entry.get('filename')
                                     or entry.get('file') or 'unknown'))
                else:
                    names.append(str(entry)[:100])
            return outcome(
                FAILED,
                f'bandit reported {len(errors)} scan error(s); '
                f'first files: {", ".join(names)}',
                rc=rc,
            )

        results = data.get('results')
        if not isinstance(results, list):
            return outcome(PARSE_FAILED,
                           parse_failed_detail('"results" is not a list',
                                               stderr), rc=rc)
        for entry in results:
            if not isinstance(entry, dict):
                return outcome(PARSE_FAILED, parse_failed_detail(
                    'malformed entry in "results"', stderr), rc=rc)

        logger.info(f"[BANDIT] Scan complete. Raw findings: {len(results)}")
        return outcome(SUCCESS, findings=results, rc=rc)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def run_bandit(repo_path, options=None):
    """Legacy list-returning wrapper; new code must use execute_bandit()."""
    return execute_bandit(repo_path, options=options).findings
