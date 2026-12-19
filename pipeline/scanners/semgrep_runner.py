import json
import logging
import subprocess
import time

from pipeline.scanners.outcome import (
    ScannerOutcome, SUCCESS, FAILED, TIMEOUT, NOT_INSTALLED, PARSE_FAILED,
    clean_text,
)
from pipeline.scanners.runner_support import (
    OutputTooLarge, first_stderr_line, not_installed_message,
    parse_failed_detail, run_capped,
)

logger = logging.getLogger(__name__)

SEMGREP_TIMEOUT = 300


def execute_semgrep(repo_path, options=None):
    """
    Run Semgrep and return an explicit ScannerOutcome.

    Success requires: the process ran, exit code 0 or 1, stdout is a JSON
    object with a "results" list, and the JSON "errors" array holds no
    error-level entry. Empty or unparseable output is never "clean".
    """
    from pipeline.scanners.registry import get_scanner
    spec = get_scanner('semgrep')
    timeout = spec.timeout_seconds if spec is not None else SEMGREP_TIMEOUT

    logger.info(f"[SEMGREP] Starting scan on: {repo_path}")
    started = time.monotonic()

    def outcome(status, error=None, findings=None, rc=None):
        return ScannerOutcome('semgrep', status, findings or [], error, rc,
                              round(time.monotonic() - started, 3))

    try:
        if spec is not None:
            command = (spec.command(repo_path, None, options)
                       if options else spec.command(repo_path))
        else:
            command = ['semgrep', '--config', 'auto', '--json', '--quiet',
                       '--timeout', '60', repo_path]
        result = run_capped(command, timeout=timeout, cwd=repo_path)
    except subprocess.TimeoutExpired:
        logger.error("[SEMGREP] Scan timed out")
        return outcome(TIMEOUT, f'timed out after {timeout}s')
    except FileNotFoundError:
        logger.error("[SEMGREP] Semgrep not found")
        return outcome(NOT_INSTALLED, not_installed_message('semgrep'))
    except OutputTooLarge as e:
        logger.error("[SEMGREP] Captured output cap exceeded")
        return outcome(FAILED, f'captured output cap exceeded: {e}')
    except Exception as e:
        logger.error(f"[SEMGREP] Could not run: {e}")
        return outcome(FAILED, f'could not run semgrep: {e}')

    rc = result.returncode
    stderr = (result.stderr or '').strip()

    if rc not in (0, 1):      # 0 = no findings, 1 = findings (tool semantics)
        logger.error(f"[SEMGREP] Unexpected exit code: {rc}")
        detail = first_stderr_line(stderr, limit=500) or '(empty)'
        if not (result.stdout or '').strip():
            # A crash with no usable output is an unreadable result, not a
            # clean scan and not a distinct status the UI has to explain.
            return outcome(PARSE_FAILED, parse_failed_detail(
                'no JSON output produced', stderr), rc=rc)
        return outcome(FAILED, f'exit code {rc}; stderr: {detail}', rc=rc)

    if not (result.stdout or '').strip():
        return outcome(PARSE_FAILED,
                       parse_failed_detail('no JSON output produced', stderr),
                       rc=rc)

    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError as e:
        logger.error("[SEMGREP] Failed to parse JSON output")
        return outcome(PARSE_FAILED,
                       parse_failed_detail(f'invalid JSON: {e}', stderr), rc=rc)

    if not isinstance(data, dict) or not isinstance(data.get('results'), list):
        return outcome(PARSE_FAILED,
                       parse_failed_detail('JSON has no "results" list', stderr),
                       rc=rc)

    errors = [e for e in (data.get('errors') or [])
              if isinstance(e, dict) and e.get('level') == 'error']
    if errors:
        msgs = '; '.join(str(e.get('message') or e.get('type') or e)[:200]
                         for e in errors[:3])
        return outcome(FAILED, f'{len(errors)} error-level entries: {msgs}',
                       rc=rc)

    findings = data['results']
    logger.info(f"[SEMGREP] Scan complete. Raw findings: {len(findings)}")
    return outcome(SUCCESS, findings=findings, rc=rc)


def run_semgrep(repo_path, options=None):
    """Legacy list-returning wrapper. Cannot tell failure from clean;
    new code must use execute_semgrep()."""
    return execute_semgrep(repo_path, options=options).findings
