import inspect
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed

from dataclasses import dataclass, field
from typing import Dict, List

from pipeline.scanners.semgrep_runner  import run_semgrep, execute_semgrep
from pipeline.scanners.trivy_runner    import run_trivy, execute_trivy
from pipeline.scanners.gitleaks_runner import run_gitleaks, execute_gitleaks
from pipeline.scanners.parser          import (
    parse_all_results, normalize_semgrep, normalize_trivy, normalize_gitleaks
)
from pipeline.scanners.outcome import (
    ScannerOutcome, SUCCESS, FAILED, SKIPPED, PARSE_FAILED, NOT_APPLICABLE,
    clean_text,
)
from pipeline.scanners import registry as scanner_registry

logger = logging.getLogger(__name__)


def run_all_scanners(repo_path, config):
    """
    Run all enabled scanners IN PARALLEL using ThreadPoolExecutor.

    Why parallel?
    - Sequential: Semgrep(60s) + Trivy(30s) + Gitleaks(10s) = 100 seconds
    - Parallel:   max(Semgrep(60s), Trivy(30s), Gitleaks(10s)) = 60 seconds
    - Same results, 40% faster

    Each scanner runs in its own thread simultaneously.
    If one scanner fails, others keep running.
    NOTE (DG-C01): this legacy function cannot distinguish a failed scanner
    from a clean one. The worker uses run_scanners_detailed() instead.

    Parameters:
    - repo_path: path to the cloned repository on disk
    - config:    dict of which scanners are enabled for this repo

    Returns:
    - Unified list of normalized Finding dicts
    """
    semgrep_raw  = []
    trivy_raw    = []
    gitleaks_raw = []

    # Build the list of scanner tasks based on repo config
    scanner_tasks = {}

    with ThreadPoolExecutor(max_workers=3, thread_name_prefix='Scanner') as executor:

        if config.get('run_semgrep', True):
            scanner_tasks['semgrep']  = executor.submit(run_semgrep,  repo_path)
            logger.info("[ENGINE] Semgrep thread started")

        if config.get('run_trivy', True):
            scanner_tasks['trivy']    = executor.submit(run_trivy,    repo_path)
            logger.info("[ENGINE] Trivy thread started")

        if config.get('run_gitleaks', True):
            scanner_tasks['gitleaks'] = executor.submit(run_gitleaks, repo_path)
            logger.info("[ENGINE] Gitleaks thread started")

        logger.info(f"[ENGINE] {len(scanner_tasks)} scanner(s) running in parallel...")

        # Collect results as each scanner finishes
        for name, future in scanner_tasks.items():
            try:
                result = future.result()  # blocks until this scanner finishes

                if name == 'semgrep':
                    semgrep_raw = result
                    logger.info(f"[ENGINE] Semgrep done: {len(result)} raw findings")

                elif name == 'trivy':
                    trivy_raw = result
                    logger.info(f"[ENGINE] Trivy done: {len(result)} raw findings")

                elif name == 'gitleaks':
                    gitleaks_raw = result
                    logger.info(f"[ENGINE] Gitleaks done: {len(result)} raw findings")

            except Exception as e:
                logger.error(f"[ENGINE] {name} raised an exception: {str(e)}")
                # Don't re-raise — other scanners should still complete

    logger.info("[ENGINE] All scanners finished. Parsing results...")

    # Normalize and unify all results into one list
    return parse_all_results(semgrep_raw, trivy_raw, gitleaks_raw)


# ═══════════════════════════════════════════════════════════
# DG-C01: explicit scanner outcomes
# ═══════════════════════════════════════════════════════════
SCAN_COMPLETED = 'completed'
SCAN_PARTIAL   = 'partial'
SCAN_FAILED    = 'failed'

NO_SCANNER_APPLIED_MESSAGE = 'No scanner applied to this repository'

def _entries_from_specs(specs):
    # A non-config-selectable entry has no run_* boolean: flag is None and
    # the engine enables it whenever its language gate passes.
    return tuple((spec.id,
                  f'run_{spec.id}' if spec.config_selectable else None,
                  spec.run, spec.parse, spec.languages) for spec in specs)


# Default order comes from the registry. The module-level name is kept as a
# compatibility seam: existing tests replace it with four-tuples, while normal
# runs read the live registry so one new spec adds one scanner.
_DEFAULT_SCANNERS = _entries_from_specs(scanner_registry.list_scanners())
_SCANNERS = _DEFAULT_SCANNERS


def _active_entries():
    if _SCANNERS is not _DEFAULT_SCANNERS:
        return tuple((name, flag, execute, normalize, None)
                     for name, flag, execute, normalize in _SCANNERS)
    return _entries_from_specs(scanner_registry.list_scanners())


@dataclass
class ScanRunResult:
    """Outcome of one scan run: per-scanner outcomes + normalized findings
    that came ONLY from scanners whose outcome is success."""
    outcomes: Dict[str, ScannerOutcome] = field(default_factory=dict)
    findings: List[dict] = field(default_factory=list)
    options_used: Dict[str, List[str]] = field(default_factory=dict)

    @property
    def enabled_outcomes(self):
        """Backwards-compatible name: outcomes that may affect the verdict."""
        return [o for o in self.outcomes.values()
                if o.status not in (SKIPPED, NOT_APPLICABLE)]

    @property
    def assessed_outcomes(self):
        """Alias used by the new neutral-status rule."""
        return self.enabled_outcomes

    @property
    def overall_message(self):
        if not self.assessed_outcomes and any(
                o.status == NOT_APPLICABLE for o in self.outcomes.values()):
            return NO_SCANNER_APPLIED_MESSAGE
        return None

    @property
    def overall_status(self):
        """
        completed: every assessed scanner succeeded
        partial:   at least one succeeded and at least one did not
        failed:    no assessed scanner succeeded, or none was assessed

        SKIPPED and NOT_APPLICABLE are neutral: they are recorded, but they
        never decide the verdict. An all-NOT_APPLICABLE run therefore fails
        with an explicit message instead of being recorded as clean.
        """
        assessed = self.assessed_outcomes
        if not assessed:
            return SCAN_FAILED
        ok = sum(1 for o in assessed if o.status == SUCCESS)
        if ok == len(assessed):
            return SCAN_COMPLETED
        if ok == 0:
            return SCAN_FAILED
        return SCAN_PARTIAL


def _runner_accepts_options(fn):
    """Inspect a runner once; never catch TypeError to retry without options."""
    try:
        signature = inspect.signature(fn)
    except (TypeError, ValueError):
        return True
    positional = []
    for parameter in signature.parameters.values():
        if parameter.kind in (parameter.VAR_POSITIONAL, parameter.VAR_KEYWORD):
            return True
        if parameter.kind in (parameter.POSITIONAL_ONLY,
                              parameter.POSITIONAL_OR_KEYWORD):
            positional.append(parameter)
    return len(positional) >= 2


def run_scanners_detailed(repo_path, config):
    """
    Run every enabled scanner in parallel and return a ScanRunResult.

    Nothing is swallowed: a scanner that raises, times out, is missing or
    emits unusable output gets an explicit non-success outcome. Findings of
    successful scanners are kept when another scanner fails. Disabled
    scanners are recorded as 'skipped'. A scanner with no applicable language
    is recorded as 'not_applicable' and is neutral in the final verdict.
    """
    outcomes = {}
    futures = {}
    result_options = {}
    entries = _active_entries()
    explicit_ids = scanner_registry.selected_scanner_ids(config)
    detected = (scanner_registry.detect_languages(repo_path)
                if any(languages is not None
                       for _n, _f, _e, _p, languages in entries) else set())

    with ThreadPoolExecutor(max_workers=max(1, len(entries)),
                            thread_name_prefix='Scanner') as executor:
        options_map = scanner_registry.scanner_option_map(config)
        for name, flag, execute, _norm, languages in entries:
            # A registry entry without a config flag (flag is None) has no
            # per-repo boolean: on the default path it is enabled whenever
            # its language gate passes. An explicit config `scanners` list
            # still filters every entry, including flag-less ones.
            if explicit_ids is not None:
                enabled = name in explicit_ids
            elif flag is None:
                enabled = True
            else:
                enabled = bool(config.get(flag, True))
            option_ids = options_map.get(name, []) if enabled else []
            if not enabled:
                outcomes[name] = ScannerOutcome(name, SKIPPED,
                                                error='disabled in config')
            elif not scanner_registry.languages_apply(languages, detected):
                outcomes[name] = ScannerOutcome(
                    name, NOT_APPLICABLE,
                    error='no detected language applies to this scanner')
            else:
                if option_ids and not _runner_accepts_options(execute):
                    outcomes[name] = ScannerOutcome(
                        name, FAILED,
                        error='runner does not accept scanner options')
                    continue
                if option_ids:
                    result_options[name] = list(option_ids)
                if option_ids:
                    futures[name] = executor.submit(execute, repo_path, option_ids)
                else:
                    futures[name] = executor.submit(execute, repo_path)
                logger.info(f"[ENGINE] {name} thread started")

        for name, future in futures.items():
            try:
                outcome = future.result()
                if not isinstance(outcome, ScannerOutcome):
                    raise TypeError('scanner returned no ScannerOutcome')
                outcomes[name] = outcome
            except Exception as e:
                logger.error(f"[ENGINE] {name} raised an exception: {e}")
                outcomes[name] = ScannerOutcome(
                    name, FAILED, error=f'scanner raised: {e}')

    # Normalize each successful scanner on its own, so one scanner's
    # unusable data cannot erase or poison another scanner's findings.
    findings = []
    for name, _flag, _exec, normalize, _languages in entries:
        outcome = outcomes[name]
        if outcome.status != SUCCESS:
            continue
        try:
            findings.extend(normalize(outcome.findings))
        except Exception as e:
            logger.error(f"[ENGINE] {name} normalization failed: {e}")
            outcomes[name] = ScannerOutcome(
                name, PARSE_FAILED, error=f'normalization failed: {e}',
                exit_code=outcome.exit_code,
                duration_seconds=outcome.duration_seconds)

    # keep a stable, documented order
    ordered = {name: outcomes[name] for name, *_ in entries}
    result = ScanRunResult(outcomes=ordered, findings=findings,
                           options_used=result_options)
    if result.overall_message:
        for outcome in ordered.values():
            if outcome.status == NOT_APPLICABLE:
                outcome.error = result.overall_message
        logger.warning("[ENGINE] %s", result.overall_message)
    logger.info(f"[ENGINE] Overall: {result.overall_status} "
                f"({', '.join(f'{n}={o.status}' for n, o in ordered.items())})")
    return result
