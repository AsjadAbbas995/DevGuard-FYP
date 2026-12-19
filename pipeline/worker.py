import os
import time
import threading
import logging
import shutil
import stat
import uuid
from datetime import datetime

from shared.validators           import (
    validate_clone_url, validate_repo_name, validate_commit_hash
)
from shared.paths                import relativize_path
from pipeline.git_ops            import checkout_commit, CommitCheckoutError
from pipeline.queue_manager     import get_job, mark_job_done
from pipeline.scan_engine       import (
    run_scanners_detailed, SCAN_COMPLETED
)
from shared.schema              import ensure_findings_schema, ensure_schema
from shared.finding_queries     import canonical_findings
from pipeline.confidence_filter import apply_confidence_filter
from pipeline.posture_score     import (
    calculate_posture_score,
    save_posture_score
)
from pipeline.reaper            import reap_stale_scans

# ═══════════════════════════════════════════════════════════
# AI ENGINE — PENDING SUPERVISOR APPROVAL
#
# The AI integration point is designed and ready.
# Import below will be uncommented once supervisor
# approves the AI model/approach after summer break.
#
# from pipeline.ai_engine import analyze_scan_findings, save_ai_analyses
# ═══════════════════════════════════════════════════════════

logger = logging.getLogger(__name__)

CLONE_BASE_DIR = os.path.abspath(os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    '..',
    'tmp_scans'
))


def handle_remove_readonly(func, path, exc):
    """Windows fix: force-delete read-only .git files."""
    os.chmod(path, stat.S_IWRITE)
    func(path)


def build_clone_path(scan_id, base_dir=None):
    """
    Build the clone directory for a scan.

    The name is made only from the trusted internal scan ID plus a random
    suffix. Nothing supplied by the webhook (repository name, URL, ...)
    ever becomes part of the filesystem path.

    Raises ValueError if the resolved path is not strictly inside base_dir.
    """
    base_dir = os.path.realpath(base_dir or CLONE_BASE_DIR)
    scan_id = int(scan_id)  # raises for anything that is not a number
    name = f"scan_{scan_id}_{uuid.uuid4().hex[:12]}"
    path = os.path.realpath(os.path.join(base_dir, name))
    if not _is_inside(path, base_dir):
        raise ValueError("Clone path escapes the scan directory")
    return path


def _is_inside(path, base_dir):
    """True only if `path` is strictly inside `base_dir` (not equal to it)."""
    try:
        return (
            os.path.commonpath([path, base_dir]) == base_dir
            and path != base_dir
        )
    except ValueError:  # different drives on Windows, mixed absolute/relative
        return False


def cleanup_clone(clone_path, base_dir=None):
    """
    Delete a cloned repo folder, but ONLY if it is inside the designated
    scan directory. Anything else is refused and left untouched.
    Symlinks are never followed or deleted recursively.
    """
    base_dir = os.path.realpath(base_dir or CLONE_BASE_DIR)

    if not clone_path:
        return False

    # Refuse symlinks outright: rmtree on a link target would leave the base.
    if os.path.islink(clone_path):
        logger.error(f"[WORKER] Refusing to clean up a symlink: {clone_path}")
        return False

    resolved = os.path.realpath(clone_path)
    if not _is_inside(resolved, base_dir):
        logger.error(
            f"[WORKER] Refusing to delete path outside the scan "
            f"directory: {clone_path}"
        )
        return False

    if os.path.exists(resolved):
        shutil.rmtree(resolved, onerror=handle_remove_readonly)
        logger.info(f"[WORKER] Cleaned up: {resolved}")
    return True


def save_findings_to_db(db, scan_id, findings, severity_threshold):
    """
    Save all filtered findings to the database.
    Returns list of saved Finding objects for posture scoring.
    """
    from pipeline.dedupe import apply_duplicate_links
    from shared.models import Finding

    saved_findings = []
    skipped_count  = 0

    for f in findings:
        if f['normalized_severity'] < severity_threshold:
            skipped_count += 1
            continue

        finding = Finding(
            scan_id             = scan_id,
            tool                = f['tool'],
            rule_id             = f.get('rule_id', ''),
            file_path           = f.get('file_path', ''),
            line_number         = f.get('line_number'),
            message             = f.get('message', ''),
            raw_severity        = f.get('raw_severity', ''),
            normalized_severity = f.get('normalized_severity', 0.0),
            confidence_label    = f.get('confidence_label', 'Confirmed'),
            confidence_score    = f.get('confidence_score', 8.0),
            cwe                 = f.get('cwe'),
        )
        db.session.add(finding)
        saved_findings.append(finding)

    # Dedupe is one-scan only and must never fail the scan. Flush so ids exist.
    try:
        db.session.flush()
        apply_duplicate_links(db, saved_findings)
    except Exception as dedupe_err:
        logger.error(
            "[WORKER] Dedupe failed for scan %s; leaving duplicate_of_id NULL: %s",
            scan_id, dedupe_err)
        for finding in saved_findings:
            try:
                finding.duplicate_of_id = None
            except Exception:
                pass

    db.session.commit()
    logger.info(
        f"[WORKER] Saved {len(saved_findings)} findings. "
        f"Skipped {skipped_count} below threshold."
    )
    return saved_findings


def _mark_scan_failed(db, scan_id):
    """Best-effort finalisation of a scan row; never raises.

    Shared by the ordinary error paths and by the BaseException path so
    there is only one implementation of the rollback/mark/commit block.
    Error text is deliberately not logged: a database failure can carry
    connection details we must not echo.
    """
    from shared.models import Scan

    try:
        db.session.rollback()
        failed_scan = db.session.get(Scan, scan_id)
        if failed_scan is None:
            logger.error(
                f"[WORKER] Could not mark scan {scan_id} failed "
                f"(record missing)")
            return False
        failed_scan.status       = 'failed'
        failed_scan.completed_at = datetime.utcnow()
        db.session.commit()
        return True
    except Exception as db_err:
        try:
            db.session.rollback()
        except Exception:
            pass
        logger.error(
            f"[WORKER] Could not mark scan {scan_id} failed "
            f"({type(db_err).__name__})")
        return False


def process_job(job, app):
    """
    Process one scan job end to end.

    Steps:
    1.  Find or create repo record in DB
    2.  Create scan record with status running
    3.  Clone the repository (full clone) and check out the exact pushed commit
    4.  Run all three scanners in parallel
    5.  Apply heuristic confidence filter
    6.  Save findings to database
    7.  Calculate Security Posture Score
    8.  Save posture score to database
    9.  AI analysis — reserved for future implementation
    10. Mark scan as completed
    11. Clean up cloned folder
    """
    from shared.models import db, Scan, Repo

    # ── STEP 0: Re-validate the job (defence in depth) ──
    # The webhook already validated these, but the worker must never trust
    # its input: nothing unvalidated is stored, cloned or used in a path.
    repo_name   = validate_repo_name(job.get('repo_name'))
    repo_url    = validate_clone_url(job.get('repo_url'))
    commit_hash = validate_commit_hash(job.get('commit_hash'))
    config      = job.get('config') or {}

    if repo_name is None or repo_url is None or commit_hash is None:
        logger.error(
            "[WORKER] Job rejected: invalid repository name, clone URL "
            "or commit hash. "
            "Nothing was stored or cloned."
        )
        return

    severity_threshold = config.get('severity_threshold', 0.0)

    logger.info(
        f"[WORKER] ── Starting job: {repo_name} | "
        f"commit: {commit_hash[:7]} ──"
    )

    clone_path = None

    with app.app_context():

        # ── STEP 1: Find or register repo ──
        # Patch 15: a job carries the exact Repo row id chosen at queue time,
        # so two users monitoring one URL can never receive each other's scan.
        repo_id = job.get('repo_id')
        if repo_id is not None:
            # A queued job names the exact owner row. If that row was
            # deleted while the job waited, failing over to the URL would
            # let another owner's repository receive this scan. Fail closed.
            repo = Repo.query.get(repo_id)
            if repo is None:
                logger.error(
                    "[WORKER] Job rejected: repository id %s no longer "
                    "exists; nothing was stored, cloned or scanned.",
                    repo_id)
                return
        else:
            # Legacy jobs have no repo_id: keep the historical URL lookup
            # and registration behaviour for them only.
            repo = Repo.query.filter_by(github_url=repo_url).first()
            if repo is None:
                repo = Repo(name=repo_name, github_url=repo_url)
                db.session.add(repo)
                db.session.commit()
                logger.info(f"[WORKER] New repo registered: {repo_name}")

        # ── STEP 1b: make sure scanner/findings schema exists (F2) ──
        # Existing installations predate these tables/columns and have no
        # migration step; these checks are idempotent.
        try:
            ensure_schema(db)
            ensure_findings_schema(db)
            from shared.schema import ensure_repo_config_schema
            ensure_repo_config_schema(db)
        except Exception as schema_err:
            logger.error(
                f"[WORKER] Schema upgrade failed, scan not run: {schema_err}"
            )
            try:
                db.session.rollback()
                failed = Scan(repo_id=repo.id, commit_hash=commit_hash,
                              status='failed',
                              completed_at=datetime.utcnow(),
                              triggered_by_user_id=job.get(
                                  'triggered_by_user_id'),
                              trigger_source=job.get('trigger_source')
                              or 'webhook')
                db.session.add(failed)
                db.session.commit()
            except Exception as rec_err:
                db.session.rollback()
                logger.error(
                    f"[WORKER] Could not record failed scan: {rec_err}"
                )
            return

        # ── STEP 2: Create scan record ──
        scan = Scan(
            repo_id     = repo.id,
            commit_hash = commit_hash,
            status      = 'running',
            triggered_by_user_id = job.get('triggered_by_user_id'),
            trigger_source       = job.get('trigger_source') or 'webhook',
        )
        db.session.add(scan)
        db.session.commit()
        scan_id = scan.id
        logger.info(f"[WORKER] Scan record created. ID: {scan_id}")

        try:
            # ── STEP 3: Clone the repository ──
            # The directory name comes only from the internal scan ID,
            # never from webhook data, and is verified to be inside
            # CLONE_BASE_DIR before anything is cloned.
            os.makedirs(CLONE_BASE_DIR, exist_ok=True)
            clone_path = build_clone_path(scan.id)
            logger.info(f"[WORKER] Cloning {repo_url}...")
            import git
            git.Repo.clone_from(repo_url, clone_path)
            logger.info(f"[WORKER] Clone complete.")

            # ── STEP 3b: Check out the exact pushed commit ──
            # A full clone leaves the default-branch HEAD checked out; the
            # webhook's commit may be older or force-pushed away. Scanners
            # must never see the clone's HEAD instead of the pushed commit.
            checkout_commit(clone_path, commit_hash)

            # ── STEP 4: Run all scanners in parallel ──
            # DG-C01: every scanner has an explicit outcome; a failed,
            # missing, timed-out or unparseable scanner is never "clean".
            logger.info(f"[WORKER] Running scanners...")
            scan_result = run_scanners_detailed(clone_path, config)
            overall     = scan_result.overall_status
            logger.info(
                f"[WORKER] Scan engine: {overall}, "
                f"{len(scan_result.findings)} findings from successful "
                f"scanners"
            )

            # ── STEP 5: Apply confidence filter ──
            findings = apply_confidence_filter(scan_result.findings)

            # Semgrep, Gitleaks and Bandit print paths inside the clone; make
            # them repository-relative before storage. Trivy's file_path is a
            # PkgName, not a path, so it is deliberately left untouched.
            for finding in findings:
                if finding.get('tool') in ('semgrep', 'gitleaks', 'bandit'):
                    finding['file_path'] = relativize_path(
                        finding.get('file_path', ''), clone_path
                    )

            # ── STEP 6: Save findings to database ──
            # Findings of successful scanners are kept even when
            # another scanner failed.
            saved_findings = save_findings_to_db(
                db, scan_id, findings, severity_threshold
            )
            # Patch 21: every row is retained for the per-scanner audit
            # counters, but only survivors describe the scan's problems.
            canonical_saved = canonical_findings(saved_findings)
            logger.info(
                f"[WORKER] {len(canonical_saved)} canonical findings saved "
                f"({len(saved_findings)} rows retained)"
            )

            # ── STEP 7/8: Posture score — only for a fully completed scan.
            # A partial or failed scan has incomplete coverage, so no
            # normal score is calculated or stored for it.
            score = None
            if overall == SCAN_COMPLETED:
                score, breakdown = calculate_posture_score(canonical_saved)
                # F1: not committed here. The score is committed together
                # with the scanner rows and the final status below, so a
                # failed finalization cannot leave a committed score.
                save_posture_score(db, scan_id, repo.id, score, commit=False)

            # ── STEP 9: AI ANALYSIS ──
            # Reserved for future implementation.
            # Will be activated after supervisor approves
            # the AI model and approach post summer break.
            # Integration point is fully designed and ready.
            logger.info(
                "[WORKER] AI analysis reserved — "
                "pending supervisor approval"
            )

            # ── STEP 10: Persist per-scanner outcomes + final status ──
            # One commit: the scanner rows and the status change together.
            from shared.models import ScanScannerRun
            import json as _json
            for name, outcome in scan_result.outcomes.items():
                options_used = (getattr(scan_result, 'options_used', None)
                                or {}).get(name)
                db.session.add(ScanScannerRun(
                    scan_id          = scan_id,
                    scanner          = name,
                    status           = outcome.status,
                    error_message    = outcome.error,
                    exit_code        = outcome.exit_code,
                    duration_seconds = outcome.duration_seconds,
                    # retained = what was actually stored for this scan
                    finding_count    = sum(
                        1 for f in saved_findings if f.tool == name
                    ),
                    # raw = reported by the scanner before the filters
                    # NULL (unknown) unless the scanner actually succeeded
                    raw_finding_count = (sum(
                        1 for f in scan_result.findings
                        if f.get('tool') == name
                    ) if outcome.status == 'success' else None),
                    options_used     = (_json.dumps(options_used)
                                        if options_used else None),
                ))
            scan.status       = overall
            scan.completed_at = datetime.utcnow()
            db.session.commit()
            logger.info(
                f"[WORKER] ── Scan {scan_id} {overall}. "
                f"Posture: {score if score is not None else 'n/a'} ──"
            )

        except CommitCheckoutError as checkout_error:
            # The pushed commit could not be verified: no scanner ran, so no
            # findings and no scanner rows are written for this scan.
            logger.error(
                f"[WORKER] Scan {scan_id} not scanned: {checkout_error}")
            _mark_scan_failed(db, scan_id)

        except Exception as e:
            logger.error(f"[WORKER] Scan failed: {str(e)}")
            # DG-C01: roll back and finalise through the shared helper. The
            # session is unusable after a DB error until it is rolled back.
            _mark_scan_failed(db, scan_id)

        except BaseException as base_exc:
            # SystemExit, KeyboardInterrupt and GeneratorExit bypass
            # "except Exception". Finish the scan record before the worker
            # thread dies, then re-raise the unchanged exception so
            # _worker_main still records a base_exception and the existing
            # dead-worker detection/restart accounting works exactly as before.
            logger.error(
                f"[WORKER] Scan {scan_id} interrupted by "
                f"{type(base_exc).__name__}; recording failure")
            _mark_scan_failed(db, scan_id)
            raise

        finally:
            if clone_path:
                cleanup_clone(clone_path)


def _touch():
    """Record that the worker loop is alive (read by get_worker_status)."""
    global _loop_tick
    _loop_tick = time.monotonic()


def _maybe_reap_idle(app):
    """Reap stale scans from the idle loop, at most once per interval."""
    global _last_idle_reap_at
    now = time.monotonic()
    if (_last_idle_reap_at is not None and
            now - _last_idle_reap_at < IDLE_REAP_INTERVAL_SECONDS):
        return
    _last_idle_reap_at = now
    reap_stale_scans(app)


def worker_loop(app):
    """Runs forever. Checks queue every second."""
    global _job_started_at
    logger.info("[WORKER] Worker thread started. Waiting for jobs...")

    while True:
        _touch()
        job = get_job(timeout=1)
        if job is None:
            _maybe_reap_idle(app)
        else:
            _job_started_at = time.monotonic()
            try:
                process_job(job, app)
            except Exception as e:
                logger.error(
                    f"[WORKER] Unexpected error: {str(e)}"
                )
            finally:
                _job_started_at = None
                _touch()
                mark_job_done()


# ═══════════════════════════════════════════════════════════
# WORKER LIFECYCLE (one scan worker thread per OS process)
#
# States, per process:
#   not_started  no worker was ever started in this process
#   running      a worker thread was started here and is alive
#   dead         a worker thread was started here and has ended
#
# A running worker that looks slow is NEVER replaced and never killed:
# Python cannot stop a thread, and a second worker would run scans
# concurrently. Slowness is only reported (busy_long / loop_stalled).
# Dead workers are replaced by start_worker() on an ordinary request;
# /webhook/status reports a dead worker without replacing it.
# ═══════════════════════════════════════════════════════════

# A job that has been running longer than this is reported as "busy_long".
BUSY_LONG_SECONDS    = 30 * 60
# An idle worker whose loop has not ticked for this long is "loop_stalled".
# (The idle loop ticks about once a second.)
LOOP_STALLED_SECONDS = 60
# Idle-loop stale-scan reaping is throttled with a monotonic timestamp.
IDLE_REAP_INTERVAL_SECONDS = 10 * 60

_worker_lock   = threading.Lock()
_worker_thread = None
_worker_pid    = None

_restart_count   = 0      # successful replacements of a dead worker
_failed_attempts = 0      # failed attempts to start a worker thread
_last_exit       = None   # how the most recent worker thread ended
_current_exit    = None   # same, for the thread now (or last) running
_job_started_at  = None   # monotonic time the current job began
_loop_tick       = None   # monotonic time of the last loop iteration
_last_idle_reap_at = None # monotonic time of the last idle-loop reap attempt


def _reset_state():
    """Forget everything about worker threads (used after fork)."""
    global _worker_thread, _worker_pid, _restart_count, _failed_attempts
    global _last_exit, _current_exit, _job_started_at, _loop_tick
    global _last_idle_reap_at
    _worker_thread   = None
    _worker_pid      = None
    _restart_count   = 0
    _failed_attempts = 0
    _last_exit       = None
    _current_exit    = None
    _job_started_at  = None
    _loop_tick       = None
    _last_idle_reap_at = None


def _after_fork_in_child():
    # A forked child inherits none of the parent's threads, and a lock that
    # another parent thread held at the moment of the fork would stay locked
    # forever. Start the child with a fresh lock and no worker state.
    global _worker_lock
    _worker_lock = threading.Lock()
    _reset_state()


# os.register_at_fork does not exist on every platform (for example Windows,
# which also has no fork). Without it the pid comparison below still keeps a
# process from claiming another process's worker.
if hasattr(os, 'register_at_fork'):
    os.register_at_fork(after_in_child=_after_fork_in_child)


def _worker_main(app):
    """
    Thread target. Runs worker_loop and records how the thread ended, for
    every way it can end: the loop returning, an Exception, or a
    BaseException such as SystemExit. Only the exception type is stored;
    the traceback goes to the log, never to an HTTP response.
    """
    global _last_exit, _current_exit
    kind, exc_type = 'returned', None
    try:
        worker_loop(app)
    except BaseException as exc:
        kind = 'exception' if isinstance(exc, Exception) else 'base_exception'
        exc_type = type(exc).__name__
        logger.exception(f"[WORKER] Worker thread terminated by {exc_type}")
    finally:
        info = {'kind': kind, 'type': exc_type, 'at': time.time()}
        with _worker_lock:
            _current_exit = info
            _last_exit    = info
        if kind == 'returned':
            logger.warning("[WORKER] Worker loop returned; worker thread ending")


def _worker_running():
    return (
        _worker_thread is not None
        and _worker_pid == os.getpid()
        and _worker_thread.is_alive()
    )


def worker_is_running():
    """True if THIS process has a live scan worker thread."""
    return _worker_running()


def get_worker_status():
    """
    Read-only snapshot of this process's worker. Never starts, replaces or
    stops anything. Returns a dict:
        state            'not_started' | 'running' | 'dead'
        restart_count    successful replacements of a dead worker
        failed_attempts  failed attempts to start a worker thread
        last_exit        None, or {'kind', 'type', 'at'} for the last exit
        busy_long        running, and one job has run > BUSY_LONG_SECONDS
        loop_stalled     running, idle, and no loop tick for > LOOP_STALLED_SECONDS
        stuck_suspected  busy_long or loop_stalled (report only)
    """
    with _worker_lock:
        foreign = (_worker_thread is not None and _worker_pid != os.getpid())
        if _worker_thread is None or foreign:
            state, alive = 'not_started', False
        else:
            alive = _worker_thread.is_alive()
            state = 'running' if alive else 'dead'

        now = time.monotonic()
        busy_long = bool(
            alive and _job_started_at is not None
            and now - _job_started_at > BUSY_LONG_SECONDS)
        loop_stalled = bool(
            alive and _job_started_at is None and _loop_tick is not None
            and now - _loop_tick > LOOP_STALLED_SECONDS)

        last_exit = _last_exit
        if state == 'dead' and _current_exit is None:
            # The thread ended without recording how (it never reached
            # _worker_main's finally block).
            last_exit = {'kind': 'unknown', 'type': None, 'at': None}

        return {
            'state':           state,
            'restart_count':   0 if foreign else _restart_count,
            'failed_attempts': 0 if foreign else _failed_attempts,
            'last_exit':       None if foreign else last_exit,
            'busy_long':       busy_long,
            'loop_stalled':    loop_stalled,
            'stuck_suspected': busy_long or loop_stalled,
        }


def start_worker(app, allow_replace=True):
    """
    Make sure this process has exactly one background scan worker (a daemon
    thread). Safe to call repeatedly and from several threads.

    - A live worker exists: nothing is started; it is returned.
    - No worker was ever started in this process: the first one is started.
      This is not a restart and does not change restart_count.
    - The worker thread has died and allow_replace is True: one replacement
      is started and restart_count increases by exactly one, only after the
      new thread has really started.
    - The worker thread has died and allow_replace is False (a monitoring
      request): nothing is started and None is returned.
    - Starting a thread fails: failed_attempts increases, restart_count does
      not, and the exception is raised.
    A worker that is alive but slow is never replaced.
    """
    global _worker_thread, _worker_pid, _restart_count, _failed_attempts
    global _current_exit, _last_exit, _loop_tick, _job_started_at
    global _last_idle_reap_at

    if _worker_running():                 # fast path, no lock
        return _worker_thread

    started_new = False
    with _worker_lock:
        if _worker_running():             # re-check under the lock
            return _worker_thread

        pid = os.getpid()
        if _worker_thread is not None and _worker_pid != pid:
            # Inherited from another process (a platform without
            # register_at_fork): not ours. Start from a clean slate.
            _worker_thread = None
            _worker_pid = None
            _restart_count = 0
            _failed_attempts = 0
            _last_exit = None
            _current_exit = None
            _job_started_at = None
            _loop_tick = None
            _last_idle_reap_at = None

        replacing = _worker_thread is not None      # a dead worker of ours
        if replacing and not allow_replace:
            return None

        if replacing and _current_exit is None:
            _last_exit = {'kind': 'unknown', 'type': None, 'at': None}

        thread = threading.Thread(
            target = _worker_main,
            args   = (app,),
            daemon = True,
            name   = 'DevGuardWorker'
        )
        previous_exit = _current_exit
        _current_exit   = None
        _job_started_at = None
        _loop_tick      = time.monotonic()
        try:
            thread.start()
        except Exception:
            _current_exit    = previous_exit
            _failed_attempts += 1
            logger.exception(
                "[WORKER] Could not start the worker thread "
                f"(failed attempts: {_failed_attempts})")
            raise

        _worker_thread = thread
        _worker_pid    = pid
        if replacing:
            _restart_count += 1
            logger.warning(
                f"[WORKER] Replaced a dead worker (restart #{_restart_count}, "
                f"pid {pid})")
        else:
            logger.info(f"[WORKER] Worker thread launched successfully (pid {pid})")
        started_new = True

    if started_new:
        # Deliberately outside _worker_lock: the reaper never touches worker
        # state, so holding the lifecycle lock here could only make a slow DB
        # block new worker starts. Existing tests that start a worker with a
        # non-Flask `object()` app are harmless: the reaper swallows that error.
        try:
            reap_stale_scans(app)
        except Exception:
            logger.error("[WORKER] Stale scan reap failed")
        _last_idle_reap_at = time.monotonic()
    return thread
