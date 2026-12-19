"""Age-based reaper for scan records left in the ``running`` state.

No schema changes: this only updates existing ``scans`` rows. All database
work is best effort and every error is swallowed so worker lifecycle code can
never be broken by a stale-row cleanup.
"""
import logging
import os
from datetime import datetime, timedelta

logger = logging.getLogger(__name__)

DEFAULT_STALE_SCAN_MINUTES = 120
STALE_SCAN_ENV_VAR = 'SCAN_STALE_MINUTES'
MIN_STALE_SCAN_MINUTES = 10
MAX_STALE_SCAN_MINUTES = 10080


def _utcnow():
    """Indirection so tests can pin 'now' for boundary checks."""
    return datetime.utcnow()


def _resolve_limit(max_age_minutes=None):
    """Return a validated minute limit, never raising for bad input."""
    raw = os.getenv(STALE_SCAN_ENV_VAR) if max_age_minutes is None \
        else max_age_minutes
    if raw is None:                      # unset env: silent default
        return DEFAULT_STALE_SCAN_MINUTES

    text = str(raw).strip()
    if not text:
        logger.warning("[REAPER] Invalid scan age limit; using default")
        return DEFAULT_STALE_SCAN_MINUTES
    try:
        minutes = int(text)
    except (TypeError, ValueError):
        logger.warning("[REAPER] Invalid scan age limit; using default")
        return DEFAULT_STALE_SCAN_MINUTES
    if not (MIN_STALE_SCAN_MINUTES <= minutes <= MAX_STALE_SCAN_MINUTES):
        logger.warning("[REAPER] Invalid scan age limit; using default")
        return DEFAULT_STALE_SCAN_MINUTES
    return minutes


def reap_stale_scans(app, max_age_minutes=None):
    """Fail running scans older than the configured limit.

    A row is stale only when ``started_at`` is known and strictly older than
    ``now - limit``. Returns the number of rows changed, or 0 on any error.
    """
    db = None
    try:
        limit = _resolve_limit(max_age_minutes)
        with app.app_context():
            from shared.models import Scan, db as session_db
            db = session_db

            now = _utcnow()
            cutoff = now - timedelta(minutes=limit)

            # A running row with no start time has no defensible age: it may
            # have been created moments ago by a worker that has not set the
            # timestamp yet. Count and skip it instead of guessing.
            no_start = Scan.query.filter(
                Scan.status == 'running',
                Scan.started_at.is_(None),
            ).count()
            if no_start:
                logger.info(
                    f"[REAPER] Skipped {no_start} running scan(s) "
                    f"with no start time")

            stale = Scan.query.filter(
                Scan.status == 'running',
                Scan.started_at.isnot(None),
                Scan.started_at < cutoff,   # strict: exactly-at-limit is kept
            ).all()

            for scan in stale:
                age_minutes = int(
                    (now - scan.started_at).total_seconds() // 60)
                scan.status = 'failed'
                scan.completed_at = now
                logger.warning(
                    f"[REAPER] Reaped stale scan {scan.id} "
                    f"after {age_minutes} minutes")

            if stale:
                db.session.commit()
            return len(stale)
    except Exception as exc:
        if db is not None:
            try:
                db.session.rollback()
            except Exception:
                pass
        # Log only the exception type: database errors can contain values we
        # must never echo (for example a connection string credential).
        logger.error(
            f"[REAPER] Could not reap stale scans "
            f"({type(exc).__name__})")
        return 0
