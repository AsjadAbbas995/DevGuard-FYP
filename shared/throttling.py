"""Patch 16: database-backed login/sign-up throttling shared by all processes.

All rules are constants here so they are easy to audit. The client address is
taken only from request.remote_addr; see request_ip() for the reverse-proxy
note also documented in README.md.
"""
import logging
import os
from datetime import datetime, timedelta

import sqlalchemy as sa
from flask import request

from shared.models import LoginAttempt, bcrypt, db

logger = logging.getLogger(__name__)

# ── Login rules ──────────────────────────────────────────────────────────
USERNAME_LOCK_FAILURES = 5
USERNAME_LOCK_WINDOW = timedelta(minutes=15)
IP_LOCK_FAILURES = 20
IP_LOCK_WINDOW = timedelta(minutes=15)
PRUNE_AFTER = timedelta(hours=24)
PRUNE_BATCH_SIZE = 500

# ── Sign-up rules ────────────────────────────────────────────────────────
SIGNUP_ENABLED_FALSE_VALUES = frozenset({'0', 'false', 'no', 'off'})
SIGNUP_MAX_ATTEMPTS_PER_IP = 5
SIGNUP_WINDOW = timedelta(hours=1)
SIGNUP_ATTEMPT_PREFIX = 'signup:'
SIGNUP_RATE_MESSAGE = 'Too many sign-up attempts. Please try again later.'

GENERIC_LOGIN_MESSAGE = 'Invalid username or password.'

# bcrypt 5.x raises ValueError for passwords over 72 bytes. Such a password
# can never be a stored DevGuard password (the shared policy caps at 72), but
# it must still fail like an ordinary wrong password instead of crashing.
BCRYPT_MAX_PASSWORD_BYTES = 72

# A separate, larger request-body ceiling. Anything over this is rejected by
# the route before any bcrypt call; it does not need to reach the byte-level
# comparison path at all.
MAX_FORM_PASSWORD_CHARS = 1024

# Fixed bcrypt hash for a password nobody can use. It is compared whenever a
# stored hash is unavailable (unknown username or a locked request), so those
# paths cost the same as an ordinary wrong password. Generated once with
# bcrypt cost 12; no application secret is involved.
DUMMY_HASH = ('$2b$12$8epHSaVKamThxsZJFgVHD.fhtZVOWQCKfw2516xWddx7PNHtGvjVS')


def is_form_password_too_large(password):
    """True for a request-body password beyond the fixed character ceiling."""
    return isinstance(password, str) and len(password) > MAX_FORM_PASSWORD_CHARS


def _candidate_bytes(candidate):
    if not isinstance(candidate, str):
        return None
    try:
        return candidate.encode('utf-8')
    except UnicodeEncodeError:
        return None


def compare_password(stored_hash, candidate):
    """The single bcrypt comparison entry point. Never raises on user input
    or a malformed stored hash.

    Over-long passwords return False without being matched; one real
    comparison against DUMMY_HASH still burns the same bcrypt work as an
    ordinary wrong password. The candidate is truncated *only* for that dummy
    comparison, never to authenticate against the stored hash.
    """
    raw = _candidate_bytes(candidate)
    if raw is None:
        return False

    if len(raw) > BCRYPT_MAX_PASSWORD_BYTES:
        safe = raw[:BCRYPT_MAX_PASSWORD_BYTES].decode('utf-8', errors='ignore')
        try:
            bcrypt.check_password_hash(DUMMY_HASH, safe)
        except Exception:
            # A bad configured dummy hash must still fail closed.
            logger.debug('[AUTH] dummy comparison could not be completed')
        return False

    try:
        return bool(bcrypt.check_password_hash(stored_hash, candidate))
    except Exception:
        # Includes bcrypt ValueError for a malformed hash. Never echo the
        # hash, candidate, or exception text.
        return False


def dummy_compare(candidate):
    """Burn one bcrypt comparison without checking any real account."""
    return compare_password(DUMMY_HASH, candidate)


def username_key(username):
    """Case-insensitive throttle key, bounded to the VARCHAR(80) column."""
    return str(username or '').lower()[:80]


def signup_username_key(username):
    """Sign-up rows share the table but cannot clear a login lock."""
    return (SIGNUP_ATTEMPT_PREFIX + str(username or '').lower())[:80]


def request_ip():
    """Return only the socket peer address.

    X-Forwarded-For is deliberately ignored: it is supplied by the client and
    can be forged. Behind a reverse proxy, configure the proxy to set
    remote_addr correctly and wrap the WSGI app with Werkzeug's ProxyFix using
    an explicit, trusted proxy count (for one proxy: x_for=1, x_proto=1,
    x_host=1, x_prefix=1). See README.md. Never trust an unbounded header
    chain from the public internet.
    """
    return (request.remote_addr or '')[:64]


def signup_enabled():
    """SIGNUP_ENABLED defaults to true; only explicit false-ish values disable it."""
    return os.getenv('SIGNUP_ENABLED', 'true').strip().lower() not in (
        SIGNUP_ENABLED_FALSE_VALUES)


def _utcnow():
    return datetime.utcnow()


def prune_old_attempts(now=None):
    """Delete at most PRUNE_BATCH_SIZE rows older than 24 hours."""
    cutoff = (now or _utcnow()) - PRUNE_AFTER
    ids = [row[0] for row in db.session.query(LoginAttempt.id).filter(
        LoginAttempt.created_at < cutoff).order_by(LoginAttempt.id).limit(
            PRUNE_BATCH_SIZE).all()]
    if ids:
        db.session.query(LoginAttempt).filter(
            LoginAttempt.id.in_(ids)).delete(synchronize_session=False)
        db.session.commit()
    return len(ids)


def _recent_failure_count(key=None, ip=None, window=None, now=None):
    cutoff = (now or _utcnow()) - window
    query = db.session.query(sa.func.count(LoginAttempt.id)).filter(
        LoginAttempt.succeeded.is_(False),
        LoginAttempt.created_at >= cutoff)
    if key is not None:
        query = query.filter(LoginAttempt.username_key == key)
    if ip is not None:
        query = query.filter(LoginAttempt.ip == ip)
    return int(query.scalar() or 0)


def is_username_locked(key, now=None):
    return _recent_failure_count(key=key, window=USERNAME_LOCK_WINDOW,
                                 now=now) >= USERNAME_LOCK_FAILURES


def is_ip_locked(ip, now=None):
    return _recent_failure_count(ip=ip, window=IP_LOCK_WINDOW,
                                 now=now) >= IP_LOCK_FAILURES


def record_failure(key, ip, now=None):
    """Persist one failed attempt. DB errors are logged, never shown."""
    try:
        db.session.add(LoginAttempt(
            username_key=key[:80], ip=ip[:64],
            created_at=now or _utcnow(), succeeded=False))
        db.session.commit()
        return True
    except Exception:
        db.session.rollback()
        logger.exception('[THROTTLE] could not record a failed login')
        return False


def clear_username_failures(key, now=None):
    """A successful login clears only that username's recent failures."""
    cutoff = (now or _utcnow()) - USERNAME_LOCK_WINDOW
    try:
        removed = db.session.query(LoginAttempt).filter(
            LoginAttempt.username_key == key,
            LoginAttempt.succeeded.is_(False),
            LoginAttempt.created_at >= cutoff).delete(synchronize_session=False)
        db.session.commit()
        return removed
    except Exception:
        db.session.rollback()
        logger.exception('[THROTTLE] could not clear login failures')
        return 0


def clear_all_attempts_for_username(username):
    """Used by reset_password.py to remove every stored row for a user."""
    key = username_key(username)
    try:
        removed = db.session.query(LoginAttempt).filter(
            LoginAttempt.username_key == key).delete(synchronize_session=False)
        db.session.commit()
        return removed
    except Exception:
        db.session.rollback()
        logger.exception('[THROTTLE] could not clear login attempts')
        return 0


def signup_attempt_count(ip, now=None):
    cutoff = (now or _utcnow()) - SIGNUP_WINDOW
    return int(db.session.query(sa.func.count(LoginAttempt.id)).filter(
        LoginAttempt.ip == ip,
        LoginAttempt.username_key.like(SIGNUP_ATTEMPT_PREFIX + '%'),
        LoginAttempt.created_at >= cutoff).scalar() or 0)


def is_signup_rate_limited(ip, now=None):
    return signup_attempt_count(ip, now=now) >= SIGNUP_MAX_ATTEMPTS_PER_IP


def record_signup_attempt(ip, username, now=None):
    """Count every CSRF-valid POST, successful or not. succeeded=True keeps
    sign-up attempts out of the failed-login counters."""
    try:
        db.session.add(LoginAttempt(
            username_key=signup_username_key(username), ip=ip[:64],
            created_at=now or _utcnow(), succeeded=True))
        db.session.commit()
        return True
    except Exception:
        db.session.rollback()
        logger.exception('[THROTTLE] could not record a sign-up attempt')
        return False
