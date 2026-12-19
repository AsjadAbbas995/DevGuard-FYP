"""Validation and creation helpers shared by create_user.py, sign-up and
reset_password.py.

Callers must provide an initialized Flask application context (bcrypt is
bound to the app). Errors returned here are fixed, safe strings: they never
contain the submitted password or database error details.
"""
import re

import sqlalchemy as sa

from shared.models import User, db

USERNAME_RE = re.compile(r'^[A-Za-z0-9_.-]{3,32}$')

# bcrypt silently ignores bytes after the 72nd byte, so longer passwords are
# rejected instead of being truncated to a different secret.
MIN_PASSWORD_BYTES = 10
MAX_PASSWORD_BYTES = 72

ERR_USERNAME_FORMAT = 'Username must be 3-32 characters: letters, digits, _, . or -.'
ERR_USERNAME_TAKEN = 'That username is already in use.'
ERR_PASSWORD_TOO_SHORT = 'Password too short. Use at least 10 characters.'
ERR_PASSWORD_TOO_LONG = 'Password too long. Use at most 72 characters.'
ERR_PASSWORD_USERNAME = 'Password must not equal the username.'
ERR_PASSWORD_CONTAINS_USERNAME = 'Password must not contain the username.'
ERR_PASSWORD_COMMON = 'Choose a less common password.'
ERR_PASSWORD_MISMATCH = 'Passwords do not match.'
ERR_CREATE_FAILED = 'Could not create user.'
ERR_USER_NOT_FOUND = 'That user does not exist.'

# Patch 16 DG-C03: a small built-in deny-list, compared lower-case. This is
# deliberately not a complete breached-password corpus; it catches the most
# obvious guesses without adding a dependency or a network call.
COMMON_PASSWORDS = frozenset({
    '123456', '1234567', '12345678', '123456789', '1234567890',
    '123456789a', '123456abc', '12345abc', '1234qwer', '123qwe123',
    '1q2w3e4r', '1q2w3e4r5t', '1qa2ws3ed', 'abc123', 'abc12345',
    'abc123456', 'abcd1234', 'admin', 'admin123', 'admin1234',
    'adminadmin', 'administrator', 'administrator1', 'adminpass',
    'asdf1234', 'asdfgh', 'asdfghjkl', 'baseball', 'batman123',
    'changeme', 'correcthorse', 'dragon123', 'football', 'iloveyou',
    'letmein', 'letmein123', 'master', 'monkey', 'mypassword',
    'pass1234', 'pass12345', 'password', 'password1', 'password12',
    'password123', 'password1234', 'password12345', 'passwordabc',
    'passw0rd', 'passw0rd123', 'princess', 'qwerty', 'qwerty123',
    'qwerty1234', 'qwerty12345', 'qwertyuiop', 'qwertyuiop123',
    'root1234', 'secret', 'secret123', 'shadow', 'soccer', 'starwars',
    'sunshine', 'superman', 'temp1234', 'test1234', 'testpassword',
    'trustno1', 'user1234', 'welcome', 'welcome1', 'welcome123',
    'winter2024', 'winter2025', 'winter2026', 'zaq12wsx',
    '000000', '00000000', '111111', '11111111', '654321',
    '6543210', '888888', '88888888', '666666', 'abcabc',
    'abcdef', 'abcdefg', 'abcd12345', 'a1234567', 'qazwsx',
    'qazwsx123', 'password!', 'password@', 'password#',
    'admin123!', 'letmein1', 'welcome1!', 'sunshine1', 'iloveyou1',
    'monkey123', 'dragon1234', 'football1', 'baseball1',
})

# DG-C03 detection only. This literal is never logged or returned to a user.
DEFAULT_ADMIN_USERNAME = 'admin'
DEFAULT_ADMIN_PASSWORD = 'admin123'


def validate_username(username):
    """Returns None when valid, otherwise a fixed safe error message."""
    if not isinstance(username, str) or not USERNAME_RE.fullmatch(username):
        return ERR_USERNAME_FORMAT
    return None


def validate_password(password, username):
    """Returns None when valid, otherwise a fixed safe error message."""
    if not isinstance(password, str):
        return ERR_PASSWORD_TOO_SHORT
    try:
        password_bytes = len(password.encode('utf-8'))
    except UnicodeEncodeError:
        return ERR_PASSWORD_TOO_SHORT
    if password_bytes < MIN_PASSWORD_BYTES:
        return ERR_PASSWORD_TOO_SHORT
    if password_bytes > MAX_PASSWORD_BYTES:
        return ERR_PASSWORD_TOO_LONG
    lowered = password.lower()
    name = username.lower() if isinstance(username, str) else ''
    if lowered == name:
        return ERR_PASSWORD_USERNAME
    if len(name) >= 4 and name in lowered:
        return ERR_PASSWORD_CONTAINS_USERNAME
    if lowered in COMMON_PASSWORDS:
        return ERR_PASSWORD_COMMON
    return None


def create_user(username, password, is_admin=False):
    """Returns (user, error). On failure user is None and error is safe."""
    error = validate_username(username)
    if error:
        return None, error
    error = validate_password(password, username)
    if error:
        return None, error

    existing = User.query.filter(
        sa.func.lower(User.username) == username.lower()).first()
    if existing is not None:
        return None, ERR_USERNAME_TAKEN

    user = User(username=username, is_admin=bool(is_admin))
    user.set_password(password)
    try:
        db.session.add(user)
        db.session.commit()
    except Exception:
        db.session.rollback()
        return None, ERR_CREATE_FAILED
    return user, None


def find_by_username(username):
    """Case-insensitive lookup used by account recovery."""
    if not isinstance(username, str):
        return None
    return User.query.filter(
        sa.func.lower(User.username) == username.lower()).first()


def is_default_admin(user):
    """True only for username 'admin' whose password still verifies as the
    old shipped default. Any bcrypt/DB error fails closed (False)."""
    if user is None:
        return False
    if not isinstance(user.username, str) or (
            user.username.lower() != DEFAULT_ADMIN_USERNAME):
        return False
    try:
        from shared import throttling
        return bool(throttling.compare_password(
            user.password_hash, DEFAULT_ADMIN_PASSWORD))
    except Exception:
        return False


def detect_default_admin():
    """Start-up DG-C03 check. Never raises: a missing table, malformed hash
    or database error simply means no default-account block is installed."""
    try:
        if not sa.inspect(db.engine).has_table('users'):
            return False
        candidate = User.query.filter(
            sa.func.lower(User.username) == DEFAULT_ADMIN_USERNAME).first()
        return is_default_admin(candidate)
    except Exception:
        return False
