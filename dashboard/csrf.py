"""Central CSRF protection for every dashboard write request.

The token lives in the signed Flask session, is generated with the
standard library, and is compared in constant time. Webhook endpoints are
authenticated by HMAC signature and are exempt only by exact endpoint name.
"""
import hmac
import secrets

from flask import render_template, request, session
from flask_login import current_user

SESSION_KEY = '_dg_csrf_token'
FORM_FIELD = 'csrf_token'
HEADER_FIELD = 'X-CSRF-Token'
PROTECTED_METHODS = frozenset({'POST', 'PUT', 'PATCH', 'DELETE'})
EXEMPT_ENDPOINTS = frozenset({
    'pipeline.webhook',
    'pipeline.blocked_push',
})


def csrf_token():
    """Return this session's token, creating it on first use."""
    token = session.get(SESSION_KEY)
    if not isinstance(token, str) or not token:
        token = secrets.token_urlsafe(32)
        session[SESSION_KEY] = token
    return token


def rotate_csrf_token():
    """Replace the session token after a successful authentication."""
    token = secrets.token_urlsafe(32)
    session[SESSION_KEY] = token
    return token


def clear_csrf_token():
    """Remove the token when the session is ended by logout."""
    session.pop(SESSION_KEY, None)


def csrf_token_is_valid(token):
    """Constant-time check; False for a missing, wrong or malformed token."""
    expected = session.get(SESSION_KEY)
    return (
        isinstance(token, str) and bool(token)
        and isinstance(expected, str) and bool(expected)
        and hmac.compare_digest(token, expected)
    )


def _submitted_token():
    """Read the token from a form field or the documented header."""
    token = request.form.get(FORM_FIELD)
    if token is None:
        token = request.headers.get(HEADER_FIELD)
    return token


def _csrf_before_request():
    """Default-deny every write request except the two HMAC webhooks."""
    if request.method not in PROTECTED_METHODS:
        return None
    # Unknown/None endpoints are simply not exempt: they never crash here.
    if request.endpoint in EXEMPT_ENDPOINTS:
        return None
    if csrf_token_is_valid(_submitted_token()):
        return None
    # Base-less template: no flash queue, token generation or DB access.
    return render_template(
        'csrf_error.html',
        authenticated=current_user.is_authenticated,
    ), 400


def register_csrf(app):
    """Expose csrf_token() to templates and install the global write check."""
    app.context_processor(lambda: {'csrf_token': csrf_token})
    app.before_request(_csrf_before_request)
