import logging
import os
from flask import Flask
from flask_login import LoginManager
from dotenv import load_dotenv
from shared.models import db, bcrypt
from shared.validators import is_safe_github_url
from shared.config import (
    get_server_settings, get_max_request_bytes, validate_required_environment,
    ConfigError
)

# Load values from .env file
load_dotenv()

logger = logging.getLogger(__name__)


def create_app():
    app = Flask(__name__,
                template_folder='templates',
                static_folder='static')

    # Configuration
    app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL')
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    app.config['SECRET_KEY'] = os.getenv('SECRET_KEY')
    app.config['SESSION_COOKIE_HTTPONLY'] = True
    app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
    app.config['SESSION_COOKIE_SECURE'] = (
        os.getenv('SESSION_COOKIE_SECURE', '').strip().lower()
        in ('1', 'true')
    )

    # Connect database and bcrypt to app
    db.init_app(app)
    bcrypt.init_app(app)

    # Set up login manager
    login_manager = LoginManager()
    login_manager.init_app(app)
    login_manager.login_view = 'login'
    login_manager.login_message = 'Please log in to access DevGuard.'
    login_manager.login_message_category = 'info'

    # Template helper: only validated GitHub HTTPS URLs may become links.
    # (Jinja autoescaping does not stop 'javascript:' style URL schemes.)
    app.jinja_env.filters['is_safe_github_url'] = is_safe_github_url

    # Patch 24: every scanner error shown by scan_detail.html is bounded and
    # home-path-free, whatever stored text the database contains.
    from pipeline.scanners.runner_support import display_scanner_error
    app.jinja_env.filters['scanner_error'] = display_scanner_error

    # CSRF token helper plus the app-level check on every write request.
    from dashboard.csrf import register_csrf
    register_csrf(app)

    # Register all routes
    from dashboard.routes import register_routes
    register_routes(app, login_manager)

    # Patch 15/16: bring existing databases up to date at start-up. A failure
    # is logged only; it must never surface as a user-facing error or stop
    # the app from starting (db.create_all() may not have run yet).
    from shared import accounts
    from shared.schema import (
        ensure_findings_schema, ensure_groups_schema,
        ensure_login_attempts_schema, ensure_ownership_schema,
        ensure_repo_config_schema,
    )
    with app.app_context():
        try:
            ensure_ownership_schema(db)
        except Exception:
            logger.exception('[SCHEMA] ownership upgrade deferred at start-up')
        try:
            ensure_login_attempts_schema(db)
        except Exception:
            logger.exception('[SCHEMA] login throttle upgrade deferred at start-up')
        try:
            ensure_groups_schema(db)
        except Exception:
            logger.exception('[SCHEMA] groups upgrade deferred at start-up')
        try:
            ensure_findings_schema(db)
        except Exception:
            logger.exception('[SCHEMA] findings upgrade deferred at start-up')
        try:
            ensure_repo_config_schema(db)
        except Exception:
            logger.exception('[SCHEMA] repo config upgrade deferred at start-up')

        # DG-C03: refuse the old shipped admin credentials. Detection is
        # wrapped so a missing/malformed users table can never break start-up.
        app.config['DEFAULT_ADMIN_PRESENT'] = False
        try:
            if accounts.detect_default_admin():
                app.config['DEFAULT_ADMIN_PRESENT'] = True
                logger.warning(
                    '[SECURITY] Default admin credentials are still present; '
                    'login for that account is refused until reset_password.py '
                    'is used.')
        except Exception:
            logger.exception('[SECURITY] default-admin detection skipped')

    return app


# Dashboard-only entry point:  python -m dashboard.app
# (Running `python dashboard/app.py` directly does not work: Python then
#  cannot find the `shared` package. Use `python run.py` for the full app.)
if __name__ == '__main__':
    # Dashboard only (no webhook, no scan worker): use `python run.py` for
    # the full application. Safe defaults: 127.0.0.1, debug off.
    import sys
    try:
        validate_required_environment()
        host, port, debug = get_server_settings()
        get_max_request_bytes()     # unused here, but an invalid value is an error
    except ConfigError as e:
        print(f"\nConfiguration error: {e}\n")
        sys.exit(1)
    app = create_app()
    # debug is passed explicitly, so it overrides FLASK_DEBUG.
    app.run(debug=debug, host=host, port=port)
