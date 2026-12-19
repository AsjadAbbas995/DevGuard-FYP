import sys
import os
import logging

# Configure logging so you can see exactly what's happening
# in the terminal as jobs come in
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    datefmt='%H:%M:%S'
)

# Tell Python to look for modules from the root folder
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from flask import request

from dashboard.app import create_app
from pipeline.orchestrator import pipeline_bp, webhook_is_configured
from pipeline.worker import start_worker
from shared.config import (
    get_server_settings, get_max_request_bytes, validate_required_environment,
    ConfigError,
)

logger = logging.getLogger('devguard.startup')

# ── Step 1: validate ALL configuration before anything else happens ──
# This runs for every way of loading this file:
#   python run.py          -> clear message and exit code 1
#   WSGI server (run:app)  -> the import fails with a ConfigError, so the
#                             server refuses to load the application
# Nothing below this block (app creation, worker) runs on invalid or unsafe
# settings, and no setting silently falls back to a default.
try:
    validate_required_environment()             # DATABASE_URL, SECRET_KEY
    HOST, PORT, DEBUG = get_server_settings()   # host, port, debug
    get_max_request_bytes()                     # request-size limit
except ConfigError as e:
    if __name__ == '__main__':
        print(f"\nConfiguration error: {e}\n")
        sys.exit(1)
    raise

# A missing WEBHOOK_SECRET is not fatal: the dashboard still starts and the
# webhook rejects every request (HTTP 503) until a secret is configured.
if not webhook_is_configured():
    logger.warning(
        "WEBHOOK_SECRET is not set. The dashboard will start, but /webhook "
        "rejects every request (HTTP 503) until it is configured."
    )

# Under a WSGI server debug is always off. Say so if someone asked for it,
# instead of silently ignoring the setting.
if __name__ != '__main__':
    _flask_debug = os.environ.get('FLASK_DEBUG', '').strip().lower()
    if DEBUG or _flask_debug not in ('', '0', 'false', 'no', 'off'):
        logger.warning(
            "DEVGUARD_DEBUG / FLASK_DEBUG are ignored when run.py is loaded "
            "by a WSGI server: debug mode stays OFF. Debug mode exists only "
            "for `python run.py` on a loopback address."
        )

# ── Step 2: create the application ──
app = create_app()

# FLASK_DEBUG=1 would make create_app() return an app with debug on. Switch
# it off explicitly. `python run.py` sets it again from DEVGUARD_DEBUG
# (loopback only) when it calls app.run(); a WSGI server never turns it on.
app.debug = False

# Register the pipeline blueprint
# This adds the /webhook route to our existing Flask app
app.register_blueprint(pipeline_bp)


# ── Step 3: the scan worker ──
# The worker is a thread inside the process that serves requests. It is
# never started at import time: a Gunicorn master that imports this file
# (--preload) serves no requests, and a thread started there would not exist
# in the forked workers. Instead each serving process starts its own worker
# on its first request. start_worker() is idempotent, so this is cheap and
# can never start a second worker in the same process.
#
# Ordinary requests also replace a worker thread that has died. A request to
# /webhook/status only reports: it may start the very first worker (nothing
# exists to hide) but never replaces a dead one, so a monitor can see the
# failure. A worker that is merely slow is never replaced.
@app.before_request
def _ensure_worker_running():
    try:
        if request.endpoint == 'pipeline.webhook_status':
            start_worker(app, allow_replace=False)
        else:
            start_worker(app)
    except Exception:
        # Keep the dashboard usable, but the webhook refuses pushes (503)
        # while this process has no worker (see pipeline/orchestrator.py).
        logger.exception("[WORKER] Could not start the scan worker")


def main():
    """Start DevGuard with Flask's development server (`python run.py`)."""
    # Configuration was already validated above, so the worker only ever
    # starts after a successful validation.
    start_worker(app)

    print("\n" + "="*50)
    print("  DevGuard Pipeline Starting...")
    print(f"  Dashboard:  http://{HOST}:{PORT}")
    print(f"  Webhook:    http://{HOST}:{PORT}/webhook")
    print(f"  Status:     http://{HOST}:{PORT}/webhook/status")
    if not webhook_is_configured():
        print("  WARNING:    WEBHOOK_SECRET is not set. /webhook will reject")
        print("              every request (HTTP 503) until it is configured.")
    print("="*50 + "\n")

    # debug is passed explicitly, so it overrides FLASK_DEBUG.
    app.run(debug=DEBUG, host=HOST, port=PORT, use_reloader=False)


if __name__ == '__main__':
    main()
