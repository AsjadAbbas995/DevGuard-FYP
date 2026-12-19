import hmac
import hashlib
import logging
import os
import re

from flask import Blueprint, request, jsonify
from sqlalchemy import func
from werkzeug.exceptions import RequestEntityTooLarge
from shared.config import get_max_request_bytes, ConfigError
from shared.models import db, Repo, RepoConfig
from shared.validators import (
    validate_push_payload, validate_clone_url, validate_repo_name,
    parse_github_clone_url,
)
from pipeline.queue_manager import add_job, queue_size

logger = logging.getLogger(__name__)

# Blueprint lets us register these routes separately from the dashboard routes
pipeline_bp = Blueprint('pipeline', __name__)


@pipeline_bp.before_request
def _limit_request_size():
    """
    Cap the request body for every route of this blueprint BEFORE the handler
    reads it, using Flask/Werkzeug's own enforcement: a body whose declared
    Content-Length is over the limit is refused without being read, and a
    body without a declared length is cut off once it passes the limit.
    This happens before authentication, so an unauthenticated sender cannot
    make the server buffer an unbounded body.
    """
    try:
        request.max_content_length = get_max_request_bytes()
    except ConfigError:
        # run.py refuses to start with an invalid value, so this can only
        # happen if the blueprint is used elsewhere or the environment was
        # changed after start-up. Fail closed instead of guessing a limit.
        logger.error("[WEBHOOK] DEVGUARD_MAX_REQUEST_BYTES is invalid. "
                     "Rejecting request.")
        return jsonify({'error': 'Server is misconfigured'}), 503


@pipeline_bp.errorhandler(RequestEntityTooLarge)
def _request_too_large(_error):
    logger.warning("[WEBHOOK] Request rejected: body too large")
    return jsonify({'error': 'Request too large'}), 413


def _load_json_object():
    """
    Parse the request body as JSON. Returns a dict, or None for anything
    else: wrong content type, malformed JSON, non-object JSON, or JSON
    nested so deeply that the parser gives up (RecursionError, which
    get_json(silent=True) does not catch by itself).
    """
    try:
        data = request.get_json(silent=True)
    except RecursionError:
        return None
    return data if isinstance(data, dict) else None


# GitHub sends:  X-Hub-Signature-256: sha256=<64 lowercase hex characters>
_SIGNATURE_RE = re.compile(r'sha256=([0-9a-fA-F]{64})')

# Result codes for check_webhook_signature()
SIG_OK            = 'ok'
SIG_NOT_CONFIGURED = 'not_configured'
SIG_MISSING       = 'missing'
SIG_MALFORMED     = 'malformed'
SIG_INVALID       = 'invalid'


def get_webhook_secret():
    """
    Return the configured webhook secret as bytes, or None if it is
    missing or blank. The secret is never logged or returned to a client.
    """
    secret = os.getenv('WEBHOOK_SECRET', '').strip()
    return secret.encode('utf-8') if secret else None


def webhook_is_configured():
    """True if a non-empty WEBHOOK_SECRET is available."""
    return get_webhook_secret() is not None


def get_blocked_push_secret():
    """
    Secret used to sign reports sent to /webhook/blocked-push, as bytes, or
    None if missing or blank. Deliberately separate from WEBHOOK_SECRET so
    machines that report blocked pushes never hold the GitHub webhook secret.
    """
    secret = os.getenv('BLOCKED_PUSH_SECRET', '').strip()
    return secret.encode('utf-8') if secret else None


def check_webhook_signature(payload_body, signature_header):
    return check_signature(get_webhook_secret(), payload_body, signature_header)


def check_signature(secret, payload_body, signature_header):
    """
    Verify that a webhook request really came from GitHub. FAILS CLOSED.

    - No WEBHOOK_SECRET configured        -> SIG_NOT_CONFIGURED (reject)
    - Missing X-Hub-Signature-256 header  -> SIG_MISSING        (reject)
    - Not exactly 'sha256=<64 hex chars>' -> SIG_MALFORMED      (reject)
    - HMAC-SHA256 over the raw request body does not match
                                          -> SIG_INVALID        (reject)
    - Match                               -> SIG_OK

    The comparison uses hmac.compare_digest (constant time).
    `secret` is bytes, or None when not configured.
    A request carrying the signature header more than once is rejected:
    WSGI servers merge repeated headers into one comma-joined value, which
    no longer matches 'sha256=<64 hex>'.
    """
    if secret is None:
        return SIG_NOT_CONFIGURED

    if not signature_header:
        return SIG_MISSING

    match = _SIGNATURE_RE.fullmatch(signature_header.strip())
    if not match:
        return SIG_MALFORMED

    expected = hmac.new(
        secret,
        msg=payload_body or b'',
        digestmod=hashlib.sha256
    ).hexdigest()

    # Both sides lower-cased hex so a valid upper-case digest also matches.
    if hmac.compare_digest(expected, match.group(1).lower()):
        return SIG_OK
    return SIG_INVALID


def verify_github_signature(payload_body, signature_header):
    """Boolean wrapper kept for backwards compatibility."""
    return check_webhook_signature(payload_body, signature_header) == SIG_OK


def get_repo_config(repo_name, repo_url, repo_id=None):
    """
    Look up this repo's scanner settings from the database.
    If no config exists yet, return default settings (all scanners on).
    repo_id selects the exact owner row when two users monitor the same URL.
    """
    from pipeline.scan_config import build_scan_config

    repo = (Repo.query.get(repo_id) if repo_id is not None
            else Repo.query.filter_by(github_url=repo_url).first())

    if repo and repo.config:
        return build_scan_config(repo.config)

    logger.info(f"[WEBHOOK] No config found for {repo_name}. Using defaults.")
    return build_scan_config(None)


@pipeline_bp.route('/webhook', methods=['POST'])
def webhook():
    """
    This is the main webhook endpoint.
    GitHub sends a POST request here every time code is pushed.

    What happens here:
    1. Verify the request came from GitHub
    2. Parse the payload (repo name, URL, commit hash)
    3. Look up scanner config for this repo
    4. Add job to queue
    5. Immediately return 200 OK to GitHub
    """

    # ── STEP 1: Verify signature (fail closed) ──
    # Request-time rejection: the app and dashboard still start without a
    # secret, but the webhook accepts nothing until one is configured.
    sig_result = check_webhook_signature(
        request.get_data(),
        request.headers.get('X-Hub-Signature-256', '')
    )

    if sig_result == SIG_NOT_CONFIGURED:
        logger.error(
            "[WEBHOOK] WEBHOOK_SECRET is not configured. "
            "Rejecting request (webhook is disabled until it is set)."
        )
        return jsonify({'error': 'Webhook is not configured'}), 503

    if sig_result != SIG_OK:
        logger.warning(f"[WEBHOOK] Request rejected: signature {sig_result}")
        return jsonify({'error': 'Invalid signature'}), 401

    # ── STEP 2: Only handle push events ──
    event_type = request.headers.get('X-GitHub-Event', '')
    if event_type != 'push':
        logger.info("[WEBHOOK] Ignoring non-push event")
        return jsonify({'message': 'Event ignored'}), 200

    # ── STEP 3: Parse and validate the payload ──
    payload = _load_json_object()

    if payload is None:
        logger.warning("[WEBHOOK] Empty or invalid JSON payload")
        return jsonify({'error': 'Invalid payload'}), 400

    # A push that deletes a branch has nothing to scan.
    if payload.get('deleted') is True:
        logger.info("[WEBHOOK] Ignoring branch deletion push")
        return jsonify({'message': 'Branch deletion ignored'}), 200

    clean, error = validate_push_payload(payload)
    if error:
        logger.warning(f"[WEBHOOK] Payload rejected: {error}")
        return jsonify({'error': error}), 400

    # Only validated values are used from here on.
    repo_name   = clean['repo_name']
    repo_url    = clean['repo_url']
    commit_hash = clean['commit_hash']
    branch      = clean['branch']

    logger.info(f"[WEBHOOK] Push received: {repo_name} | branch: {branch!r}")

    # Ignore pushes to branches other than main/master
    if branch not in ['main', 'master']:
        logger.info("[WEBHOOK] Ignoring push to a non-monitored branch")
        return jsonify({'message': 'Branch not monitored'}), 200

    # ── Never accept a job that nothing can process ──
    # Answering 200 and queueing a job when this process has no live scan
    # worker would lose the scan silently. A 503 shows up as a failed
    # delivery in GitHub, where it can be redelivered.
    from pipeline.worker import worker_is_running
    if not worker_is_running():
        logger.error("[WEBHOOK] No scan worker is running in this process. "
                     "Push rejected, nothing queued.")
        return jsonify({'error': 'Scan worker is not running'}), 503

    # ── STEP 4: Resolve every Repo row monitoring this URL ──
    # Patch 15: the same GitHub URL may be owned by several users. A push
    # must produce one independent scan per row so each owner sees it.
    # Unknown URLs register a new row owned by the first administrator
    # (or unowned when no administrator exists yet).
    #
    # Bare-Flask unit tests register this blueprint without a SQLAlchemy
    # app context; in that case there is no database to resolve and a
    # single context-free job is queued, exactly as before.
    from flask import current_app
    import sqlalchemy as sa
    from shared.models import db

    database_ready = False
    if current_app.config.get('SQLALCHEMY_DATABASE_URI'):
        try:
            database_ready = sa.inspect(db.engine).has_table('repos')
        except Exception:
            database_ready = False
    if database_ready:
        from shared.models import User

        rows = Repo.query.filter_by(github_url=repo_url).order_by(Repo.id).all()
        if not rows:
            admin = User.query.filter_by(is_admin=True).order_by(User.id).first()
            repo = Repo(name=repo_name, github_url=repo_url,
                        owner_id=admin.id if admin is not None else None)
            db.session.add(repo)
            db.session.commit()
            db.session.add(RepoConfig(
                repo_id=repo.id,
                run_semgrep=True, run_trivy=True, run_gitleaks=True,
                run_bandit=True,
                severity_threshold=0.0,
            ))
            db.session.commit()
            logger.info(f"[WEBHOOK] New repo registered: {repo_name} "
                        f"(owner_id={repo.owner_id})")
            rows = [repo]
    else:
        rows = [None]

    # ── STEP 5: Queue one job per matching row ──
    for repo in rows:
        repo_id = repo.id if repo is not None else None
        config = get_repo_config(repo_name, repo_url, repo_id=repo_id)
        add_job(
            repo_name   = repo_name,
            repo_url    = repo_url,
            commit_hash = commit_hash,
            config      = config,
            repo_id     = repo_id,
            triggered_by_user_id = None,
            trigger_source       = 'webhook',
        )

    logger.info(f"[WEBHOOK] Job(s) queued successfully. Queue size: {queue_size()}")

    # ── STEP 6: Return 200 immediately ──
    # This is critical — GitHub expects a fast response
    # The actual scanning happens in the background worker
    return jsonify({
        'message':     'Scan job queued successfully',
        'repo':        repo_name,
        'commit':      commit_hash[:7],
        'queue_size':  queue_size()
    }), 200


@pipeline_bp.route('/webhook/status', methods=['GET'])
def webhook_status():
    """
    Health check for the scan worker of the process that answers.

    200  the worker is running (it may still be slow: "stuck_suspected" is
         only a report and changes neither the status code nor the worker).
    503  this process has no running worker ("not_started" or "dead").

    This request never replaces a dead worker (see run.py): a monitor can
    see the failure. The next ordinary request, such as a GitHub push or a
    dashboard page, replaces it, and "worker_restarts" then goes up.
    Nothing here exposes paths, process ids or exception text.
    """
    from pipeline.worker import get_worker_status
    info = get_worker_status()

    if info['state'] == 'running':
        return jsonify({
            'status':          'running',
            'queue_size':      queue_size(),
            'worker_restarts': info['restart_count'],
            'stuck_suspected': info['stuck_suspected'],
        }), 200

    return jsonify({
        'status':          'unavailable',
        'worker':          info['state'],
        'queue_size':      queue_size(),
        'worker_restarts': info['restart_count'],
    }), 503


@pipeline_bp.route('/webhook/blocked-push', methods=['POST'])
def blocked_push():
    """
    Records that a push was blocked by the pre-push hook, so the dashboard
    can show a per-repository count.

    Authentication: the body must be signed exactly like a GitHub webhook
    (header X-DevGuard-Signature: sha256=<HMAC-SHA256 of the raw body>), but
    with its own secret, BLOCKED_PUSH_SECRET. With no secret configured the
    route rejects everything (fail closed).

    Note: a secret shared with developer machines proves a request came from
    something holding the secret; it cannot stop a holder of the secret from
    reporting false counts.

    Body: {"repo_name": "<name>", "repo_url": "https://github.com/o/r.git"}
    The repository must already exist in DevGuard; nothing is created.
    """
    sig_result = check_signature(
        get_blocked_push_secret(),
        request.get_data(),
        request.headers.get('X-DevGuard-Signature', '')
    )

    if sig_result == SIG_NOT_CONFIGURED:
        logger.error(
            "[WEBHOOK] BLOCKED_PUSH_SECRET is not configured. "
            "Rejecting blocked-push report."
        )
        return jsonify({'error': 'Blocked-push reporting is not configured'}), 503

    if sig_result != SIG_OK:
        logger.warning(f"[WEBHOOK] Blocked-push report rejected: signature {sig_result}")
        return jsonify({'error': 'Invalid signature'}), 401

    payload = _load_json_object()
    if payload is None:
        return jsonify({'error': 'Invalid payload'}), 400

    repo_name = validate_repo_name(payload.get('repo_name'))
    if repo_name is None:
        return jsonify({'error': 'Invalid repo_name'}), 400

    repo_url = validate_clone_url(payload.get('repo_url'))
    if repo_url is None:
        return jsonify({'error': 'Invalid repo_url'}), 400

    _, url_repo = parse_github_clone_url(repo_url)
    if url_repo.lower() != repo_name.lower():
        return jsonify({'error': 'repo_name does not match repo_url'}), 400

    repo = Repo.query.filter_by(github_url=repo_url).first()
    if repo is None:
        logger.info("[WEBHOOK] Blocked-push report for an unknown repository ignored")
        return jsonify({'error': 'Unknown repository'}), 404

    # Single atomic UPDATE so concurrent reports are not lost.
    Repo.query.filter_by(id=repo.id).update(
        {Repo.blocked_pushes: func.coalesce(Repo.blocked_pushes, 0) + 1},
        synchronize_session=False
    )
    db.session.commit()
    logger.info(f"[WEBHOOK] Blocked push recorded for repository id {repo.id}")

    return jsonify({
        'message': 'Blocked push recorded',
        'repo':    repo_name
    }), 200
