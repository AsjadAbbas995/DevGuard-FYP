import logging
import re

from flask import (abort, flash, redirect, render_template, request, session,
                   url_for)
from flask_login import login_user, logout_user, login_required, current_user
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import contains_eager

from dashboard import access
from dashboard.listing import (
    build_page_window, choose, escape_like, parse_int,
)
from shared import accounts, throttling
from shared.finding_queries import canonical_findings
from shared.models import User

logger = logging.getLogger(__name__)

SCAN_STATUSES = frozenset({'running', 'completed', 'partial', 'failed'})
FINDING_TOOLS = frozenset({'semgrep', 'trivy', 'gitleaks', 'bandit', 'osv', 'grype'})
CONFIDENCE_LABELS = frozenset({
    'Confirmed', 'Review Needed', 'Low Confidence',
})
FINDING_SORTS = frozenset({'severity', 'newest', 'confidence', 'file'})
SCAN_SORTS = frozenset({'newest', 'oldest', 'most_findings'})
SEVERITY_BUCKETS = frozenset({'critical', 'high', 'medium', 'low'})
PER_PAGE_CHOICES = frozenset({'25', '50', '100'})
MAX_SEARCH_CHARS = 100
# Patch 21: only these exact values enable the optional duplicate view.
SHOW_DUPLICATES_VALUES = frozenset({'1', 'true', 'yes', 'on'})

_STATUS_OPTIONS = ('running', 'completed', 'partial', 'failed')
_TOOL_OPTIONS = ('semgrep', 'trivy', 'gitleaks', 'bandit', 'osv', 'grype')
_CONFIDENCE_OPTIONS = ('Confirmed', 'Review Needed', 'Low Confidence')
_SORT_OPTIONS = ('severity', 'newest', 'confidence', 'file')

# Fixed messages for the dashboard add/scan routes. No user input, git
# output or exception text is ever interpolated into a flash message.
FLASH_REPO_ADDED = 'Repository added.'
FLASH_REPO_EXISTS = 'This repository is already connected.'
FLASH_WORKER_STOPPED = 'Scan worker is not running. Nothing was queued.'
FLASH_QUEUE_FULL = 'The scan queue is full. Try again later.'
FLASH_SCAN_IN_PROGRESS = 'This commit is already being scanned.'
FLASH_SCAN_QUEUED = 'Scan queued.'
FLASH_UNEXPECTED = 'The request could not be completed. Please try again.'

# Patch 17: fixed group messages never echo a submitted name or username.
FLASH_GROUP_NAME = (
    'Group names must be 3-40 characters and use only letters, digits, '
    'spaces, _, . or -.'
)
FLASH_GROUP_CREATED = 'Group created.'
FLASH_GROUP_RENAMED = 'Group renamed.'
FLASH_GROUP_UPDATED = 'Group membership updated.'
FLASH_GROUP_REMOVED = 'Member removed.'
FLASH_GROUP_LEFT = 'You left the group.'
FLASH_GROUP_DELETED = 'Group deleted.'
FLASH_GROUP_DENIED = 'That change was not allowed.'
FLASH_INVITE_ACCEPTED = 'Invitation accepted.'
FLASH_INVITE_DECLINED = 'Invitation declined.'
FLASH_REPO_GROUPED = 'Repository assigned to group.'
FLASH_REPO_DUPLICATE = 'That repository already exists in this group.'
FLASH_REPO_MOVE_CONFIRM = 'Confirm the repository move before continuing.'
FLASH_REPO_UNGROUPED = 'Repository moved to personal repositories.'
FLASH_SIGNUP_CREATED = 'Account created. Please sign in.'
FLASH_USER_LIMIT = (
    'You already have 5 scans queued or running. Try again shortly.'
)
MAX_PENDING_SCANS = 25


def _export_filename(prefix, scan, extension):
    """Shared naming rule for CSV and PDF downloads. A partial/failed export
    is identifiable from its file name as well as its contents."""
    suffix = '' if scan.status == 'completed' else f"_{scan.status.upper()}"
    base = f"{prefix}_{scan.id}"
    if scan.started_at:
        base += f"_{scan.started_at.strftime('%Y%m%d')}"
    return f"{base}{suffix}.{extension}"


def _load_scanner_runs(scan_id):
    """(runs, error). Creates the scan_scanner_runs table if an old database
    lacks it (idempotent); never raises."""
    from shared.models import db, ScanScannerRun
    from shared.schema import ensure_schema, SchemaUpgradeError, MESSAGES
    log = logging.getLogger(__name__)
    try:
        ensure_schema(db)
    except SchemaUpgradeError as e:
        db.session.rollback()
        log.error(f"[DASHBOARD] scanner results unavailable "
                  f"({e.kind}): {e.__cause__}")
        return [], e.user_message
    except Exception as e:
        db.session.rollback()
        log.error(f"[DASHBOARD] schema check failed: {e}")
        return [], MESSAGES['database_error']
    try:
        runs = ScanScannerRun.query.filter_by(
            scan_id=scan_id).order_by(ScanScannerRun.id).all()
        return runs, None
    except Exception as e:
        db.session.rollback()
        log.error(f"[DASHBOARD] reading scanner results failed: {e}")
        return [], MESSAGES['database_error']


_SCANNER_STATUS_LABELS = {
    'timeout': 'Timed out',
    'not_installed': 'Not installed',
    'skipped': 'Skipped',
    'parse_failed': 'Output could not be read',
    'not_applicable': 'Not applicable',
    'failed': 'Failed',
}


def _repo_arg(raw, repos):
    """Only an id of a currently connected repository is accepted."""
    allowed = {str(repo.id) for repo in repos}
    value = choose(str(raw or ''), allowed, '')
    return value


def _group_arg(raw, groups):
    """Only an id of a group the caller may read is accepted."""
    allowed = {str(group.id) for group in groups}
    return choose(str(raw or ''), allowed, '')


def _optional_id(raw):
    """Parse an id from a form field; malformed values become None."""
    try:
        value = int(str(raw or '').strip())
    except (TypeError, ValueError):
        return None
    return value if value > 0 else None


def _owner_arg(raw, repos):
    """Admin-only owner filter; invalid ids are silently ignored."""
    allowed = {str(repo.owner_id) for repo in repos
               if repo.owner_id is not None}
    return choose(str(raw or ''), allowed, '')


def _owner_choices(repos):
    """Users that own at least one repository in the caller's scope."""
    ids = {repo.owner_id for repo in repos if repo.owner_id is not None}
    if not ids:
        return []
    return [(user.id, user.username) for user in User.query.filter(
        User.id.in_(ids)).order_by(User.username).all()]


def _group_choices(groups):
    """Id/name pairs for a select; names come only from scoped groups."""
    return [(group.id, group.name) for group in groups]


def _actor_label(username, source):
    """Legacy rows (both NULL) are deliberately shown as an em dash."""
    if username:
        return username
    if source == 'webhook':
        return 'Webhook'
    return '—'


def _scan_actors(scan_ids):
    """One query for the 'scanned by' labels of a page of scans."""
    from shared.models import Scan, db

    if not scan_ids:
        return {}
    rows = (db.session.query(Scan.id, User.username, Scan.trigger_source)
            .outerjoin(User, Scan.triggered_by_user_id == User.id)
            .filter(Scan.id.in_(scan_ids)).all())
    return {scan_id: _actor_label(username, source)
            for scan_id, username, source in rows}


def _owner_names_for_repos(repo_ids):
    """One query for admin-only owner labels; never called for non-admins."""
    from shared.models import Repo, db

    ids = set(repo_ids)
    if not ids:
        return {}
    rows = (db.session.query(Repo.id, User.username)
            .outerjoin(User, Repo.owner_id == User.id)
            .filter(Repo.id.in_(ids)).all())
    return {repo_id: username or '—' for repo_id, username in rows}


def _owner_names_for_scans(scan_ids):
    """One query for admin-only owner labels of a page of scans."""
    from shared.models import Repo, Scan, db

    ids = set(scan_ids)
    if not ids:
        return {}
    rows = (db.session.query(Scan.id, User.username)
            .join(Repo, Scan.repo_id == Repo.id)
            .outerjoin(User, Repo.owner_id == User.id)
            .filter(Scan.id.in_(ids)).all())
    return {scan_id: username or '—' for scan_id, username in rows}


def _running_scan_count(user_id):
    """Running scans triggered by a user, in addition to queued jobs."""
    from shared.models import Scan, db

    if user_id is None:
        return 0
    return db.session.query(Scan.id).filter(
        Scan.triggered_by_user_id == user_id,
        Scan.status == 'running').count()


def _pagination_values(raw_page, raw_per_page, default_per_page, total):
    """Validate page size, then clamp the page to the available range."""
    per_page = int(choose(
        str(raw_per_page or ''), PER_PAGE_CHOICES, str(default_per_page)))
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(parse_int(raw_page, 1, 1, 1000000), pages)
    return page, per_page, pages, (page - 1) * per_page


def _show_duplicates_arg(args):
    """Validate the optional duplicate view without reflecting raw input."""
    raw = args.get('show_duplicates', '')
    if isinstance(raw, bool):
        return raw
    return str(raw or '').strip().lower() in SHOW_DUPLICATES_VALUES


def _finding_filter_args(args, repos, groups=(), scan_id=None, admin=False):
    """Reduce every query-string value to a validated, link-safe value."""
    q = str(args.get('q', '') or '')[:MAX_SEARCH_CHARS].strip()
    result = {
        'show_duplicates': _show_duplicates_arg(args),
        'severity': choose(str(args.get('severity', '')),
                           SEVERITY_BUCKETS | {'all'}, 'all'),
        'tool': choose(str(args.get('tool', '')),
                       FINDING_TOOLS | {'all'}, 'all'),
        'confidence': choose(str(args.get('confidence', '')),
                             CONFIDENCE_LABELS | {'all'}, 'all'),
        'scan_status': choose(str(args.get('scan_status', '')),
                              SCAN_STATUSES | {'all'}, 'all'),
        'sort': choose(str(args.get('sort', '')), FINDING_SORTS, 'severity'),
        'q': q,
    }
    repo_id = _repo_arg(args.get('repository'), repos)
    if repo_id:
        result['repository'] = repo_id
    group_id = _group_arg(args.get('group'), groups)
    if group_id:
        result['group'] = group_id
    if admin:
        owner = _owner_arg(args.get('owner'), repos)
        if owner:
            result['owner'] = owner
    raw_scan = str(args.get('scan', '') or '').strip()
    scan_filter = str(parse_int(raw_scan, 0, 1, 1000000)) if raw_scan else '0'
    if scan_filter != '0':
        result['scan'] = scan_filter
    if scan_id is not None:
        # Scan detail owns its scan id; a query-string scan filter is ignored.
        result.pop('scan', None)
        result.pop('repository', None)
        result.pop('group', None)
        result.pop('scan_status', None)
    return result


def _finding_query(args, scan_id=None):
    """Build one SQLAlchemy query; all filters execute in SQL."""
    from shared.models import Finding, Repo, Scan, db

    query = (
        db.session.query(Finding)
        .join(Finding.scan)
        .outerjoin(Scan.repo)
        .options(contains_eager(Finding.scan).contains_eager(Scan.repo))
    )
    if scan_id is not None:
        query = query.filter(Finding.scan_id == scan_id)
    elif args.get('scan'):
        query = query.filter(Finding.scan_id == int(args['scan']))

    severity = args.get('severity', 'all')
    if severity != 'all':
        score = func.coalesce(Finding.normalized_severity, 0.0)
        bounds = {
            'critical': score >= 9.0,
            'high': score >= 7.0,
            'medium': score >= 4.0,
            'low': score < 4.0,
        }
        condition = bounds[severity]
        if severity == 'high':
            condition = condition & (score < 9.0)
        elif severity == 'medium':
            condition = condition & (score < 7.0)
        query = query.filter(condition)

    if args.get('tool', 'all') != 'all':
        query = query.filter(Finding.tool == args['tool'])

    confidence = args.get('confidence', 'all')
    if confidence == 'Low Confidence':
        query = query.filter(or_(
            Finding.confidence_label == confidence,
            Finding.confidence_label.is_(None),
        ))
    elif confidence != 'all':
        query = query.filter(Finding.confidence_label == confidence)

    if args.get('repository'):
        query = query.filter(Repo.id == int(args['repository']))

    if args.get('group'):
        query = query.filter(Repo.group_id == int(args['group']))

    if args.get('owner'):
        query = query.filter(Repo.owner_id == int(args['owner']))

    # Patch 15/21: the single SQL-level scoping point for all finding reads.
    # Duplicate rows are suppressed here (before every other filter) unless
    # the caller supplied the validated audit-view parameter.
    query = access.scope_findings(
        query, include_duplicates=bool(args.get('show_duplicates')))

    scan_status = args.get('scan_status', 'all')
    if scan_status != 'all':
        query = query.filter(Scan.status == scan_status)

    if args.get('q'):
        pattern = '%' + escape_like(args['q']) + '%'
        query = query.filter(or_(
            Finding.message.ilike(pattern, escape='\\'),
            Finding.rule_id.ilike(pattern, escape='\\'),
            Finding.file_path.ilike(pattern, escape='\\'),
        ))
    return query


def _sort_findings(query, sort):
    from shared.models import Finding

    if sort == 'newest':
        return query.order_by(Finding.created_at.desc(), Finding.id.desc())
    if sort == 'confidence':
        rank = case(
            (Finding.confidence_label == 'Confirmed', 3),
            (Finding.confidence_label == 'Review Needed', 2),
            else_=1,
        )
        return query.order_by(rank.desc(),
                              Finding.confidence_score.desc(),
                              Finding.id.desc())
    if sort == 'file':
        return query.order_by(Finding.file_path.asc(), Finding.id.asc())
    return query.order_by(
        func.coalesce(Finding.normalized_severity, 0.0).desc(),
        Finding.id.desc(),
    )


def _finding_listing(args, scan_id=None):
    """Shared read-only listing used by /findings and /scans/<id>."""
    query = _finding_query(args, scan_id=scan_id)
    total = query.order_by(None).count()
    page, per_page, pages, offset = _pagination_values(
        args.get('page'), args.get('per_page'), 50, total)
    rows = _sort_findings(query, args['sort']).limit(per_page).offset(offset).all()
    link_args = {key: value for key, value in args.items()
                 if key not in ('page', 'per_page')}
    link_args['per_page'] = per_page
    return {
        'findings': rows,
        'total': total,
        'page': page,
        'pages': pages,
        'per_page': per_page,
        'start': offset + 1 if total else 0,
        'end': min(offset + per_page, total) if total else 0,
        'window': build_page_window(page, pages),
        'link_args': link_args,
    }


def _also_found_by(findings):
    """Return one 'Also found by ...' label per survivor, using ONE query.

    Only canonical rows from the current page are considered.  Duplicates in
    the same scan point at those rows, so a single grouped query over the
    duplicate links is enough; no per-row lazy loading is performed.
    """
    from shared.models import Finding, db

    survivor_ids = [f.id for f in findings
                    if f.id is not None and f.duplicate_of_id is None]
    if not survivor_ids:
        return {}

    rows = (db.session.query(Finding.duplicate_of_id, Finding.tool)
            .filter(Finding.duplicate_of_id.in_(survivor_ids))
            .group_by(Finding.duplicate_of_id, Finding.tool)
            .all())
    by_survivor = {}
    for survivor_id, tool in rows:
        if survivor_id is not None and tool:
            by_survivor.setdefault(survivor_id, set()).add(tool.upper())
    return {
        survivor_id: 'Also found by ' + ', '.join(sorted(tools))
        for survivor_id, tools in by_survivor.items()
    }


def _scan_filter_args(args, repos, groups=(), admin=False):
    q = str(args.get('q', '') or '').strip()
    # A commit search is a hex prefix only; anything else is ignored.
    if not re.fullmatch(r'[0-9a-fA-F]{1,40}', q):
        q = ''
    result = {
        'status': choose(str(args.get('status', '')),
                         SCAN_STATUSES | {'all'}, 'all'),
        'repository': _repo_arg(args.get('repository'), repos),
        'group': _group_arg(args.get('group'), groups),
        'q': q,
        'sort': choose(str(args.get('sort', '')), SCAN_SORTS, 'newest'),
    }
    if admin:
        owner = _owner_arg(args.get('owner'), repos)
        if owner:
            result['owner'] = owner
    return result


def _scan_summaries(scan_ids):
    """One query each for runs, counts and scores; no per-row lazy loads."""
    from shared.models import (
        Finding, PostureScore, ScanScannerRun, db,
    )

    summaries = {}
    counts = {}
    scores = {}
    if not scan_ids:
        return summaries, counts, scores

    runs = (db.session.query(ScanScannerRun)
            .filter(ScanScannerRun.scan_id.in_(scan_ids))
            .order_by(ScanScannerRun.id).all())
    by_scan = {}
    for run in runs:
        by_scan.setdefault(run.scan_id, []).append(run)
    for scan_id, rows in by_scan.items():
        failed = [row for row in rows
                  if row.status not in ('success', 'not_applicable')]
        if not failed:
            summaries[scan_id] = 'All scanners completed'
            continue
        parts = []
        for row in failed:
            label = _SCANNER_STATUS_LABELS.get(row.status, 'Failed')
            parts.append(f"{row.scanner.capitalize()} {label}; no score")
        summaries[scan_id] = '; '.join(parts)

    for scan_id, count in (canonical_findings(db.session.query(
            Finding.scan_id, func.count(Finding.id))
            .filter(Finding.scan_id.in_(scan_ids)))
            .group_by(Finding.scan_id).all()):
        counts[scan_id] = count

    for scan_id, score in (db.session.query(
            PostureScore.scan_id, PostureScore.score)
            .filter(PostureScore.scan_id.in_(scan_ids))
            .order_by(PostureScore.id).all()):
        scores.setdefault(scan_id, score)
    return summaries, counts, scores


def _severity_bucket_counts(scan_id):
    from shared.models import Finding, db

    score = func.coalesce(Finding.normalized_severity, 0.0)
    row = canonical_findings(db.session.query(
        func.sum(case((score >= 9.0, 1), else_=0)),
        func.sum(case((score >= 7.0,
                       case((score < 9.0, 1), else_=0)), else_=0)),
        func.sum(case((score >= 4.0,
                       case((score < 7.0, 1), else_=0)), else_=0)),
        func.sum(case((score < 4.0, 1), else_=0)),
    ).filter(Finding.scan_id == scan_id)).one()
    return tuple(int(value or 0) for value in row)


def register_routes(app, login_manager):

    @login_manager.user_loader
    def load_user(user_id):
        return User.query.get(int(user_id))

    @app.context_processor
    def inject_pending_invitation_count():
        """Nav badge count comes from the access layer, never a route query."""
        return {'pending_invitation_count': access.pending_invitation_count}

    # Public-layout links must disappear as soon as sign-up is disabled.
    @app.context_processor
    def inject_public_account_flags():
        return {'signup_enabled': throttling.signup_enabled()}

    # ── ROOT ──
    @app.route('/')
    def index():
        if current_user.is_authenticated:
            return redirect(url_for('dashboard'))
        return redirect(url_for('login'))

    # ── SIGN-UP (public, always non-admin) ──
    @app.route('/signup', methods=['GET', 'POST'])
    def signup():
        if current_user.is_authenticated:
            return redirect(url_for('dashboard'))
        if not throttling.signup_enabled():
            abort(404)

        errors = []
        if request.method == 'POST':
            ip = throttling.request_ip()
            if throttling.is_signup_rate_limited(ip):
                return render_template(
                    'rate_limit.html', message=throttling.SIGNUP_RATE_MESSAGE,
                ), 429

            # Count every CSRF-valid POST before validation: failures count
            # toward the five-attempt cap just as successes do.
            submitted_username = request.form.get('username', '')
            throttling.record_signup_attempt(ip, submitted_username)
            username = submitted_username.strip()
            password = request.form.get('password', '')
            confirmation = request.form.get('confirm_password', '')

            # Patch 16a: reject huge request bodies before any bcrypt work.
            if (throttling.is_form_password_too_large(password)
                    or throttling.is_form_password_too_large(confirmation)):
                error = accounts.ERR_PASSWORD_TOO_LONG
            else:
                error = accounts.validate_username(username)
                if not error and password != confirmation:
                    error = accounts.ERR_PASSWORD_MISMATCH
                if not error:
                    error = accounts.validate_password(password, username)
                if not error:
                    # Only the validated fields above are read. is_admin and
                    # all other request fields are deliberately ignored.
                    user, error = accounts.create_user(
                        username, password, is_admin=False)

            if error:
                errors.append(error)
            else:
                flash(FLASH_SIGNUP_CREATED, 'success')
                return redirect(url_for('login'))

        return render_template('signup.html', errors=errors)

    # ── LOGIN ──
    @app.route('/login', methods=['GET', 'POST'])
    def login():
        if current_user.is_authenticated:
            return redirect(url_for('dashboard'))

        if request.method == 'POST':
            from dashboard.csrf import rotate_csrf_token

            username = request.form.get('username', '').strip()
            password = request.form.get('password', '')
            key = throttling.username_key(username)
            ip = throttling.request_ip()
            throttling.prune_old_attempts()

            # Patch 16a: a huge form body is rejected before any bcrypt call.
            oversized_password = throttling.is_form_password_too_large(
                password)
            username_locked = throttling.is_username_locked(key)
            ip_locked = throttling.is_ip_locked(ip)
            if username_locked or ip_locked:
                # No stored password is checked on a locked request, but one
                # bcrypt comparison still runs so the response time matches a
                # normal wrong password. No lock hint is shown to the client.
                # An oversized form is already rejected before bcrypt.
                if not oversized_password:
                    throttling.dummy_compare(password)
                reason = ('username' if username_locked else 'ip')
                logger.warning(
                    '[THROTTLE] Refused login: %s limit reached.', reason)
                flash(throttling.GENERIC_LOGIN_MESSAGE, 'error')
                return render_template('login.html')

            if oversized_password:
                # Same generic failure as any wrong password, including the
                # throttle row; the value is never hashed, logged or echoed.
                throttling.record_failure(key, ip)
                flash(throttling.GENERIC_LOGIN_MESSAGE, 'error')
                return render_template('login.html')

            user = User.query.filter_by(username=username).first()
            if user is None:
                # Unknown names cost the same bcrypt comparison as real ones.
                matched = throttling.dummy_compare(password)
            else:
                matched = throttling.compare_password(user.password_hash,
                                                      password)

            default_credentials = bool(
                matched and user is not None
                and app.config.get('DEFAULT_ADMIN_PRESENT')
                and accounts.is_default_admin(user))
            if default_credentials:
                logger.warning(
                    '[SECURITY] Refused login for an account using known '
                    'default credentials.')
                matched = False

            if user is not None and matched:
                throttling.clear_username_failures(key)
                # Discard anything in the pre-login session before attaching
                # the authenticated identity, then rotate the CSRF token.
                session.clear()
                login_user(user)
                rotate_csrf_token()
                flash(f'Welcome back, {user.username}!', 'success')
                return redirect(url_for('dashboard'))

            throttling.record_failure(key, ip)
            flash(throttling.GENERIC_LOGIN_MESSAGE, 'error')

        return render_template('login.html')

    # ── LOGOUT ──
    @app.route('/logout', methods=['POST'])
    @login_required
    def logout():
        from dashboard.csrf import clear_csrf_token
        logout_user()
        clear_csrf_token()
        flash('You have been logged out.', 'info')
        return redirect(url_for('login'))

    # ── GROUPS (Patch 17) ──
    # Every decision below is delegated to dashboard.access; these handlers
    # only parse form fields, flash fixed messages and redirect.
    def _group_member_counts(group_ids):
        """One grouped SELECT of accepted members for the visible groups."""
        from shared.models import GroupMember, db

        if not group_ids:
            return {}
        rows = db.session.execute(
            select(GroupMember.group_id, func.count(GroupMember.id))
            .where(GroupMember.group_id.in_(group_ids))
            .group_by(GroupMember.group_id)
        ).all()
        return {group_id: count for group_id, count in rows}

    def _group_repo_counts(group_ids):
        """One grouped SELECT of repositories for the visible groups."""
        from shared.models import Repo, db

        if not group_ids:
            return {}
        rows = db.session.execute(
            select(Repo.group_id, func.count(Repo.id))
            .where(Repo.group_id.in_(group_ids))
            .group_by(Repo.group_id)
        ).all()
        return {group_id: count for group_id, count in rows}

    @app.route('/groups')
    @login_required
    def groups():
        visible = access.groups_for_user()
        group_ids = [group.id for group in visible]
        member_counts = _group_member_counts(group_ids)
        repo_counts = _group_repo_counts(group_ids)
        return render_template(
            'groups.html',
            groups=visible,
            role_map=access.group_role_map(),
            member_counts=member_counts,
            repo_counts=repo_counts,
        )

    @app.route('/groups/create', methods=['POST'])
    @login_required
    def create_group():
        group = access.create_group(request.form.get('name', ''))
        if group is None:
            flash(FLASH_GROUP_NAME, 'error')
            return redirect(url_for('groups'))
        flash(FLASH_GROUP_CREATED, 'success')
        return redirect(url_for('group_detail', group_id=group.id))

    @app.route('/groups/<int:group_id>')
    @login_required
    def group_detail(group_id):
        group = access.group_or_404(group_id)
        level = access.group_access_level(group)
        is_owner = access.is_group_owner(group)
        return render_template(
            'group_detail.html',
            group=group,
            level=level,
            can_manage=access.has_level(level, access.MANAGE),
            is_owner=is_owner,
            members=access.group_members(group),
            invitations=access.pending_invitations_for_group(group),
            repos=access.group_repos(group),
            role_choices=(
                (access.READ, 'read'), (access.WRITE, 'write'),
                (access.MANAGE, 'manager'),
            ),
            can_assign_manager=is_owner,
        )

    @app.route('/groups/<int:group_id>/rename', methods=['POST'])
    @login_required
    def rename_group(group_id):
        if access.rename_group(group_id, request.form.get('name', '')):
            flash(FLASH_GROUP_RENAMED, 'success')
        else:
            flash(FLASH_GROUP_NAME, 'error')
        return redirect(url_for('group_detail', group_id=group_id))

    @app.route('/groups/<int:group_id>/invite', methods=['POST'])
    @login_required
    def invite_member(group_id):
        access.invite_user(
            group_id,
            request.form.get('username', ''),
            request.form.get('role', access.READ),
        )
        # The outcome is deliberately constant: it never reveals whether the
        # username exists, is already a member, or hit a rate limit.
        flash(access.FIXED_INVITE_RESULT, 'info')
        return redirect(url_for('group_detail', group_id=group_id))

    @app.route('/groups/<int:group_id>/invitations/<int:invitation_id>/cancel',
               methods=['POST'])
    @login_required
    def cancel_invitation(group_id, invitation_id):
        if access.cancel_group_invitation(group_id, invitation_id):
            flash(FLASH_GROUP_UPDATED, 'success')
        else:
            flash(FLASH_GROUP_DENIED, 'error')
        return redirect(url_for('group_detail', group_id=group_id))

    @app.route('/groups/<int:group_id>/members/<int:user_id>/role',
               methods=['POST'])
    @login_required
    def change_member_role(group_id, user_id):
        if access.change_member_role(
                group_id, user_id, request.form.get('role', '')):
            flash(FLASH_GROUP_UPDATED, 'success')
        else:
            flash(FLASH_GROUP_DENIED, 'error')
        return redirect(url_for('group_detail', group_id=group_id))

    @app.route('/groups/<int:group_id>/members/<int:user_id>/remove',
               methods=['POST'])
    @login_required
    def remove_member(group_id, user_id):
        if access.remove_member(group_id, user_id):
            flash(FLASH_GROUP_REMOVED, 'success')
        else:
            flash(FLASH_GROUP_DENIED, 'error')
        return redirect(url_for('group_detail', group_id=group_id))

    @app.route('/groups/<int:group_id>/leave', methods=['POST'])
    @login_required
    def leave_group(group_id):
        if access.leave_group(group_id):
            flash(FLASH_GROUP_LEFT, 'success')
        else:
            flash(FLASH_GROUP_DENIED, 'error')
        return redirect(url_for('groups'))

    @app.route('/groups/<int:group_id>/delete', methods=['POST'])
    @login_required
    def delete_group(group_id):
        result = access.delete_group(group_id, request.form.get('confirm'))
        if result is True:
            flash(FLASH_GROUP_DELETED, 'success')
            return redirect(url_for('groups'))
        if result is access.REPO_ASSIGN_DUPLICATE:
            flash(FLASH_REPO_DUPLICATE, 'error')
        else:
            flash(FLASH_GROUP_DENIED, 'error')
        return redirect(url_for('group_detail', group_id=group_id))

    @app.route('/invitations')
    @login_required
    def invitations():
        return render_template(
            'invitations.html', invitations=access.list_invitations())

    @app.route('/invitations/<int:invitation_id>/accept', methods=['POST'])
    @login_required
    def accept_invitation(invitation_id):
        invitation = access.invitation_or_404(
            invitation_id, action='respond')
        if access.respond_invitation(invitation, True):
            flash(FLASH_INVITE_ACCEPTED, 'success')
        return redirect(url_for('invitations'))

    @app.route('/invitations/<int:invitation_id>/decline', methods=['POST'])
    @login_required
    def decline_invitation(invitation_id):
        invitation = access.invitation_or_404(
            invitation_id, action='respond')
        if access.respond_invitation(invitation, False):
            flash(FLASH_INVITE_DECLINED, 'info')
        return redirect(url_for('invitations'))

# ── MAIN DASHBOARD ──
    @app.route('/dashboard')
    @login_required
    def dashboard():
        from shared.models import Finding, Scan, PostureScore, Repo
        from pipeline.posture_score import get_score_label

        # DG-C01 F3: two different things, never mixed up:
        #  * latest_attempt: the most recent scan of any status
        #  * latest_scan:    the most recent COMPLETED scan; only its
        #    findings and posture score are shown as the current posture
        latest_attempt = access.scope_scans(
            Scan.query.order_by(Scan.started_at.desc(), Scan.id.desc())
        ).first()
        latest_scan = access.scope_scans(
            Scan.query.filter_by(status='completed')
        ).order_by(Scan.started_at.desc(), Scan.id.desc()).first()
        attempt_is_stale_view = bool(
            latest_attempt and (
                latest_scan is None or latest_attempt.id != latest_scan.id
            )
        )

        # Get findings from latest scan only
        if latest_scan:
            latest_findings = access.scope_findings(
                Finding.query.filter_by(scan_id=latest_scan.id)
            ).filter(
                Finding.confidence_label != 'Low Confidence'
            ).all()
        else:
            latest_findings = []

        # DG-H06: keep the existing exclusion for the counts, but make the
        # excluded rows visible. Count only Low Confidence findings of THIS
        # latest completed scan so the dashboard can say how many are hidden.
        excluded_low_count = (
            access.scope_findings(Finding.query.filter_by(
                scan_id=latest_scan.id,
                confidence_label='Low Confidence'
            )).count()
            if latest_scan else 0
        )

        # Read-only shortlist for the dashboard "Needs attention" card.
        # Same exclusion rule as the counted findings, highest severity and
        # confidence first, with a stable tie-breaker.
        attention_findings = (
            access.scope_findings(
                Finding.query.filter_by(scan_id=latest_scan.id))
            .filter(Finding.confidence_label != 'Low Confidence')
            .order_by(
                Finding.normalized_severity.desc(),
                Finding.confidence_score.desc(),
                Finding.id.asc()
            )
            .limit(5)
            .all()
            if latest_scan else []
        )

        # Count by severity from latest scan. A NULL score is the lowest
        # bucket; it never raises while rendering an older or partial result.
        critical_count = sum(
            1 for f in latest_findings
            if (f.normalized_severity or 0.0) >= 9.0
        )
        high_count = sum(
            1 for f in latest_findings
            if 7.0 <= (f.normalized_severity or 0.0) < 9.0
        )
        medium_count = sum(
            1 for f in latest_findings
            if 4.0 <= (f.normalized_severity or 0.0) < 7.0
        )
        low_count = sum(
            1 for f in latest_findings
            if (f.normalized_severity or 0.0) < 4.0
        )

        # Total completed scans
        total_scans = access.scope_scans(
            Scan.query.filter_by(status='completed')
        ).count()

        # Posture score of the latest COMPLETED scan only
        latest_posture = (
            access.scope_posture(
                PostureScore.query.filter_by(scan_id=latest_scan.id)
            ).first()
            if latest_scan else None
        )

        current_score = latest_posture.score \
            if latest_posture else None
        # Patch 27: the headline score card names (and links to) the repo
        # that owns the score. It is the same scoped latest completed scan.
        score_repo = latest_posture.repo if latest_posture else None

        score_label, score_class = get_score_label(
            current_score
        ) if current_score is not None else (
            'No scans yet', 'score-neutral'
        )

        # Previous score for trend arrow
        if latest_posture and latest_posture.previous_score is not None:
            score_change = round(
                current_score - latest_posture.previous_score, 1
            )
        else:
            score_change = None

        # Recent 5 scans for dashboard table
        recent_scans = access.scope_scans(
            Scan.query.order_by(Scan.started_at.desc())
        ).limit(5).all()

        # Batched labels for the recent-scans table. Owner usernames are
        # admin-only; non-admins get an empty map and cannot render them.
        admin_view = access.is_admin()
        recent_ids = [scan.id for scan in recent_scans]
        recent_summaries, recent_counts, _recent_scores = _scan_summaries(
            recent_ids)
        recent_actors = _scan_actors(recent_ids)
        recent_owners = (_owner_names_for_scans(recent_ids)
                         if admin_view else {})

        # Confirmed vs total for latest scan
        confirmed_count = sum(
            1 for f in latest_findings
            if f.confidence_label == 'Confirmed'
        )
        review_count = sum(
            1 for f in latest_findings
            if f.confidence_label == 'Review Needed'
        )

        return render_template(
            'dashboard.html',
            current_score  = current_score,
            score_repo     = score_repo,
            score_label    = score_label,
            score_class    = score_class,
            score_change   = score_change,
            critical_count = critical_count,
            high_count     = high_count,
            medium_count   = medium_count,
            low_count      = low_count,
            total_scans    = total_scans,
            recent_scans   = recent_scans,
            recent_summaries = recent_summaries,
            recent_counts  = recent_counts,
            recent_actors  = recent_actors,
            recent_owners  = recent_owners,
            confirmed_count = confirmed_count,
            review_count   = review_count,
            excluded_low_count = excluded_low_count,
            attention_findings = attention_findings,
            latest_scan    = latest_scan,
            latest_attempt = latest_attempt,
            attempt_is_stale_view = attempt_is_stale_view,
            admin_view     = admin_view,
        )

    # ── SCANS ──
    @app.route('/scans')
    @login_required
    def scans():
        from shared.models import Finding, Repo, Scan, db

        admin_view = access.is_admin()
        repos = access.scope_repos(
            Repo.query.order_by(Repo.name)).all()
        groups = access.groups_for_user()
        args = _scan_filter_args(request.args, repos, groups,
                                 admin=admin_view)
        query = access.scope_scans(
            db.session.query(Scan)
            .join(Scan.repo)
            .options(contains_eager(Scan.repo)))
        if args['status'] != 'all':
            query = query.filter(Scan.status == args['status'])
        if args['repository']:
            query = query.filter(Repo.id == int(args['repository']))
        if args.get('group'):
            query = query.filter(Repo.group_id == int(args['group']))
        if args.get('owner'):
            query = query.filter(Repo.owner_id == int(args['owner']))
        if args['q']:
            query = query.filter(Scan.commit_hash.ilike(args['q'] + '%'))

        total = query.order_by(None).count()
        page, per_page, pages, offset = _pagination_values(
            request.args.get('page'), request.args.get('per_page'), 25, total)
        if args['sort'] == 'oldest':
            query = query.order_by(Scan.started_at.asc(), Scan.id.asc())
        elif args['sort'] == 'most_findings':
            # Filter inside the join, not with a WHERE clause: scans with no
            # canonical findings must still appear (with count 0).
            query = query.outerjoin(
                Scan.findings.and_(Finding.duplicate_of_id.is_(None))
            ).group_by(Scan.id).order_by(
                func.count(Finding.id).desc(), Scan.id.desc())
        else:
            query = query.order_by(Scan.started_at.desc(), Scan.id.desc())
        rows = query.limit(per_page).offset(offset).all()

        scan_ids = [row.id for row in rows]
        summaries, counts, scores = _scan_summaries(scan_ids)
        actors = _scan_actors(scan_ids)
        owners = (_owner_names_for_scans(scan_ids) if admin_view else {})
        link_args = {key: value for key, value in args.items()
                     if key != 'page'}
        link_args['per_page'] = per_page
        return render_template(
            'scans.html',
            scans=rows,
            summaries=summaries,
            finding_counts=counts,
            scores=scores,
            actors=actors,
            owners=owners,
            repos=repos,
            groups=groups,
            admin_view=admin_view,
            owner_choices=_owner_choices(repos),
            group_choices=_group_choices(groups),
            status_options=_STATUS_OPTIONS,
            args=args,
            page=page,
            pages=pages,
            per_page=per_page,
            total=total,
            start=offset + 1 if total else 0,
            end=min(offset + per_page, total) if total else 0,
            window=build_page_window(page, pages),
            link_args=link_args,
            has_filters=any(args[key] != value for key, value in (
                ('status', 'all'), ('repository', ''), ('group', ''),
                ('q', ''), ('sort', 'newest')))
            or args.get('owner', '') != '',
        )

    # ── FINDINGS ──
    @app.route('/findings')
    @login_required
    def findings():
        from shared.models import Repo, Scan

        # Findings of partial scans stay visible (they are real findings);
        # each row carries its originating scan and that scan's status.
        admin_view = access.is_admin()
        repos = access.scope_repos(
            Repo.query.order_by(Repo.name)).all()
        groups = access.groups_for_user()
        args = _finding_filter_args(request.args, repos, groups,
                                    admin=admin_view)
        args['page'] = request.args.get('page')
        args['per_page'] = request.args.get('per_page')
        listing = _finding_listing(args)
        non_completed = access.scope_scans(
            Scan.query.filter(Scan.status != 'completed')).count()
        finding_scan_ids = [f.scan_id for f in listing['findings']]
        actors = _scan_actors(finding_scan_ids)
        owners = (_owner_names_for_scans(finding_scan_ids)
                  if admin_view else {})
        also_found = _also_found_by(listing['findings'])
        return render_template(
            'findings.html',
            findings=listing['findings'],
            also_found=also_found,
            has_non_completed=non_completed > 0,
            actors=actors,
            owners=owners,
            repos=repos,
            groups=groups,
            admin_view=admin_view,
            owner_choices=_owner_choices(repos),
            group_choices=_group_choices(groups),
            args=args,
            page=listing['page'],
            pages=listing['pages'],
            per_page=listing['per_page'],
            total=listing['total'],
            start=listing['start'],
            end=listing['end'],
            window=listing['window'],
            link_args=listing['link_args'],
            has_filters=any(args[key] != value for key, value in (
                ('show_duplicates', False), ('severity', 'all'),
                ('tool', 'all'), ('confidence', 'all'),
                ('scan_status', 'all'), ('sort', 'severity'), ('q', '')))
            or args.get('repository', '') != ''
            or args.get('group', '') != ''
            or args.get('owner', '') != ''
            or args.get('scan', '0') != '0',
        )


# ── REPOSITORIES ──
    @app.route('/repositories')
    @login_required
    def repositories():
        from shared.models import Repo
        admin_view = access.is_admin()
        repos = access.scope_repos(
            Repo.query.order_by(Repo.created_at.desc())).all()
        owners = (_owner_names_for_repos([repo.id for repo in repos])
                  if admin_view else {})
        groups = access.groups_for_user()
        add_groups = access.groups_for_user(min_level=access.WRITE)
        return render_template(
            'repositories.html', repos=repos, owners=owners,
            admin_view=admin_view, groups=groups, add_groups=add_groups,
            group_names=access.group_name_labels(groups),
            repo_levels=access.repo_level_map())

    # ── ADD REPOSITORY / MANUAL SCAN ──

    def _queue_scan(repo_name, repo_url, commit_hash, repo_id=None):
        """Apply the same preconditions and job shape as the webhook."""
        from pipeline.orchestrator import get_repo_config
        from pipeline.queue_manager import (
            MAX_PENDING_PER_USER, add_job, has_pending_job,
            pending_for_user, queue_size,
        )
        from pipeline.worker import worker_is_running
        from shared.models import Scan

        if not worker_is_running():
            flash(FLASH_WORKER_STOPPED, 'error')
            return False
        user_id = current_user.id
        if (pending_for_user(user_id) + _running_scan_count(user_id)
                >= MAX_PENDING_PER_USER):
            flash(FLASH_USER_LIMIT, 'error')
            return False
        if has_pending_job(repo_url, commit_hash, repo_id=repo_id):
            flash(FLASH_SCAN_IN_PROGRESS, 'error')
            return False
        running = None
        if repo_id is not None:
            running = access.scope_scans(
                Scan.query.filter(Scan.repo_id == repo_id,
                                  Scan.commit_hash == commit_hash,
                                  Scan.status == 'running')
            ).first()
        if running is not None:
            flash(FLASH_SCAN_IN_PROGRESS, 'error')
            return False
        if queue_size() >= MAX_PENDING_SCANS:
            flash(FLASH_QUEUE_FULL, 'error')
            return False

        add_job(repo_name, repo_url, commit_hash,
                get_repo_config(repo_name, repo_url, repo_id=repo_id),
                repo_id=repo_id,
                triggered_by_user_id=user_id,
                trigger_source='manual')
        flash(FLASH_SCAN_QUEUED, 'success')
        return True

    @app.route('/repositories/add', methods=['POST'])
    @login_required
    def add_repository():
        from pipeline.remote_ref import (
            RemoteRefError, resolve_default_branch_head,
        )
        from shared.models import Repo, RepoConfig, db
        from shared.validators import normalise_github_repo_url

        clean_url, repo_name, error = normalise_github_repo_url(
            request.form.get('github_url', '')
        )
        if error is not None:
            flash(error, 'error')
            return redirect(url_for('repositories'))

        # Patch 17: a repository added to a group is owned by the group
        # owner. Validation of the target group lives in the access layer.
        group = access.group_for_repo_add(request.form.get('group_id'))
        final_owner_id = group.owner_id if group is not None else current_user.id

        # Patch 15: uniqueness is per owner, so one user's repository never
        # blocks another user from connecting the same public GitHub URL.
        if Repo.query.filter_by(github_url=clean_url,
                                owner_id=final_owner_id).first() is not None:
            flash(FLASH_REPO_EXISTS, 'error')
            return redirect(url_for('repositories'))

        scan_now = request.form.get('scan_now') == 'on'
        commit_hash = None
        try:
            if scan_now:
                try:
                    commit_hash, _branch = resolve_default_branch_head(clean_url)
                except RemoteRefError as ref_error:
                    flash(str(ref_error), 'error')
                    return redirect(url_for('repositories'))

            repo = Repo(name=repo_name, github_url=clean_url,
                        owner_id=final_owner_id,
                        group_id=group.id if group is not None else None)
            db.session.add(repo)
            db.session.flush()
            db.session.add(RepoConfig(
                repo_id=repo.id,
                run_semgrep=True, run_trivy=True, run_gitleaks=True,
                run_bandit=True, run_osv=True, run_grype=True,
                severity_threshold=0.0,
                scanner_options=None,
            ))
            db.session.commit()
            flash(FLASH_REPO_ADDED, 'success')

            if scan_now and _queue_scan(repo_name, clean_url, commit_hash,
                                         repo_id=repo.id):
                return redirect(url_for('scans'))
        except Exception:
            db.session.rollback()
            logger.exception(
                '[REPOSITORIES] Unexpected failure while adding a repository'
            )
            flash(FLASH_UNEXPECTED, 'error')

        return redirect(url_for('repositories'))

    @app.route('/repositories/<int:repo_id>/scan', methods=['POST'])
    @login_required
    def scan_repository(repo_id):
        from pipeline.remote_ref import (
            RemoteRefError, resolve_default_branch_head,
        )
        from shared.models import Repo
        from shared.validators import validate_clone_url

        # Patch 17: owners/managers/manage and group write members may scan.
        # A foreign admin still has only READ and receives 403 here.
        repo = access.repo_or_404(repo_id, required=access.WRITE)

        repo_url = validate_clone_url(repo.github_url)
        if repo_url is None:
            from shared.validators import REPO_URL_ERROR
            flash(REPO_URL_ERROR, 'error')
            return redirect(url_for('repositories'))

        try:
            try:
                commit_hash, _branch = resolve_default_branch_head(repo_url)
            except RemoteRefError as ref_error:
                flash(str(ref_error), 'error')
                return redirect(url_for('repositories'))

            if _queue_scan(repo.name, repo_url, commit_hash,
                           repo_id=repo.id):
                return redirect(url_for('scans'))
        except Exception:
            from shared.models import db
            db.session.rollback()
            logger.exception(
                '[REPOSITORIES] Unexpected failure while queueing a scan'
            )
            flash(FLASH_UNEXPECTED, 'error')

        return redirect(url_for('repositories'))

    # ── REPO CONFIG — VIEW ──
    @app.route('/repositories/<int:repo_id>/config')
    @login_required
    def repo_config(repo_id):
        from shared.models import Repo, RepoConfig
        from shared.models import db
        repo   = access.repo_or_404(repo_id)
        config = RepoConfig.query.filter_by(repo_id=repo_id).first()

        if not config:
            # Create default config if none exists
            from shared.models import db
            config = RepoConfig(
                repo_id      = repo_id,
                run_semgrep  = True,
                run_trivy    = True,
                run_gitleaks = True,
                run_bandit   = True,
                run_osv      = True,
                run_grype    = True,
                severity_threshold = 0.0,
                scanner_options = None,
            )
            db.session.add(config)
            db.session.commit()

        from pipeline.scan_config import normalize_scanner_options
        from pipeline.scanners import registry as scanner_registry
        return render_template(
            'repo_config.html',
            repo   = repo,
            config = config,
            scanners = scanner_registry.list_scanners(),
            saved_options = normalize_scanner_options(config.scanner_options),
            scanner_registry = scanner_registry,
            can_write = access.has_level(access.access_level(repo), access.WRITE),
        )

    # ── REPO CONFIG — SAVE ──
    @app.route('/repositories/<int:repo_id>/config/save',
               methods=['POST'])
    @login_required
    def save_repo_config(repo_id):
        import json

        from shared.models import db, Repo, RepoConfig
        from pipeline.scan_config import serialize_scanner_options
        from pipeline.scanners import registry as scanner_registry

        # Patch 17: group write members may save configuration; a foreign
        # admin still has READ only and receives 403 here.
        repo   = access.repo_or_404(repo_id, required=access.WRITE)
        config = RepoConfig.query.filter_by(repo_id=repo_id).first()

        if not config:
            config = RepoConfig(repo_id=repo_id)
            db.session.add(config)

        # Read form values. Checkboxes return 'on' if checked, nothing if unchecked.
        run_semgrep  = request.form.get('run_semgrep') == 'on'
        run_trivy    = request.form.get('run_trivy') == 'on'
        run_gitleaks = request.form.get('run_gitleaks') == 'on'
        run_bandit   = request.form.get('run_bandit') == 'on'
        run_osv      = request.form.get('run_osv') == 'on'
        run_grype    = request.form.get('run_grype') == 'on'

        # DG-C01/S7: a configuration with no scanner could only produce a
        # meaningless "clean" scan, so it is never saved.
        if not (run_semgrep or run_trivy or run_gitleaks or run_bandit
                or run_osv or run_grype):
            db.session.rollback()
            flash('At least one scanner must be enabled.', 'error')
            return redirect(url_for('repo_config', repo_id=repo_id))

        # S2/S3: only known registry scanner ids and known option ids are accepted.
        known_scanners = {s.id for s in scanner_registry.list_scanners() if s.config_selectable}
        submitted = {}
        seen_pairs = set()
        for key in request.form.keys():
            if not key.startswith('opt__'):
                continue
            parts = key.split('__', 2)
            if len(parts) != 3:
                db.session.rollback()
                flash('Invalid scanner option selection.', 'error')
                return redirect(url_for('repo_config', repo_id=repo_id))
            _prefix, scanner_id, option_id = parts
            if scanner_id not in known_scanners:
                db.session.rollback()
                flash('Invalid scanner option selection.', 'error')
                return redirect(url_for('repo_config', repo_id=repo_id))
            spec = scanner_registry.get_scanner(scanner_id)
            known_option_ids = {o.id for o in spec.options}
            if option_id not in known_option_ids:
                db.session.rollback()
                flash('Invalid scanner option selection.', 'error')
                return redirect(url_for('repo_config', repo_id=repo_id))
            raw_values = request.form.getlist(key)
            if len(raw_values) != 1 or any(v != 'on' for v in raw_values):
                db.session.rollback()
                flash('Invalid scanner option selection.', 'error')
                return redirect(url_for('repo_config', repo_id=repo_id))
            pair = (scanner_id, option_id)
            if pair in seen_pairs:
                db.session.rollback()
                flash('Invalid scanner option selection.', 'error')
                return redirect(url_for('repo_config', repo_id=repo_id))
            seen_pairs.add(pair)
            submitted.setdefault(scanner_id, [])
            if option_id not in submitted[scanner_id]:
                submitted[scanner_id].append(option_id)

        # Validate conflicts and normalize to registry order.
        submitted_normalized = {}
        for scanner_id, option_ids in submitted.items():
            try:
                resolved = scanner_registry.resolve_options(scanner_id, option_ids)
            except ValueError:
                db.session.rollback()
                flash('Invalid scanner option selection.', 'error')
                return redirect(url_for('repo_config', repo_id=repo_id))
            submitted_normalized[scanner_id] = [o.id for o in resolved]

        # S6: disabled tool options are remembered but inactive. Preserve stored
        # options for tools that are disabled in this save; accept submitted
        # options for enabled tools.
        from pipeline.scan_config import normalize_scanner_options
        existing_options = normalize_scanner_options(config.scanner_options)
        merged_options = {}
        run_flags = {
            'semgrep': run_semgrep,
            'trivy': run_trivy,
            'gitleaks': run_gitleaks,
            'bandit': run_bandit,
            'osv': run_osv,
            'grype': run_grype,
        }
        for spec in scanner_registry.list_scanners():
            if not spec.config_selectable:
                continue
            if run_flags.get(spec.id, True):
                if spec.id in submitted_normalized:
                    merged_options[spec.id] = submitted_normalized[spec.id]
            else:
                if spec.id in existing_options:
                    merged_options[spec.id] = existing_options[spec.id]

        config.run_semgrep  = run_semgrep
        config.run_trivy    = run_trivy
        config.run_gitleaks = run_gitleaks
        config.run_bandit   = run_bandit
        config.run_osv      = run_osv
        config.run_grype    = run_grype
        config.scanner_options = serialize_scanner_options(merged_options)

        # Severity threshold — default to 0.0 if invalid
        try:
            threshold = float(request.form.get('severity_threshold', 0.0))
            config.severity_threshold = max(0.0, min(9.0, threshold))
        except (ValueError, TypeError):
            config.severity_threshold = 0.0

        db.session.commit()

        flash(
            f'Configuration saved for {repo.name}',
            'success'
        )
        return redirect(url_for('repo_config', repo_id=repo_id))

    # ── REPOSITORY GROUP ASSIGNMENT ──
    @app.route('/repositories/<int:repo_id>/group', methods=['POST'])
    @login_required
    def set_repo_group(repo_id):
        target = access.set_repo_group(
            repo_id, request.form.get('group_id'),
            confirm=request.form.get('confirm'))
        if target is access.REPO_ASSIGN_DUPLICATE:
            flash(FLASH_REPO_DUPLICATE, 'error')
        elif target is access.REPO_ASSIGN_CONFIRM:
            flash(FLASH_REPO_MOVE_CONFIRM, 'error')
        elif target:
            flash(FLASH_REPO_GROUPED, 'success')
        else:
            flash(FLASH_GROUP_DENIED, 'error')
        return redirect(url_for('repositories'))

    @app.route('/repositories/<int:repo_id>/group/remove', methods=['POST'])
    @login_required
    def remove_repo_group(repo_id):
        result = access.remove_repo_from_group(repo_id)
        if result is True:
            flash(FLASH_REPO_UNGROUPED, 'success')
        elif result is access.REPO_ASSIGN_DUPLICATE:
            flash(FLASH_REPO_DUPLICATE, 'error')
        else:
            flash(FLASH_GROUP_DENIED, 'error')
        return redirect(url_for('repositories'))

    # ── POSTURE SCORE ──
    @app.route('/posture')
    @login_required
    def posture():
        from shared.models import PostureScore, Repo, Scan
        from pipeline.posture_score import get_score_label

        # Patch 27: the dropdown is built from the same SQL-scoped set every
        # other repository view uses. An administrator still sees all repos.
        repos = access.scope_repos(Repo.query.order_by(Repo.name)).all()

        # Existing query-string convention (dashboard/listing.py): malformed
        # filter values are ignored, not turned into a new error status. A
        # well-formed ASCII integer is an explicit selection and must pass the
        # access layer; foreign and missing ids therefore return the same 404.
        # Only [0-9]+ counts: str.isdigit() also accepts characters such as
        # '²' and '①' (int() raises) and '１' (int() accepts it), so Unicode
        # digits are malformed and fall through to the default selection.
        raw_repo = request.args.get('repo')
        raw_repo = str(raw_repo).strip() if raw_repo is not None else ''
        if re.fullmatch(r'[0-9]+', raw_repo):
            repo_id = int(raw_repo)
            if repo_id > 2 ** 63 - 1:
                abort(404)
            selected_repo = access.repo_or_404(repo_id)
        else:
            # No selection (or a malformed one): pick the accessible repo
            # whose latest completed scored scan is the most recent.
            default_score = access.scope_posture(
                PostureScore.query.join(
                    Scan, PostureScore.scan_id == Scan.id
                ).filter(Scan.status == 'completed')
            ).order_by(
                PostureScore.created_at.desc(), PostureScore.id.desc()
            ).first()
            selected_repo = next(
                (repo for repo in repos
                 if default_score is not None
                 and repo.id == default_score.repo_id),
                None,
            )

        # Only scores of COMPLETED scans for the selected repository are ever
        # shown: a partial or failed scan has incomplete coverage (DG-C01).
        all_scores = (
            access.scope_posture(
                PostureScore.query.join(
                    Scan, PostureScore.scan_id == Scan.id
                ).filter(
                    Scan.status == 'completed',
                    PostureScore.repo_id == selected_repo.id,
                )
            ).order_by(
                PostureScore.created_at.asc(), PostureScore.id.asc()
            ).all()
            if selected_repo is not None else []
        )

        # Build chart data
        chart_labels = [
            s.created_at.strftime('%b %d %H:%M')
            for s in all_scores
        ]
        chart_data = [s.score for s in all_scores]

        # Latest score
        latest = all_scores[-1] if all_scores else None
        current_score = latest.score if latest else None
        score_label, score_class = get_score_label(
            current_score
        ) if current_score is not None else ('No completed scan yet', 'score-neutral')

        return render_template(
            'posture.html',
            all_scores    = all_scores,
            chart_labels  = chart_labels,
            chart_data    = chart_data,
            current_score = current_score,
            score_label   = score_label,
            score_class   = score_class,
            repos         = repos,
            selected_repo = selected_repo,
            admin_view    = access.is_admin(),
        )

    # ── REPORTS ──
    @app.route('/reports')
    @login_required
    def reports():
        from shared.models import Scan
        scans = access.scope_scans(
            Scan.query.filter_by(status='completed')
        ).order_by(Scan.started_at.desc()).all()
        return render_template('reports.html', scans=scans,
                               admin_view=access.is_admin())
    
    # ── EXPORT CSV ──
    @app.route('/export/csv/<int:scan_id>')
    @login_required
    def export_csv(scan_id):
        """Download scan findings as a CSV file."""
        from flask import Response
        from shared.models import Scan, Finding
        from dashboard.exports import generate_csv

        scan = access.scan_or_404(scan_id)
        findings = access.scope_findings(
            Finding.query.filter_by(scan_id=scan_id)
        ).order_by(Finding.normalized_severity.desc()).all()

        scanner_runs, runs_error = _load_scanner_runs(scan_id)
        csv_data  = generate_csv(scan, findings, scanner_runs, runs_error)
        filename = _export_filename('devguard_scan', scan, 'csv')

        return Response(
            csv_data.getvalue(),
            mimetype    = 'text/csv',
            headers     = {
                'Content-Disposition':
                    f'attachment; filename="{filename}"'
            }
        )

    # ── EXPORT PDF ──
    @app.route('/export/pdf/<int:scan_id>')
    @login_required
    def export_pdf(scan_id):
        """Download scan report as a PDF file."""
        from flask import Response
        from shared.models import Scan, Finding, PostureScore
        from dashboard.exports import generate_pdf

        scan = access.scan_or_404(scan_id)
        findings = access.scope_findings(
            Finding.query.filter_by(scan_id=scan_id)
        ).order_by(Finding.normalized_severity.desc()).all()

        posture = access.scope_posture(
            PostureScore.query.filter_by(scan_id=scan_id)
        ).first()

        scanner_runs, runs_error = _load_scanner_runs(scan_id)
        pdf_data = generate_pdf(scan, findings, posture,
                                scanner_runs, runs_error)
        filename = _export_filename('devguard_report', scan, 'pdf')

        return Response(
            pdf_data.getvalue(),
            mimetype    = 'application/pdf',
            headers     = {
                'Content-Disposition':
                    f'attachment; filename="{filename}"'
            }
        )

    # ── SCAN DETAIL ──
    @app.route('/scans/<int:scan_id>')
    @login_required
    def scan_detail(scan_id):
        """View detailed findings for a specific scan."""
        from pipeline.posture_score import get_score_label
        from shared.models import PostureScore, Scan

        scan = access.scan_or_404(scan_id)

        # DG-C01 F2: installations created before scanner tracking lack
        # the scan_scanner_runs table. Create it idempotently; if that is
        # impossible, still show the scan and say the results are missing.
        scanner_runs, scanner_runs_error = _load_scanner_runs(scan_id)

        posture = access.scope_posture(
            PostureScore.query.filter_by(scan_id=scan_id)).first()
        # A score is honest only for a scan whose scanners all completed.
        current_score = (posture.score if posture is not None
                         and scan.status == 'completed' else None)
        score_label, score_class = (
            get_score_label(current_score) if current_score is not None
            else ('N/A', 'score-neutral')
        )
        if current_score is not None:
            score_note = 'A score is shown only when every scanner completed.'
        elif scan.status == 'completed':
            score_note = 'No posture score was recorded for this scan.'
        else:
            score_note = (
                'No posture score is shown for a non-completed scan. '
                'This is not a clean result.'
            )

        critical, high, medium, low = _severity_bucket_counts(scan_id)

        args = _finding_filter_args(request.args, [], scan_id=scan_id)
        args['page'] = request.args.get('page')
        args['per_page'] = request.args.get('per_page')
        listing = _finding_listing(args, scan_id=scan_id)
        link_args = dict(listing['link_args'])
        link_args['scan_id'] = scan_id

        duration = None
        if scan.started_at and scan.completed_at:
            duration = (scan.completed_at - scan.started_at).total_seconds()
        actor = _scan_actors([scan.id]).get(scan.id, '—')
        admin_view = access.is_admin()
        owner = (_owner_names_for_scans([scan.id]).get(scan.id, '—')
                 if admin_view else '—')
        also_found = _also_found_by(listing['findings'])

        from pipeline.scanners import registry as scanner_registry
        import json as _json
        scanner_options_labels = {}
        for run in scanner_runs:
            labels = []
            raw = getattr(run, 'options_used', None)
            if raw:
                try:
                    ids = _json.loads(raw)
                except Exception:
                    ids = []
                if isinstance(ids, list):
                    spec = scanner_registry.get_scanner(run.scanner)
                    known = {o.id: o.label for o in (spec.options if spec else ())}
                    for oid in ids:
                        if isinstance(oid, str):
                            labels.append(known.get(oid, oid))
            scanner_options_labels[run.id] = labels

        return render_template(
            'scan_detail.html',
            scan          = scan,
            actor         = actor,
            owner         = owner,
            admin_view    = admin_view,
            scanner_runs  = scanner_runs,
            scanner_runs_error = scanner_runs_error,
            scanner_options_labels = scanner_options_labels,
            findings=listing['findings'],
            also_found=also_found,
            posture=posture,
            current_score=current_score,
            score_label=score_label,
            score_class=score_class,
            score_note=score_note,
            duration=duration,
            critical=critical,
            high=high,
            medium=medium,
            low=low,
            args=args,
            page=listing['page'],
            pages=listing['pages'],
            per_page=listing['per_page'],
            total=listing['total'],
            start=listing['start'],
            end=listing['end'],
            window=listing['window'],
            link_args=link_args,
            has_filters=any(args[key] != value for key, value in (
                ('show_duplicates', False), ('severity', 'all'),
                ('tool', 'all'), ('confidence', 'all'),
                ('sort', 'severity'), ('q', ''))),
        )