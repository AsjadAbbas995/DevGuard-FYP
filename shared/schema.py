"""
Idempotent, non-destructive schema upgrade for tables/columns added after
the first release (DG-C01: scan_scanner_runs and its raw_finding_count).

The project has no migration framework: init_db.py runs db.create_all(),
which creates missing TABLES only and never adds a column to an existing
table. ensure_schema() therefore:
  * creates scan_scanner_runs if it is missing;
  * adds any missing required column to an existing scan_scanner_runs with
    ALTER TABLE ... ADD COLUMN (nullable, no default, no data rewrite), so
    existing rows are preserved untouched and legacy values are NULL
    (= unknown), never silently 0;
  * is safe to call repeatedly and from several processes/threads at once;
  * raises SchemaUpgradeError (with a safe, user-presentable message and a
    category) if it cannot complete. The underlying error is logged, never
    shown to users.
Supported dialects: SQLite and PostgreSQL (the project's two databases).
Executed here only against SQLite.
"""
import logging
import threading
import weakref

import sqlalchemy as sa

logger = logging.getLogger(__name__)

_lock = threading.Lock()
_ensured = weakref.WeakSet()      # engines verified complete in this process

TABLE = 'scan_scanner_runs'
# column name -> SQL type used for an ADD COLUMN upgrade (always nullable)
REQUIRED_UPGRADE_COLUMNS = {'raw_finding_count': 'INTEGER'}

MESSAGES = {
    'missing_table': ('Scanner results are unavailable: the scan_scanner_runs '
                      'table is missing and could not be created.'),
    'schema_mismatch': ('Scanner results are unavailable: the '
                        'scan_scanner_runs table is missing a required '
                        'column and could not be upgraded.'),
    'database_error': ('Scanner results could not be read because of a '
                       'database error.'),
    'ownership_error': ('Access information could not be prepared because of '
                        'a database error.'),
    'login_attempts_error': ('Login security information could not be '
                             'prepared because of a database error.'),
    'groups_error': ('Groups and invitations could not be prepared because '
                     'of a database error.'),
    'findings_error': ('Findings data could not be prepared because of a '
                       'database error.'),
}


class SchemaUpgradeError(Exception):
    """kind: missing_table | schema_mismatch | database_error.
    str(e) is safe to show; the original error is only in e.__cause__/logs."""

    def __init__(self, kind):
        self.kind = kind
        super().__init__(MESSAGES[kind])

    @property
    def user_message(self):
        return MESSAGES[self.kind]


def _columns(engine):
    return {c['name'] for c in sa.inspect(engine).get_columns(TABLE)}


def _add_column_sql(engine, name, sqltype):
    q = engine.dialect.identifier_preparer.quote
    ine = 'IF NOT EXISTS ' if engine.dialect.name == 'postgresql' else ''
    return f'ALTER TABLE {q(TABLE)} ADD COLUMN {ine}{q(name)} {sqltype}'


def ensure_schema(db):
    """Returns True if it changed the schema, False if nothing was needed.
    Raises SchemaUpgradeError if the schema is incomplete and cannot be
    fixed."""
    from shared.models import ScanScannerRun

    engine = db.engine
    if engine in _ensured:
        return False

    with _lock:
        if engine in _ensured:
            return False
        changed = False
        table = ScanScannerRun.__table__

        # ── 1. table ──
        try:
            exists = sa.inspect(engine).has_table(TABLE)
        except sa.exc.SQLAlchemyError as e:
            logger.error(f"[SCHEMA] cannot inspect database: {e}")
            raise SchemaUpgradeError('database_error') from e
        if not exists:
            try:
                table.create(bind=engine, checkfirst=True)
                changed = True
                logger.info(f"[SCHEMA] Created missing table {TABLE}")
            except sa.exc.SQLAlchemyError as e:
                # another process may have created it first
                try:
                    exists = sa.inspect(engine).has_table(TABLE)
                except sa.exc.SQLAlchemyError:
                    exists = False
                if not exists:
                    logger.error(f"[SCHEMA] Cannot create {TABLE}: {e}")
                    raise SchemaUpgradeError('missing_table') from e

        # ── 2. columns of an existing table ──
        try:
            present = _columns(engine)
        except sa.exc.SQLAlchemyError as e:
            logger.error(f"[SCHEMA] cannot read columns of {TABLE}: {e}")
            raise SchemaUpgradeError('database_error') from e
        for name, sqltype in REQUIRED_UPGRADE_COLUMNS.items():
            if name in present:
                continue
            try:
                with engine.begin() as conn:
                    conn.execute(sa.text(_add_column_sql(engine, name, sqltype)))
                changed = True
                logger.info(f"[SCHEMA] Added column {TABLE}.{name} "
                            f"(existing rows: NULL = unknown)")
            except sa.exc.SQLAlchemyError as e:
                # a concurrent upgrader may have added it
                try:
                    ok = name in _columns(engine)
                except sa.exc.SQLAlchemyError:
                    ok = False
                if not ok:
                    logger.error(f"[SCHEMA] Cannot add {TABLE}.{name}: {e}")
                    raise SchemaUpgradeError('schema_mismatch') from e

        _ensured.add(engine)
        return changed


# ─────────────────────────────────────────────────────────────────────
# Patch 15: per-user ownership columns, backfill and unique index.
# Same idempotent, dialect-aware, non-destructive pattern as ensure_schema().
# ALTER TABLE on an existing database intentionally omits FK constraints
# (SQLite cannot add them without a table rebuild, and a failed FK would
# leave the upgrade half-applied). Fresh databases get the FKs from the
# models via db.create_all(). Existing rows are never deleted or rewritten
# except for filling the new ownership columns where documented below.
# ─────────────────────────────────────────────────────────────────────
_ownership_lock = threading.Lock()
_ownership_ensured = weakref.WeakSet()

OWNERSHIP_COLUMNS = {
    'users': {'is_admin': 'BOOLEAN'},
    # Patch 17 adds group_id to the same additive ownership upgrade so older
    # Patch 15/16 databases still match the current Repo model after this
    # helper alone (ensure_groups_schema then only creates group tables).
    'repos': {'owner_id': 'INTEGER', 'group_id': 'INTEGER'},
    'scans': {
        'triggered_by_user_id': 'INTEGER',
        'trigger_source': 'VARCHAR(20)',
    },
}
UNIQUE_INDEX_SQL = (
    'CREATE UNIQUE INDEX IF NOT EXISTS uq_repos_owner_url '
    'ON repos (owner_id, github_url)'
)


def _ownership_columns(engine, table):
    return {c['name'] for c in sa.inspect(engine).get_columns(table)}


def _add_ownership_column_sql(engine, table, name, sqltype):
    q = engine.dialect.identifier_preparer.quote
    column = f'ALTER TABLE {q(table)} ADD COLUMN {q(name)} {sqltype}'
    if table == 'users' and name == 'is_admin':
        # Existing rows must remain NOT NULL after the ADD COLUMN.
        default = '0' if engine.dialect.name == 'sqlite' else 'FALSE'
        column += f' NOT NULL DEFAULT {default}'
    return column


def _table_exists(engine, table):
    try:
        return sa.inspect(engine).has_table(table)
    except sa.exc.SQLAlchemyError as e:
        logger.error(f"[SCHEMA] cannot inspect {table}: {e}")
        raise SchemaUpgradeError('ownership_error') from e


def ensure_ownership_schema(db):
    """Adds Patch 15 columns, backfills ownership and creates the unique
    index. Returns True when it changed the database, False on a no-op.
    Raises SchemaUpgradeError with a safe message on unrecoverable errors.
    """
    engine = db.engine
    if engine in _ownership_ensured:
        return False

    with _ownership_lock:
        if engine in _ownership_ensured:
            return False
        changed = False
        try:
            present_tables = {name: _table_exists(engine, name)
                              for name in OWNERSHIP_COLUMNS}
            present_columns = {
                name: (_ownership_columns(engine, name)
                       if exists else set())
                for name, exists in present_tables.items()
            }

            for table, columns in OWNERSHIP_COLUMNS.items():
                if not present_tables[table]:
                    logger.info(f"[SCHEMA] table {table} absent; skipping "
                                f"ownership upgrade for it")
                    continue
                for name, sqltype in columns.items():
                    if name in present_columns[table]:
                        continue
                    try:
                        with engine.begin() as conn:
                            conn.execute(sa.text(_add_ownership_column_sql(
                                engine, table, name, sqltype)))
                        changed = True
                        logger.info(f"[SCHEMA] Added column {table}.{name}")
                    except sa.exc.SQLAlchemyError as e:
                        # A concurrent upgrader may have won the race.
                        try:
                            ok = name in _ownership_columns(engine, table)
                        except sa.exc.SQLAlchemyError:
                            ok = False
                        if not ok:
                            logger.error(
                                f"[SCHEMA] Cannot add {table}.{name}: {e}")
                            raise SchemaUpgradeError(
                                'ownership_error') from e

            # The earlier snapshot describes the pre-upgrade database.
            # Refresh it so the backfill below sees the columns just added.
            present_columns = {
                name: (_ownership_columns(engine, name)
                       if present_tables[name] else set())
                for name in OWNERSHIP_COLUMNS
            }

            # ── Backfill: only NULLs, and only when a choice is possible. ──
            with engine.begin() as conn:
                if present_tables['users'] and 'is_admin' in present_columns['users']:
                    any_admin = conn.execute(sa.text(
                        'SELECT id FROM users WHERE is_admin = :flag '
                        'ORDER BY id LIMIT 1'), {'flag': True}).first()
                    if any_admin is None:
                        chosen = conn.execute(sa.text(
                            "SELECT id FROM users WHERE username = 'admin' "
                            'ORDER BY id LIMIT 1')).first()
                        if chosen is None:
                            chosen = conn.execute(sa.text(
                                'SELECT id FROM users ORDER BY id LIMIT 1')).first()
                        if chosen is not None:
                            result = conn.execute(sa.text(
                                'UPDATE users SET is_admin = :flag '
                                'WHERE id = :uid AND is_admin = :notflag'),
                                {'flag': True, 'uid': chosen[0],
                                 'notflag': False})
                            if result.rowcount:
                                changed = True
                                logger.info(
                                    f"[SCHEMA] Backfilled admin on user "
                                    f"id={chosen[0]}")

                if (present_tables['users'] and present_tables['repos']
                        and 'owner_id' in present_columns['repos']):
                    first_admin = conn.execute(sa.text(
                        'SELECT id FROM users WHERE is_admin = :flag '
                        'ORDER BY id LIMIT 1'), {'flag': True}).first()
                    if first_admin is not None:
                        result = conn.execute(sa.text(
                            'UPDATE repos SET owner_id = :admin '
                            'WHERE owner_id IS NULL'),
                            {'admin': first_admin[0]})
                        if result.rowcount:
                            changed = True
                            logger.info(
                                f"[SCHEMA] Backfilled repos.owner_id "
                                f"from admin id={first_admin[0]}")

                # Legacy scans intentionally keep NULL trigger information.

                if (present_tables['repos']
                        and 'owner_id' in present_columns['repos']):
                    duplicate = conn.execute(sa.text(
                        'SELECT owner_id, github_url FROM repos '
                        'GROUP BY owner_id, github_url '
                        'HAVING COUNT(*) > 1 LIMIT 1')).first()
                    if duplicate is not None:
                        # Never destroy data to build the index. The
                        # application-level duplicate check still applies.
                        logger.warning(
                            "[SCHEMA] Existing duplicate (owner_id, "
                            "github_url) rows; unique index not created")
                    else:
                        conn.execute(sa.text(UNIQUE_INDEX_SQL))
        except SchemaUpgradeError:
            raise
        except sa.exc.SQLAlchemyError as e:
            logger.error(f"[SCHEMA] ownership upgrade failed: {e}")
            raise SchemaUpgradeError('ownership_error') from e

        _ownership_ensured.add(engine)
        return changed


# ─────────────────────────────────────────────────────────────────────
# Patch 16: DB-backed login/sign-up throttle table. Uses the same
# idempotent, dialect-aware pattern: create the missing table from the model
# and add both composite indexes without touching existing rows. Fresh
# databases get the same table and indexes from db.create_all().
# ─────────────────────────────────────────────────────────────────────
_login_attempts_lock = threading.Lock()
_login_attempts_ensured = weakref.WeakSet()

LOGIN_ATTEMPTS_TABLE = 'login_attempts'
LOGIN_ATTEMPTS_INDEXES = (
    ('ix_login_attempts_username_created', ('username_key', 'created_at')),
    ('ix_login_attempts_ip_created', ('ip', 'created_at')),
)


def _create_index_sql(engine, name, columns):
    q = engine.dialect.identifier_preparer.quote
    cols = ', '.join(q(column) for column in columns)
    return (f'CREATE INDEX IF NOT EXISTS {q(name)} '
            f'ON {q(LOGIN_ATTEMPTS_TABLE)} ({cols})')


def ensure_login_attempts_schema(db):
    """Ensure login_attempts and its two indexes exist. Returns True when it
    changed the database. Raises SchemaUpgradeError on unrecoverable errors.
    """
    from shared.models import LoginAttempt

    engine = db.engine
    if engine in _login_attempts_ensured:
        return False

    with _login_attempts_lock:
        if engine in _login_attempts_ensured:
            return False
        changed = False
        try:
            exists = sa.inspect(engine).has_table(LOGIN_ATTEMPTS_TABLE)
        except sa.exc.SQLAlchemyError as e:
            logger.error(f"[SCHEMA] cannot inspect {LOGIN_ATTEMPTS_TABLE}: {e}")
            raise SchemaUpgradeError('login_attempts_error') from e

        if not exists:
            try:
                LoginAttempt.__table__.create(bind=engine, checkfirst=True)
                changed = True
                logger.info(f"[SCHEMA] Created missing table "
                            f"{LOGIN_ATTEMPTS_TABLE}")
            except sa.exc.SQLAlchemyError as e:
                try:
                    exists = sa.inspect(engine).has_table(LOGIN_ATTEMPTS_TABLE)
                except sa.exc.SQLAlchemyError:
                    exists = False
                if not exists:
                    logger.error(
                        f"[SCHEMA] Cannot create {LOGIN_ATTEMPTS_TABLE}: {e}")
                    raise SchemaUpgradeError('login_attempts_error') from e

        try:
            with engine.begin() as conn:
                for name, columns in LOGIN_ATTEMPTS_INDEXES:
                    conn.execute(sa.text(
                        _create_index_sql(engine, name, columns)))
        except sa.exc.SQLAlchemyError as e:
            logger.error(f"[SCHEMA] Cannot index {LOGIN_ATTEMPTS_TABLE}: {e}")
            raise SchemaUpgradeError('login_attempts_error') from e

        _login_attempts_ensured.add(engine)
        return changed


# ─────────────────────────────────────────────────────────────────────
# Patch 17: groups, group membership, invitations and repos.group_id.
# Fresh databases get the complete schema from db.create_all(). Existing
# databases get only additive changes here: create missing tables (once
# users exists, so PostgreSQL foreign keys can resolve), add the nullable
# repos.group_id column, then create named indexes idempotently. Rows and
# legacy repos are never rewritten; group_id stays NULL (= personal repo).
# ─────────────────────────────────────────────────────────────────────
_groups_lock = threading.Lock()
_groups_ensured = weakref.WeakSet()

GROUP_TABLES = ('groups', 'group_members', 'group_invitations')
GROUP_INDEXES = (
    ('groups', 'uq_groups_owner_name', ('owner_id', 'name_key'), True),
    ('group_members', 'uq_group_members_group_user',
     ('group_id', 'user_id'), True),
    ('group_members', 'ix_group_members_user', ('user_id',), False),
    ('group_invitations', 'uq_group_invitations_pending',
     ('group_id', 'invited_user_id', 'pending_flag'), True),
    ('group_invitations', 'ix_group_invitations_invited',
     ('invited_user_id',), False),
)


def _groups_table_exists(engine, table):
    try:
        return sa.inspect(engine).has_table(table)
    except sa.exc.SQLAlchemyError as e:
        logger.error(f"[SCHEMA] cannot inspect {table}: {e}")
        raise SchemaUpgradeError('groups_error') from e


def _group_index_sql(engine, table, name, columns, unique):
    q = engine.dialect.identifier_preparer.quote
    cols = ', '.join(q(column) for column in columns)
    kind = 'UNIQUE INDEX' if unique else 'INDEX'
    return (f'CREATE {kind} IF NOT EXISTS {q(name)} '
            f'ON {q(table)} ({cols})')


def _group_duplicates(engine, conn, table, columns, where=None):
    """True when existing rows would prevent a unique index."""
    q = engine.dialect.identifier_preparer.quote
    cols = ', '.join(q(column) for column in columns)
    condition = f' WHERE {where}' if where else ''
    sql = (f'SELECT 1 FROM {q(table)}{condition} GROUP BY {cols} '
           f'HAVING COUNT(*) > 1 LIMIT 1')
    return conn.execute(sa.text(sql)).first() is not None


def ensure_groups_schema(db):
    """Create Patch 17 tables/column/indexes. Returns True when changed.

    Raises SchemaUpgradeError('groups_error') only for unrecoverable errors;
    a duplicate that blocks a unique index is logged and skipped exactly as
    the Patch 15 ownership upgrade does.
    """
    from shared.models import (
        Group, GroupInvitation, GroupMember,
    )

    engine = db.engine
    if engine in _groups_ensured:
        return False

    with _groups_lock:
        if engine in _groups_ensured:
            return False
        changed = False
        try:
            present = {table: _groups_table_exists(engine, table)
                       for table in GROUP_TABLES}
            users_present = _groups_table_exists(engine, 'users')

            # A fresh database has no users table yet: db.create_all() will
            # create every group table with its foreign keys intact. Here we
            # only upgrade an existing installation.
            if users_present:
                models = {
                    'groups': Group.__table__,
                    'group_members': GroupMember.__table__,
                    'group_invitations': GroupInvitation.__table__,
                }
                for table in GROUP_TABLES:
                    if present[table]:
                        continue
                    try:
                        models[table].create(bind=engine, checkfirst=True)
                        changed = True
                        logger.info(f"[SCHEMA] Created missing table {table}")
                    except sa.exc.SQLAlchemyError as e:
                        try:
                            present[table] = _groups_table_exists(engine, table)
                        except SchemaUpgradeError:
                            present[table] = False
                        if not present[table]:
                            logger.error(f"[SCHEMA] Cannot create {table}: {e}")
                            raise SchemaUpgradeError('groups_error') from e

            # Existing repos keep group_id NULL: they remain personal.
            if _groups_table_exists(engine, 'repos'):
                columns = {c['name'] for c in
                           sa.inspect(engine).get_columns('repos')}
                if 'group_id' not in columns:
                    try:
                        with engine.begin() as conn:
                            conn.execute(sa.text(_add_ownership_column_sql(
                                engine, 'repos', 'group_id', 'INTEGER')))
                        changed = True
                        logger.info("[SCHEMA] Added column repos.group_id")
                    except sa.exc.SQLAlchemyError as e:
                        try:
                            columns = {c['name'] for c in
                                       sa.inspect(engine).get_columns('repos')}
                        except sa.exc.SQLAlchemyError:
                            columns = set()
                        if 'group_id' not in columns:
                            logger.error(
                                f"[SCHEMA] Cannot add repos.group_id: {e}")
                            raise SchemaUpgradeError('groups_error') from e

            with engine.begin() as conn:
                for table, name, columns, unique in GROUP_INDEXES:
                    if not _groups_table_exists(engine, table):
                        continue
                    duplicate_where = None
                    if name == 'uq_group_invitations_pending':
                        # Finished rows deliberately store NULL and are not
                        # part of the pending uniqueness rule.
                        duplicate_where = 'pending_flag IS NOT NULL'
                    if unique and _group_duplicates(
                            engine, conn, table, columns, duplicate_where):
                        logger.warning(
                            f"[SCHEMA] Existing duplicate rows in {table}; "
                            f"unique index {name} not created")
                        continue
                    try:
                        conn.execute(sa.text(_group_index_sql(
                            engine, table, name, columns, unique)))
                    except sa.exc.SQLAlchemyError as e:
                        logger.error(
                            f"[SCHEMA] Cannot create index {name}: {e}")
                        raise SchemaUpgradeError('groups_error') from e

        except SchemaUpgradeError:
            raise
        except sa.exc.SQLAlchemyError as e:
            logger.error(f"[SCHEMA] groups upgrade failed: {e}")
            raise SchemaUpgradeError('groups_error') from e

        _groups_ensured.add(engine)
        return changed


# ─────────────────────────────────────────────────────────────────────
# Findings dedupe/CWE schema upgrade. Additive and idempotent: add nullable
# columns, create the duplicate index, never rewrite existing rows. ALTER TABLE
# intentionally omits FK constraints (matches existing convention; fresh DB gets
# FK from the model). Existing rows keep NULL.
# ─────────────────────────────────────────────────────────────────────
_findings_lock = threading.Lock()
_findings_ensured = weakref.WeakSet()

FINDINGS_TABLE = 'findings'
FINDINGS_UPGRADE_COLUMNS = {
    'duplicate_of_id': 'INTEGER',
    'cwe': 'VARCHAR(100)',
}
FINDINGS_DUPLICATE_INDEX = 'ix_findings_duplicate_of_id'


def _findings_add_column_sql(engine, name, sqltype):
    """ALTER the findings table, not the generic scan-results table."""
    q = engine.dialect.identifier_preparer.quote
    ine = 'IF NOT EXISTS ' if engine.dialect.name == 'postgresql' else ''
    return f'ALTER TABLE {q(FINDINGS_TABLE)} ADD COLUMN {ine}{q(name)} {sqltype}'


def _findings_index_sql(engine):
    q = engine.dialect.identifier_preparer.quote
    return (f'CREATE INDEX IF NOT EXISTS {q(FINDINGS_DUPLICATE_INDEX)} '
            f'ON {q(FINDINGS_TABLE)} ({q("duplicate_of_id")})')


def ensure_findings_schema(db):
    """Ensure findings has dedupe/CWE columns and duplicate index.

    Returns True when it changed the database, False on a no-op. Raises
    SchemaUpgradeError('findings_error') on unrecoverable errors.
    """
    engine = db.engine
    if engine in _findings_ensured:
        return False

    with _findings_lock:
        if engine in _findings_ensured:
            return False
        changed = False
        try:
            try:
                exists = sa.inspect(engine).has_table(FINDINGS_TABLE)
            except sa.exc.SQLAlchemyError as e:
                logger.error(f"[SCHEMA] cannot inspect {FINDINGS_TABLE}: {e}")
                raise SchemaUpgradeError('findings_error') from e

            if not exists:
                logger.info(f"[SCHEMA] table {FINDINGS_TABLE} absent; skipping findings upgrade")
                _findings_ensured.add(engine)
                return False

            try:
                present = {c['name'] for c in sa.inspect(engine).get_columns(FINDINGS_TABLE)}
            except sa.exc.SQLAlchemyError as e:
                logger.error(f"[SCHEMA] cannot read columns of {FINDINGS_TABLE}: {e}")
                raise SchemaUpgradeError('findings_error') from e

            for name, sqltype in FINDINGS_UPGRADE_COLUMNS.items():
                if name in present:
                    continue
                try:
                    with engine.begin() as conn:
                        conn.execute(sa.text(
                            _findings_add_column_sql(engine, name, sqltype)))
                    changed = True
                    logger.info(f"[SCHEMA] Added column {FINDINGS_TABLE}.{name}")
                except sa.exc.SQLAlchemyError as e:
                    try:
                        ok = name in {c['name'] for c in sa.inspect(engine).get_columns(FINDINGS_TABLE)}
                    except sa.exc.SQLAlchemyError:
                        ok = False
                    if not ok:
                        logger.error(f"[SCHEMA] Cannot add {FINDINGS_TABLE}.{name}: {e}")
                        raise SchemaUpgradeError('findings_error') from e

            try:
                with engine.begin() as conn:
                    conn.execute(sa.text(_findings_index_sql(engine)))
            except sa.exc.SQLAlchemyError as e:
                logger.error(f"[SCHEMA] Cannot create index {FINDINGS_DUPLICATE_INDEX}: {e}")
                raise SchemaUpgradeError('findings_error') from e

        except SchemaUpgradeError:
            raise
        except sa.exc.SQLAlchemyError as e:
            logger.error(f"[SCHEMA] findings upgrade failed: {e}")
            raise SchemaUpgradeError('findings_error') from e

        _findings_ensured.add(engine)
        return changed


# ─────────────────────────────────────────────────────────────────────
# Patch 22: per-repo scanner options and Bandit toggle.
# Patch 25a: run_osv is appended with the same additive boolean pattern.
# Patch 25b: run_grype is appended with the same additive boolean pattern.
# Additive/idempotent: add nullable/text columns and booleans with defaults.
# Existing rows keep NULL scanner_options/options_used; run_bandit, run_osv and
# run_grype default TRUE for old rows (no backfill rewrite beyond column defaults).
# ─────────────────────────────────────────────────────────────────────
_repo_config_lock = threading.Lock()
_repo_config_ensured = weakref.WeakSet()

REPO_CONFIGS_TABLE = 'repo_configs'
REPO_CONFIGS_UPGRADE_COLUMNS = {
    'run_bandit': 'BOOLEAN',
    'run_osv': 'BOOLEAN',
    'run_grype': 'BOOLEAN',
    'scanner_options': 'TEXT',
}
SCAN_SCANNER_RUNS_OPTIONS_COLUMN = 'options_used'


def _repo_config_add_column_sql(engine, table, name, sqltype):
    q = engine.dialect.identifier_preparer.quote
    ine = 'IF NOT EXISTS ' if engine.dialect.name == 'postgresql' else ''
    column = f'ALTER TABLE {q(table)} ADD COLUMN {ine}{q(name)} {sqltype}'
    if table == REPO_CONFIGS_TABLE and name in ('run_bandit', 'run_osv', 'run_grype'):
        default = '1' if engine.dialect.name == 'sqlite' else 'TRUE'
        column += f' NOT NULL DEFAULT {default}'
    return column


def ensure_repo_config_schema(db):
    """Ensure repo_configs has run_bandit/run_osv/scanner_options columns.

    Returns True when it changed the database, False on a no-op. Raises
    SchemaUpgradeError('database_error') on unrecoverable errors.
    """
    engine = db.engine
    if engine in _repo_config_ensured:
        return False

    with _repo_config_lock:
        if engine in _repo_config_ensured:
            return False
        changed = False
        try:
            for table, columns in (
                    (REPO_CONFIGS_TABLE, REPO_CONFIGS_UPGRADE_COLUMNS),
                    (TABLE, {SCAN_SCANNER_RUNS_OPTIONS_COLUMN: 'TEXT'})):
                try:
                    exists = sa.inspect(engine).has_table(table)
                except sa.exc.SQLAlchemyError as e:
                    logger.error(f"[SCHEMA] cannot inspect {table}: {e}")
                    raise SchemaUpgradeError('database_error') from e
                if not exists:
                    logger.info(f"[SCHEMA] table {table} absent; skipping repo-config upgrade")
                    continue
                try:
                    present = {c['name'] for c in sa.inspect(engine).get_columns(table)}
                except sa.exc.SQLAlchemyError as e:
                    logger.error(f"[SCHEMA] cannot read columns of {table}: {e}")
                    raise SchemaUpgradeError('database_error') from e
                for name, sqltype in columns.items():
                    if name in present:
                        continue
                    try:
                        with engine.begin() as conn:
                            conn.execute(sa.text(
                                _repo_config_add_column_sql(engine, table, name, sqltype)))
                        changed = True
                        logger.info(f"[SCHEMA] Added column {table}.{name}")
                    except sa.exc.SQLAlchemyError as e:
                        try:
                            ok = name in {c['name'] for c in sa.inspect(engine).get_columns(table)}
                        except sa.exc.SQLAlchemyError:
                            ok = False
                        if not ok:
                            logger.error(f"[SCHEMA] Cannot add {table}.{name}: {e}")
                            raise SchemaUpgradeError('database_error') from e
        except SchemaUpgradeError:
            raise
        except sa.exc.SQLAlchemyError as e:
            logger.error(f"[SCHEMA] repo config upgrade failed: {e}")
            raise SchemaUpgradeError('database_error') from e

        _repo_config_ensured.add(engine)
        return changed
