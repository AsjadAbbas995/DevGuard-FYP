"""Patch 22: additive, idempotent repo-config schema upgrades (SQLite only)."""
import sqlite3
import types

import pytest
import sqlalchemy as sa
from sqlalchemy import event

from shared import schema


@pytest.fixture
def legacy_db(tmp_path):
    path = tmp_path / 'legacy_patch21.db'
    con = sqlite3.connect(str(path))
    con.executescript("""
        CREATE TABLE repo_configs (
            id INTEGER PRIMARY KEY,
            repo_id INTEGER NOT NULL,
            run_semgrep BOOLEAN NOT NULL DEFAULT 1,
            run_trivy BOOLEAN NOT NULL DEFAULT 1,
            run_gitleaks BOOLEAN NOT NULL DEFAULT 1,
            severity_threshold FLOAT NOT NULL DEFAULT 0.0
        );
        INSERT INTO repo_configs
            (id, repo_id, run_semgrep, run_trivy, run_gitleaks,
             severity_threshold)
            VALUES (1, 9, 1, 0, 1, 2.5);
        CREATE TABLE scan_scanner_runs (
            id INTEGER PRIMARY KEY,
            scan_id INTEGER NOT NULL,
            scanner VARCHAR(40) NOT NULL,
            status VARCHAR(20) NOT NULL,
            error_message TEXT,
            exit_code INTEGER,
            duration_seconds FLOAT,
            finding_count INTEGER,
            raw_finding_count INTEGER
        );
        INSERT INTO scan_scanner_runs
            (id, scan_id, scanner, status, raw_finding_count)
            VALUES (1, 7, 'semgrep', 'success', 4);
    """)
    con.commit()
    con.close()
    engine = sa.create_engine(f'sqlite:///{path}')
    yield types.SimpleNamespace(engine=engine)
    engine.dispose()


def test_legacy_upgrade_is_idempotent_and_never_backfills(legacy_db):
    statements = []

    def listener(conn, cursor, statement, parameters, context, executemany):
        statements.append(statement.strip())

    event.listen(legacy_db.engine, 'before_cursor_execute', listener)
    try:
        assert schema.ensure_repo_config_schema(legacy_db) is True
        assert schema.ensure_repo_config_schema(legacy_db) is False
    finally:
        event.remove(legacy_db.engine, 'before_cursor_execute', listener)

    alters = [s for s in statements if s.upper().startswith('ALTER TABLE')]
    assert len(alters) == 5, alters
    assert not [s for s in statements if s.upper().startswith('UPDATE')]

    with legacy_db.engine.connect() as conn:
        columns = {c['name'] for c in sa.inspect(conn).get_columns('repo_configs')}
        run_columns = {c['name']
                       for c in sa.inspect(conn).get_columns('scan_scanner_runs')}
        row = conn.execute(sa.text(
            'SELECT run_bandit, run_osv, run_grype, scanner_options, severity_threshold '
            'FROM repo_configs WHERE id = 1')).one()
        scanner_run = conn.execute(sa.text(
            'SELECT options_used, raw_finding_count '
            'FROM scan_scanner_runs WHERE id = 1')).one()

    assert {'run_bandit', 'run_osv', 'run_grype', 'scanner_options'} <= columns
    assert 'options_used' in run_columns
    # Old rows get the column DEFAULT (Bandit and OSV enabled); the two text
    # columns stay NULL. No UPDATE/backfill statement was issued.
    assert row.run_bandit == 1
    assert row.run_osv == 1
    assert row.run_grype == 1
    assert row.scanner_options is None
    assert row.severity_threshold == 2.5
    assert scanner_run.options_used is None
    assert scanner_run.raw_finding_count == 4


class _Quote:
    @staticmethod
    def quote(name):
        return f'"{name}"'


def _fake_engine(dialect_name):
    dialect = types.SimpleNamespace(name=dialect_name, identifier_preparer=_Quote())
    return types.SimpleNamespace(dialect=dialect)


@pytest.mark.parametrize('dialect, expected', [
    ('sqlite', [
        'ALTER TABLE "repo_configs" ADD COLUMN "run_bandit" '
        'BOOLEAN NOT NULL DEFAULT 1',
        'ALTER TABLE "repo_configs" ADD COLUMN "run_osv" '
        'BOOLEAN NOT NULL DEFAULT 1',
        'ALTER TABLE "repo_configs" ADD COLUMN "run_grype" '
        'BOOLEAN NOT NULL DEFAULT 1',
        'ALTER TABLE "repo_configs" ADD COLUMN "scanner_options" TEXT',
        'ALTER TABLE "scan_scanner_runs" ADD COLUMN "options_used" TEXT',
    ]),
    ('postgresql', [
        'ALTER TABLE "repo_configs" ADD COLUMN IF NOT EXISTS "run_bandit" '
        'BOOLEAN NOT NULL DEFAULT TRUE',
        'ALTER TABLE "repo_configs" ADD COLUMN IF NOT EXISTS "run_osv" '
        'BOOLEAN NOT NULL DEFAULT TRUE',
        'ALTER TABLE "repo_configs" ADD COLUMN IF NOT EXISTS "run_grype" '
        'BOOLEAN NOT NULL DEFAULT TRUE',
        'ALTER TABLE "repo_configs" ADD COLUMN IF NOT EXISTS '
        '"scanner_options" TEXT',
        'ALTER TABLE "scan_scanner_runs" ADD COLUMN IF NOT EXISTS '
        '"options_used" TEXT',
    ]),
])
def test_alter_statements_are_dialect_aware(dialect, expected):
    engine = _fake_engine(dialect)
    assert [
        schema._repo_config_add_column_sql(
            engine, 'repo_configs', 'run_bandit', 'BOOLEAN'),
        schema._repo_config_add_column_sql(
            engine, 'repo_configs', 'run_osv', 'BOOLEAN'),
        schema._repo_config_add_column_sql(
            engine, 'repo_configs', 'run_grype', 'BOOLEAN'),
        schema._repo_config_add_column_sql(
            engine, 'repo_configs', 'scanner_options', 'TEXT'),
        schema._repo_config_add_column_sql(
            engine, 'scan_scanner_runs', 'options_used', 'TEXT'),
    ] == expected


def test_table_names_are_exactly_as_documented():
    assert schema.REPO_CONFIGS_TABLE == 'repo_configs'
    assert schema.TABLE == 'scan_scanner_runs'
