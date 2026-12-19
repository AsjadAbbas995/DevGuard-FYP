"""Patch 21: additive, idempotent findings schema upgrade (SQLite only)."""
import sqlalchemy as sa
from flask import Flask

from shared.models import Finding, db
from shared.schema import SchemaUpgradeError, ensure_findings_schema


LEGACY_DDL = (
    'CREATE TABLE findings ('
    'id INTEGER PRIMARY KEY, scan_id INTEGER, tool VARCHAR(20), '
    'rule_id VARCHAR(200), file_path VARCHAR(500), line_number INTEGER, '
    'message TEXT NOT NULL, raw_severity VARCHAR(50), '
    'normalized_severity FLOAT, confidence_label VARCHAR(20), '
    'confidence_score FLOAT, created_at DATETIME)',
)


def _legacy_app(tmp_path):
    url = f'sqlite:///{tmp_path / "legacy_findings.db"}'
    engine = sa.create_engine(url)
    with engine.begin() as conn:
        for ddl in LEGACY_DDL:
            conn.execute(sa.text(ddl))
        conn.execute(sa.text(
            "INSERT INTO findings (id, scan_id, tool, rule_id, message, "
            "raw_severity, normalized_severity, confidence_label, "
            "confidence_score) VALUES "
            "(7, 1, 'semgrep', 'OLD', 'old finding', 'ERROR', 8.5, "
            "'Confirmed', 9.0)"))
    engine.dispose()

    application = Flask(__name__)
    application.config.update(
        SQLALCHEMY_DATABASE_URI=url,
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SECRET_KEY='findings-schema-test',
    )
    db.init_app(application)
    return application, url


def _columns(engine, table):
    return {column['name'] for column in sa.inspect(engine).get_columns(table)}


def test_legacy_findings_are_upgraded_without_backfill_or_score_change(tmp_path):
    application, _url = _legacy_app(tmp_path)
    with application.app_context():
        assert ensure_findings_schema(db) is True

        columns = _columns(db.engine, 'findings')
        assert 'duplicate_of_id' in columns
        assert 'cwe' in columns

        row = db.session.get(Finding, 7)
        assert row is not None
        assert row.duplicate_of_id is None
        assert row.cwe is None
        assert row.normalized_severity == 8.5
        assert row.rule_id == 'OLD'

        indexes = sa.inspect(db.engine).get_indexes('findings')
        assert any(index['name'] == 'ix_findings_duplicate_of_id'
                   for index in indexes)


def test_findings_upgrade_is_idempotent_across_new_engines(tmp_path):
    first, url = _legacy_app(tmp_path)
    with first.app_context():
        assert ensure_findings_schema(db) is True
        assert ensure_findings_schema(db) is False

    second = Flask(__name__)
    second.config.update(
        SQLALCHEMY_DATABASE_URI=url,
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SECRET_KEY='findings-schema-test',
    )
    db.init_app(second)
    with second.app_context():
        assert ensure_findings_schema(db) is False
        assert db.session.get(Finding, 7).normalized_severity == 8.5


def test_fresh_database_needs_no_additive_upgrade():
    application = Flask(__name__)
    application.config.update(
        SQLALCHEMY_DATABASE_URI='sqlite://',
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SECRET_KEY='findings-schema-test',
    )
    db.init_app(application)
    with application.app_context():
        db.create_all()
        assert ensure_findings_schema(db) is False
        columns = _columns(db.engine, 'findings')
        assert {'duplicate_of_id', 'cwe'} <= columns


def test_missing_findings_table_is_skipped_not_created():
    application = Flask(__name__)
    application.config.update(
        SQLALCHEMY_DATABASE_URI='sqlite://',
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SECRET_KEY='findings-schema-test',
    )
    db.init_app(application)
    with application.app_context():
        assert ensure_findings_schema(db) is False
        assert not sa.inspect(db.engine).has_table('findings')
