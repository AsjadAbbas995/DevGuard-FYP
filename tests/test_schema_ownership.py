"""Patch 15: dialect-aware, idempotent ownership schema upgrade."""
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from flask import Flask

from shared.models import Repo, Scan, User, db
from shared.schema import ensure_ownership_schema


LEGACY_DDL = (
    'CREATE TABLE users (id INTEGER PRIMARY KEY, username VARCHAR(80), '
    'password_hash VARCHAR(255), created_at DATETIME)',
    'CREATE TABLE repos (id INTEGER PRIMARY KEY, name VARCHAR(200), '
    'github_url VARCHAR(500), created_at DATETIME, '
    'blocked_pushes INTEGER DEFAULT 0)',
    'CREATE TABLE scans (id INTEGER PRIMARY KEY, repo_id INTEGER, '
    'commit_hash VARCHAR(40), status VARCHAR(20), started_at DATETIME, '
    'completed_at DATETIME)',
)


def _legacy_app(tmp_path, duplicates=False):
    url = f'sqlite:///{tmp_path / "legacy.db"}'
    engine = sa.create_engine(url)
    with engine.begin() as conn:
        for ddl in LEGACY_DDL:
            conn.execute(sa.text(ddl))
        conn.execute(sa.text(
            "INSERT INTO users (id, username, password_hash) "
            "VALUES (1, 'admin', 'x')"))
        conn.execute(sa.text(
            "INSERT INTO users (id, username, password_hash) "
            "VALUES (2, 'normal', 'x')"))
        conn.execute(sa.text(
            "INSERT INTO repos (id, name, github_url) "
            "VALUES (1, 'a', 'https://github.com/o/a.git')"))
        if duplicates:
            conn.execute(sa.text(
                "INSERT INTO repos (id, name, github_url) "
                "VALUES (2, 'a-copy', 'https://github.com/o/a.git')"))
        conn.execute(sa.text(
            "INSERT INTO scans (id, repo_id, commit_hash, status) "
            "VALUES (1, 1, :sha, 'completed')"), {'sha': 'a' * 40})
    engine.dispose()

    application = Flask(__name__)
    application.config.update(
        SQLALCHEMY_DATABASE_URI=url,
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SECRET_KEY='legacy-schema-test',
    )
    db.init_app(application)
    return application, url


def _columns(engine, table):
    return {col['name'] for col in sa.inspect(engine).get_columns(table)}


def test_legacy_schema_is_upgraded_without_losing_data(tmp_path):
    application, url = _legacy_app(tmp_path)
    with application.app_context():
        assert ensure_ownership_schema(db) is True

        assert 'is_admin' in _columns(db.engine, 'users')
        assert 'owner_id' in _columns(db.engine, 'repos')
        assert 'triggered_by_user_id' in _columns(db.engine, 'scans')
        assert 'trigger_source' in _columns(db.engine, 'scans')

        admin = User.query.get(1)
        normal = User.query.get(2)
        assert admin.is_admin is True
        assert normal.is_admin is False
        assert Repo.query.get(1).owner_id == 1

        # A legacy scan keeps unknown trigger data rather than being lied about.
        scan = Scan.query.get(1)
        assert scan.triggered_by_user_id is None
        assert scan.trigger_source is None

        indexes = sa.inspect(db.engine).get_indexes('repos')
        assert any(index['name'] == 'uq_repos_owner_url'
                   and index['unique'] for index in indexes)


def test_upgrade_is_idempotent_across_processes(tmp_path):
    first, url = _legacy_app(tmp_path)
    with first.app_context():
        assert ensure_ownership_schema(db) is True
        assert ensure_ownership_schema(db) is False

    second = Flask(__name__)
    second.config.update(
        SQLALCHEMY_DATABASE_URI=url,
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SECRET_KEY='legacy-schema-test',
    )
    db.init_app(second)
    with second.app_context():
        assert ensure_ownership_schema(db) is False
        assert User.query.get(1).is_admin is True


def test_duplicate_legacy_rows_are_kept_and_index_is_skipped(tmp_path, caplog):
    application, _url = _legacy_app(tmp_path, duplicates=True)
    with application.app_context():
        ensure_ownership_schema(db)
        assert Repo.query.count() == 2
        assert all(repo.owner_id == 1 for repo in Repo.query.all())
        assert not any(index['name'] == 'uq_repos_owner_url'
                       for index in sa.inspect(db.engine).get_indexes('repos'))
        assert 'duplicate' in caplog.text.lower()


def test_fresh_create_all_has_the_new_schema():
    application = Flask(__name__)
    application.config.update(
        SQLALCHEMY_DATABASE_URI='sqlite://',
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SECRET_KEY='fresh-schema-test',
    )
    db.init_app(application)
    with application.app_context():
        db.create_all()
        assert 'owner_id' in _columns(db.engine, 'repos')
        assert 'is_admin' in _columns(db.engine, 'users')
        indexes = sa.inspect(db.engine).get_indexes('repos')
        assert any(index['name'] == 'uq_repos_owner_url'
                   and index['unique'] for index in indexes)

        # Per-owner uniqueness is enforced by the index; NULL owners are
        # exempt on SQLite and PostgreSQL alike.
        db.session.add_all([
            User(username='u1', password_hash='x'),
            User(username='u2', password_hash='x'),
        ])
        db.session.commit()
        url = 'https://github.com/o/shared.git'
        db.session.add_all([
            Repo(name='r1', github_url=url, owner_id=1),
            Repo(name='r2', github_url=url, owner_id=2),
        ])
        db.session.commit()
        assert Repo.query.count() == 2

        with pytest.raises(Exception):
            db.session.add(Repo(name='r3', github_url=url, owner_id=1))
            db.session.commit()
        db.session.rollback()


def test_add_column_sql_is_dialect_aware():
    from shared.schema import _add_ownership_column_sql

    quote = lambda name: f'"{name}"'
    sqlite_engine = SimpleNamespace(dialect=SimpleNamespace(
        name='sqlite', identifier_preparer=SimpleNamespace(quote=quote)))
    postgres_engine = SimpleNamespace(dialect=SimpleNamespace(
        name='postgresql', identifier_preparer=SimpleNamespace(quote=quote)))
    sqlite_sql = _add_ownership_column_sql(
        sqlite_engine, 'users', 'is_admin', 'BOOLEAN')
    postgres_sql = _add_ownership_column_sql(
        postgres_engine, 'users', 'is_admin', 'BOOLEAN')
    assert 'DEFAULT 0' in sqlite_sql
    assert 'DEFAULT FALSE' in postgres_sql
    assert 'IF NOT EXISTS' not in sqlite_sql
