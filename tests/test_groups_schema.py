"""Patch 17: fresh schema and non-destructive legacy upgrade."""
import sqlalchemy as sa
from flask import Flask
from sqlalchemy.dialects import postgresql
from sqlalchemy.schema import CreateTable

from shared.models import (
    Group, GroupInvitation, GroupMember, Repo, User, db,
)
from shared.schema import ensure_groups_schema

LEGACY_DDL = (
    'CREATE TABLE users (id INTEGER PRIMARY KEY, username VARCHAR(80), '
    'password_hash VARCHAR(255), created_at DATETIME, '
    'is_admin BOOLEAN DEFAULT 0 NOT NULL)',
    'CREATE TABLE repos (id INTEGER PRIMARY KEY, name VARCHAR(200), '
    'github_url VARCHAR(500), created_at DATETIME, '
    'blocked_pushes INTEGER DEFAULT 0, owner_id INTEGER)',
    'CREATE TABLE scans (id INTEGER PRIMARY KEY, repo_id INTEGER, '
    'commit_hash VARCHAR(40), status VARCHAR(20), started_at DATETIME, '
    'completed_at DATETIME)',
)


def _legacy_app(tmp_path, duplicates=False):
    url = f'sqlite:///{tmp_path / "patch16.db"}'
    engine = sa.create_engine(url)
    with engine.begin() as conn:
        for ddl in LEGACY_DDL:
            conn.execute(sa.text(ddl))
        conn.execute(sa.text(
            "INSERT INTO users (id, username, password_hash) "
            "VALUES (1, 'admin', 'x')"))
        conn.execute(sa.text(
            "INSERT INTO users (id, username, password_hash) "
            "VALUES (2, 'member', 'x')"))
        conn.execute(sa.text(
            "INSERT INTO repos (id, name, github_url, owner_id) "
            "VALUES (1, 'legacy-repo', 'https://github.com/o/legacy.git', 1)"))
        conn.execute(sa.text(
            "INSERT INTO scans (id, repo_id, commit_hash, status) "
            "VALUES (1, 1, :sha, 'completed')"), {'sha': 'a' * 40})
        if duplicates:
            for group_id, name in ((1, 'Duplicate'), (2, 'duplicate')):
                conn.execute(sa.text(
                    'INSERT INTO groups (id, owner_id, name, name_key) '
                    'VALUES (:id, 1, :name, :key)'), {
                        'id': group_id, 'name': name, 'key': name.lower()})
    engine.dispose()

    application = Flask(__name__)
    application.config.update(
        SQLALCHEMY_DATABASE_URI=url,
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SECRET_KEY='groups-schema-test',
    )
    db.init_app(application)
    return application


def _tables(engine):
    return sorted(sa.inspect(engine).get_table_names())


def _columns(engine, table):
    return {column['name'] for column in sa.inspect(engine).get_columns(table)}


def test_legacy_patch16_database_is_upgraded_without_losing_rows(tmp_path):
    application = _legacy_app(tmp_path)
    with application.app_context():
        before = _tables(db.engine)
        assert 'groups' not in before
        assert 'group_id' not in _columns(db.engine, 'repos')

        assert ensure_groups_schema(db) is True
        after = _tables(db.engine)

        assert 'groups' not in before and 'groups' in after
        assert 'group_members' not in before and 'group_members' in after
        assert 'group_invitations' not in before and 'group_invitations' in after
        assert 'group_id' in _columns(db.engine, 'repos')
        assert Repo.query.get(1).name == 'legacy-repo'
        assert Repo.query.get(1).group_id is None
        assert Repo.query.get(1).owner_id == 1
        assert User.query.count() == 2

        assert ensure_groups_schema(db) is False


def test_second_process_sees_upgraded_schema_as_no_op(tmp_path):
    first = _legacy_app(tmp_path)
    url = first.config['SQLALCHEMY_DATABASE_URI']
    with first.app_context():
        assert ensure_groups_schema(db) is True

    second = Flask(__name__)
    second.config.update(
        SQLALCHEMY_DATABASE_URI=url,
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SECRET_KEY='groups-schema-test',
    )
    db.init_app(second)
    with second.app_context():
        assert ensure_groups_schema(db) is False
        assert 'groups' in _tables(db.engine)


def test_unique_indexes_match_the_models_on_a_fresh_database():
    application = Flask(__name__)
    application.config.update(
        SQLALCHEMY_DATABASE_URI='sqlite://',
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SECRET_KEY='fresh-groups-schema-test',
    )
    db.init_app(application)
    with application.app_context():
        db.create_all()
        expected = {
            'groups': {'uq_groups_owner_name': ('owner_id', 'name_key')},
            'group_members': {
                'uq_group_members_group_user': ('group_id', 'user_id'),
                'ix_group_members_user': ('user_id',),
            },
            'group_invitations': {
                'uq_group_invitations_pending': (
                    'group_id', 'invited_user_id', 'pending_flag'),
                'ix_group_invitations_invited': ('invited_user_id',),
            },
        }
        for table, wanted in expected.items():
            found = {index['name']: tuple(index['column_names'])
                     for index in sa.inspect(db.engine).get_indexes(table)}
            for name, columns in wanted.items():
                assert found[name] == columns
        unique = {index['name'] for index in sa.inspect(
            db.engine).get_indexes('groups') if index['unique']}
        assert 'uq_groups_owner_name' in unique
        assert 'group_id' in _columns(db.engine, 'repos')


def test_pending_uniqueness_allows_repeated_finished_invitations():
    application = Flask(__name__)
    application.config.update(
        SQLALCHEMY_DATABASE_URI='sqlite://',
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SECRET_KEY='pending-flag-test',
    )
    db.init_app(application)
    with application.app_context():
        db.create_all()
        alice = User(username='alice', password_hash='x')
        bob = User(username='bob', password_hash='x')
        db.session.add_all([alice, bob])
        db.session.flush()
        group = Group(owner_id=alice.id, name='g', name_key='g')
        db.session.add(group)
        db.session.flush()
        for status in ('declined', 'cancelled', 'accepted'):
            db.session.add(GroupInvitation(
                group_id=group.id, invited_user_id=bob.id,
                invited_by_user_id=alice.id, status=status, role='read',
                pending_flag=None))
        db.session.commit()
        db.session.add(GroupInvitation(
            group_id=group.id, invited_user_id=bob.id,
            invited_by_user_id=alice.id, status='pending', role='read',
            pending_flag='1'))
        db.session.commit()
        assert GroupInvitation.query.count() == 4

        from sqlalchemy.exc import IntegrityError
        db.session.add(GroupInvitation(
            group_id=group.id, invited_user_id=bob.id,
            invited_by_user_id=alice.id, status='pending', role='read',
            pending_flag='1'))
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
        else:
            raise AssertionError('a second pending invitation was accepted')


def test_duplicate_legacy_group_names_are_kept_and_index_is_skipped(
        tmp_path, caplog):
    application = Flask(__name__)
    url = f'sqlite:///{tmp_path / "duplicates.db"}'
    application.config.update(
        SQLALCHEMY_DATABASE_URI=url,
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SECRET_KEY='duplicate-groups-schema-test',
    )
    db.init_app(application)
    engine = sa.create_engine(url)
    with engine.begin() as conn:
        for ddl in LEGACY_DDL:
            conn.execute(sa.text(ddl))
        conn.execute(sa.text(
            "INSERT INTO users (id, username, password_hash) "
            "VALUES (1, 'admin', 'x')"))
        # Create group tables from the models, then insert colliding rows.
    with engine.begin() as conn:
        conn.execute(sa.text(
            'CREATE TABLE groups (id INTEGER PRIMARY KEY, '
            'owner_id INTEGER NOT NULL, name VARCHAR(40) NOT NULL, '
            'name_key VARCHAR(40) NOT NULL, created_at DATETIME)'))
        for group_id, name in ((1, 'Same'), (2, 'same')):
            conn.execute(sa.text(
                'INSERT INTO groups (id, owner_id, name, name_key) '
                'VALUES (:id, 1, :name, :key)'), {
                    'id': group_id, 'name': name, 'key': name.lower()})
    engine.dispose()
    with application.app_context():
        assert ensure_groups_schema(db) is True
        assert Group.query.count() == 2
        assert not any(index['name'] == 'uq_groups_owner_name'
                       for index in sa.inspect(db.engine).get_indexes('groups'))
        assert 'duplicate' in caplog.text.lower()


def test_group_models_compile_for_postgresql():
    for model in (Group, GroupMember, GroupInvitation):
        sql = str(CreateTable(model.__table__).compile(
            dialect=postgresql.dialect()))
        assert 'CREATE TABLE' in sql
        assert 'FOREIGN KEY' in sql
        assert 'SERIAL' in sql
    repo_sql = str(CreateTable(Repo.__table__).compile(
        dialect=postgresql.dialect()))
    assert 'group_id INTEGER' in repo_sql
    assert 'REFERENCES groups (id)' in repo_sql
