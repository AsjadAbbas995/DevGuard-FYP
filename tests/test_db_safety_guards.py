"""Patch 22c: tests that keep the test suite away from real databases."""
import ast
import os
import re
from pathlib import Path

import pytest
from _pytest.outcomes import Exit

DUMMY_URL = 'postgresql://nobody:nopass@127.0.0.1:9/none'


def test_environment_is_unconditionally_sqlite():
    assert os.environ['DATABASE_URL'] == 'sqlite://'
    assert os.environ['PYTHON_DOTENV_DISABLED'] == '1'

    import dotenv
    assert dotenv.load_dotenv() == {}


def test_postgresql_url_is_refused_before_connect(monkeypatch):
    from dashboard.app import create_app

    monkeypatch.setenv('DATABASE_URL', DUMMY_URL)
    with pytest.raises(Exit) as exc:
        create_app()
    assert 'TEST DATABASE SAFETY' in str(exc.value)
    assert 'non-SQLite' in str(exc.value)


def test_session_start_guard_refuses_non_sqlite_url(monkeypatch):
    from tests.conftest import pytest_sessionstart

    monkeypatch.setenv('DATABASE_URL', DUMMY_URL)
    with pytest.raises(Exit) as exc:
        pytest_sessionstart(None)
    assert 'session start refused' in str(exc.value)


def test_destructive_guard_refuses_non_sqlite_engine(monkeypatch):
    from shared.models import db
    from tests import conftest

    monkeypatch.setattr(
        conftest, '_engine_drivers',
        lambda: [('default', 'postgresql')])

    with pytest.raises(Exit) as exc:
        db.drop_all()
    assert 'db.drop_all() refused' in str(exc.value)


def test_no_test_sets_database_uri_after_create_app():
    tests_dir = Path(__file__).resolve().parent
    offenders = []
    for path in sorted(tests_dir.glob('*.py')):
        if path.name in ('conftest.py', 'test_db_safety_guards.py'):
            continue
        source = path.read_text()
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            segment = ast.get_source_segment(source, node) or ''
            match = re.search(r'\bcreate_app\s*\(\s*\)', segment)
            if not match:
                continue
            tail = segment[match.end():]
            if re.search(r'SQLALCHEMY_DATABASE_URI[^\n]*=', tail):
                offenders.append('%s:%s' % (path.name, node.name))
    assert not offenders, (
        'SQLALCHEMY_DATABASE_URI assigned after create_app() (engine already '
        'bound): ' + ', '.join(offenders))
