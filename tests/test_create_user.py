"""Patch 15a/16: argv-driven account creation and shared account validation."""
import logging
import sys

import pytest
from flask import Flask

import create_user as cli
from shared import accounts
from shared.models import User, db


@pytest.fixture
def app():
    application = Flask(__name__)
    application.config.update(
        SQLALCHEMY_DATABASE_URI='sqlite://',
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SECRET_KEY='create-user-test',
        BCRYPT_LOG_ROUNDS=4,
    )
    db.init_app(application)
    with application.app_context():
        db.create_all()
        yield application
        db.session.remove()


def test_username_rules(app):
    assert accounts.validate_username('ab') == accounts.ERR_USERNAME_FORMAT
    assert accounts.validate_username('a' * 33) == accounts.ERR_USERNAME_FORMAT
    assert accounts.validate_username('bad name') == accounts.ERR_USERNAME_FORMAT
    assert accounts.validate_username('good.Name-1_2') is None
    with app.app_context():
        user, error = accounts.create_user('MixedCase', 'long-enough-pass')
        assert error is None and user is not None
        duplicate, error = accounts.create_user('mixedcase', 'another-pass')
        assert duplicate is None
        assert error == accounts.ERR_USERNAME_TAKEN


def test_password_rules(app):
    assert accounts.validate_password('short', 'someone') == (
        accounts.ERR_PASSWORD_TOO_SHORT)
    # Patch 16 replaced the old 128-character limit: bcrypt truncates at 72
    # bytes, so 73 bytes (ASCII or multibyte) must be rejected. The previous
    # 129-character assertion is retained as well.
    assert accounts.validate_password('x' * 129, 'someone') == (
        accounts.ERR_PASSWORD_TOO_LONG)
    assert accounts.validate_password('x' * 73, 'someone') == (
        accounts.ERR_PASSWORD_TOO_LONG)
    assert accounts.validate_password('é' * 37, 'someone') == (
        accounts.ERR_PASSWORD_TOO_LONG)            # 74 UTF-8 bytes
    assert accounts.validate_password('é' * 36, 'someone') is None  # 72 bytes
    assert accounts.validate_password('same-name-long', 'same-name-long') == (
        accounts.ERR_PASSWORD_USERNAME)
    assert accounts.validate_password('SAMENAME12', 'samename12') == (
        accounts.ERR_PASSWORD_USERNAME)
    assert accounts.validate_password('my-samename12-pass', 'samename12') == (
        accounts.ERR_PASSWORD_CONTAINS_USERNAME)
    assert accounts.validate_password('password123', 'someone') == (
        accounts.ERR_PASSWORD_COMMON)
    assert accounts.validate_password('long-enough-pass', 'someone') is None
    with app.app_context():
        user, error = accounts.create_user('someone', 'x' * 9)
        assert user is None and error == accounts.ERR_PASSWORD_TOO_SHORT
        user, error = accounts.create_user('someone', 'x' * 73)
        assert user is None and error == accounts.ERR_PASSWORD_TOO_LONG
        assert User.query.filter_by(username='someone').first() is None


def test_validate_password_length_messages_and_boundaries(app):
    """Patch 16b: byte limits stay at 10/72, with two distinct messages."""
    for password in ('', 'a', 'a' * 9):
        assert accounts.validate_password(password, 'someone') == (
            accounts.ERR_PASSWORD_TOO_SHORT)
    assert accounts.validate_password('a' * 10, 'someone') is None
    assert accounts.validate_password('b' * 72, 'someone') is None
    assert accounts.validate_password('c' * 73, 'someone') == (
        accounts.ERR_PASSWORD_TOO_LONG)
    assert accounts.validate_password('é' * 40, 'someone') == (
        accounts.ERR_PASSWORD_TOO_LONG)              # 80 UTF-8 bytes
    assert accounts.validate_password(None, 'someone') == (
        accounts.ERR_PASSWORD_TOO_SHORT)
    assert accounts.validate_password('bad\ud800', 'someone') == (
        accounts.ERR_PASSWORD_TOO_SHORT)


def test_create_user_hashes_password_and_defaults_to_non_admin(app):
    with app.app_context():
        user, error = accounts.create_user('alice', 'a-long-password')
        assert error is None
        assert user.is_admin is False
        assert user.password_hash != 'a-long-password'
        assert user.check_password('a-long-password') is True

        admin, error = accounts.create_user('root', 'another-password',
                                            is_admin=True)
        assert error is None and admin.is_admin is True


def test_cli_reads_password_twice_and_rejects_a_mismatch(app, monkeypatch,
                                                          capsys):
    monkeypatch.setattr(cli, 'create_app', lambda: app)
    monkeypatch.setattr(sys, 'argv',
                        ['create_user.py', 'cli-user'])
    passwords = iter(['first-password', 'second-password'])
    monkeypatch.setattr(cli.getpass, 'getpass', lambda _prompt: next(passwords))

    assert cli.main() == 1
    captured = capsys.readouterr()
    assert 'Passwords do not match.' in captured.err
    assert 'first-password' not in captured.out + captured.err
    assert 'second-password' not in captured.out + captured.err
    with app.app_context():
        assert User.query.filter_by(username='cli-user').first() is None


def test_cli_creates_the_account(app, monkeypatch, capsys):
    monkeypatch.setattr(cli, 'create_app', lambda: app)
    monkeypatch.setattr(sys, 'argv',
                        ['create_user.py', 'cli-user'])
    prompts = []
    passwords = iter(['correct-password', 'correct-password'])

    def fake_getpass(prompt):
        prompts.append(prompt)
        return next(passwords)

    monkeypatch.setattr(cli.getpass, 'getpass', fake_getpass)
    assert cli.main() == 0
    assert len(prompts) == 2
    captured = capsys.readouterr()
    assert 'Created user cli-user.' in captured.out
    assert 'correct-password' not in captured.out + captured.err
    with app.app_context():
        user = User.query.filter_by(username='cli-user').one()
        assert user.check_password('correct-password') is True
        assert user.is_admin is False


def test_cli_admin_flag_creates_an_admin(app, monkeypatch, capsys):
    monkeypatch.setattr(cli, 'create_app', lambda: app)
    monkeypatch.setattr(sys, 'argv',
                        ['create_user.py', 'root-user', '--admin'])
    passwords = iter(['admin-long-password', 'admin-long-password'])
    monkeypatch.setattr(cli.getpass, 'getpass', lambda _prompt: next(passwords))

    assert cli.main() == 0
    captured = capsys.readouterr()
    assert 'Created user root-user.' in captured.out
    assert 'admin-long-password' not in captured.out + captured.err
    with app.app_context():
        user = User.query.filter_by(username='root-user').one()
        assert user.is_admin is True
        assert user.check_password('admin-long-password') is True


def test_cli_never_prints_or_logs_the_password(app, monkeypatch, capsys,
                                               caplog):
    secret = 'never-echo-this-password'
    monkeypatch.setattr(cli, 'create_app', lambda: app)
    monkeypatch.setattr(sys, 'argv',
                        ['create_user.py', 'quiet-user'])
    monkeypatch.setattr(cli.getpass, 'getpass', lambda _prompt: secret)
    caplog.set_level(logging.DEBUG)

    assert cli.main() == 0
    captured = capsys.readouterr()
    combined = captured.out + captured.err + caplog.text
    assert secret not in combined
    assert 'quiet-user' in captured.out


def test_cli_rejects_a_password_positional_argument(app, monkeypatch, capsys):
    monkeypatch.setattr(cli, 'create_app', lambda: app)
    monkeypatch.setattr(sys, 'argv',
                        ['create_user.py', 'cli-user', 'not-a-password'])
    called = []

    def forbidden_getpass(_prompt):
        called.append(True)
        return 'unused'

    monkeypatch.setattr(cli.getpass, 'getpass', forbidden_getpass)
    assert cli.main() == 1
    assert called == []
    captured = capsys.readouterr()
    assert cli.USAGE in captured.err
    assert 'not-a-password' not in captured.out + captured.err
    with app.app_context():
        assert User.query.filter_by(username='cli-user').first() is None


@pytest.mark.parametrize('password, expected', [
    ('', accounts.ERR_PASSWORD_TOO_SHORT),
    ('~', accounts.ERR_PASSWORD_TOO_SHORT),
    ('~' * 9, accounts.ERR_PASSWORD_TOO_SHORT),
    ('~' * 73, accounts.ERR_PASSWORD_TOO_LONG),
    ('é' * 40, accounts.ERR_PASSWORD_TOO_LONG),
], ids=['empty', '1-byte', '9-bytes', '73-bytes', '80-bytes'])
def test_create_user_cli_reports_split_password_length_messages(
        app, monkeypatch, capsys, caplog, password, expected):
    monkeypatch.setattr(cli, 'create_app', lambda: app)
    monkeypatch.setattr(sys, 'argv', ['create_user.py', 'cli-length'])
    monkeypatch.setattr(cli.getpass, 'getpass', lambda _prompt: password)
    caplog.set_level(logging.DEBUG)

    assert cli.main() == 1
    captured = capsys.readouterr()
    assert expected in captured.err
    if password:
        assert password not in captured.out + captured.err + caplog.text
    with app.app_context():
        assert User.query.filter_by(username='cli-length').first() is None


@pytest.mark.parametrize('password', ['~' * 10, 'b' * 72],
                         ids=['10-bytes', '72-bytes'])
def test_create_user_cli_accepts_length_boundaries(
        app, monkeypatch, capsys, caplog, password):
    monkeypatch.setattr(cli, 'create_app', lambda: app)
    monkeypatch.setattr(sys, 'argv', ['create_user.py', 'cli-length'])
    monkeypatch.setattr(cli.getpass, 'getpass', lambda _prompt: password)
    caplog.set_level(logging.DEBUG)

    assert cli.main() == 0
    captured = capsys.readouterr()
    assert 'Created user cli-length.' in captured.out
    assert password not in captured.out + captured.err + caplog.text
    with app.app_context():
        user = User.query.filter_by(username='cli-length').one()
        assert user.check_password(password) is True
