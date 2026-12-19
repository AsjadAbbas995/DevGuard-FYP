#!/usr/bin/env python3
"""Set a new password for an existing DevGuard account.

  python reset_password.py <username>

The new password is read twice with getpass, checked against the shared
policy (including the Patch 16b too-short/too-long messages), and never
accepted from argv/environment or printed/logged. All stored login attempts
for that username are cleared on success.
"""
import getpass
import sys

from dashboard.app import create_app
from shared import accounts, throttling
from shared.models import db

USAGE = 'Usage: python reset_password.py <username>'
ERR_BAD_ARGUMENTS = 'Invalid arguments.'
ERR_UPDATE_FAILED = 'Could not update password.'


def _parse_args(argv):
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1:
        print(USAGE, file=sys.stderr)
        return None
    username = args[0].strip()
    if not username or username.startswith('-'):
        print(ERR_BAD_ARGUMENTS, file=sys.stderr)
        print(USAGE, file=sys.stderr)
        return None
    return username


def main(argv=None):
    username = _parse_args(argv)
    if username is None:
        return 1

    error = accounts.validate_username(username)
    if error:
        print(error, file=sys.stderr)
        return 1

    password = getpass.getpass('New password: ')
    confirmation = getpass.getpass('Confirm new password: ')
    if password != confirmation:
        print(accounts.ERR_PASSWORD_MISMATCH, file=sys.stderr)
        return 1

    error = accounts.validate_password(password, username)
    if error:
        print(error, file=sys.stderr)
        return 1

    app = create_app()
    with app.app_context():
        user = accounts.find_by_username(username)
        if user is None:
            print(accounts.ERR_USER_NOT_FOUND, file=sys.stderr)
            return 1
        stored_username = user.username
        try:
            user.set_password(password)
            db.session.commit()
        except Exception:
            db.session.rollback()
            print(ERR_UPDATE_FAILED, file=sys.stderr)
            return 1
        removed = throttling.clear_all_attempts_for_username(stored_username)

    print(f'Password updated for {stored_username}.')
    print(f'Cleared {removed} login attempt(s) for {stored_username}.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
