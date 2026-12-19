#!/usr/bin/env python3
"""Create a DevGuard account from the command line.

  python create_user.py <username> [--admin]

The username comes only from argv. The password is requested twice with
getpass, is never accepted from argv or the environment, and is never printed
or logged. All validation lives in shared.accounts, including the separate
too-short and too-long messages added in Patch 16b.
"""
import getpass
import sys

from dashboard.app import create_app
from shared.accounts import ERR_PASSWORD_MISMATCH, create_user

USAGE = 'Usage: python create_user.py <username> [--admin]'
ERR_BAD_ARGUMENTS = 'Invalid arguments.'


def _parse_args(argv):
    """Returns (username, is_admin) or None for invalid arguments."""
    args = list(sys.argv[1:] if argv is None else argv)
    is_admin = '--admin' in args
    args = [arg for arg in args if arg != '--admin']
    if len(args) != 1:
        print(USAGE, file=sys.stderr)
        return None
    username = args[0].strip()
    if not username or username.startswith('-'):
        print(ERR_BAD_ARGUMENTS, file=sys.stderr)
        print(USAGE, file=sys.stderr)
        return None
    return username, is_admin


def main(argv=None):
    parsed = _parse_args(argv)
    if parsed is None:
        return 1
    username, is_admin = parsed

    password = getpass.getpass('Password: ')
    confirmation = getpass.getpass('Confirm password: ')

    if password != confirmation:
        print(ERR_PASSWORD_MISMATCH, file=sys.stderr)
        return 1

    app = create_app()
    with app.app_context():
        user, error = create_user(username, password, is_admin=is_admin)
        # The instance is detached once the context closes; keep the value.
        created_name = user.username if user is not None else None

    if error:
        print(error, file=sys.stderr)
        return 1
    print(f'Created user {created_name}.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
