"""Resolve a public repository's default-branch HEAD without cloning.

This module performs the only network call needed by the dashboard's
"Scan now" action. It does not authenticate, it never reads credentials,
and it never exposes git output or exception text to callers. The single
wrapper `_run_ls_remote` is the seam tests replace with canned output.
"""
import git

from shared.validators import validate_clone_url, validate_commit_hash

# Match the bounded style used by pipeline.git_ops, one step shorter here.
GIT_NETWORK_TIMEOUT_SECONDS = 20

NOT_FOUND_MESSAGE = (
    'Repository not found, or it is not public. '
    'Private repositories are not supported yet.'
)
TIMEOUT_MESSAGE = 'GitHub did not answer in time. Try again.'
UNREADABLE_MESSAGE = "Could not read the repository's latest commit."

_REF_PREFIX = 'ref: refs/heads/'
_HEAD_SUFFIX = '\tHEAD'


class RemoteRefError(RuntimeError):
    """A fixed, safe-to-display failure from the remote lookup."""


def _run_ls_remote(clone_url):
    """Return (status, stdout, stderr); no exception text escapes."""
    command = git.cmd.Git()
    with command.custom_environment(
            GIT_TERMINAL_PROMPT='0', GIT_ASKPASS=''):
        return command.execute(
            [
                'git', '-c', 'credential.helper=',
                'ls-remote', '--symref', clone_url, 'HEAD',
            ],
            kill_after_timeout=GIT_NETWORK_TIMEOUT_SECONDS,
            with_extended_output=True,
            with_exceptions=False,
        )


def _as_text(value):
    if isinstance(value, bytes):
        return value.decode('utf-8', 'replace')
    return value if isinstance(value, str) else ''


def resolve_default_branch_head(clone_url):
    """
    Return (commit_sha, branch_name) for the default branch of a public
    GitHub repository. Raise RemoteRefError with one of the fixed messages
    on any failure; no git output, URL or exception detail is included.
    """
    url = validate_clone_url(clone_url)
    if url is None:
        raise RemoteRefError(UNREADABLE_MESSAGE)

    try:
        status, output, stderr = _run_ls_remote(url)
    except TimeoutError:
        raise RemoteRefError(TIMEOUT_MESSAGE) from None
    except Exception:
        raise RemoteRefError(UNREADABLE_MESSAGE) from None

    error_text = _as_text(stderr).lower()
    # GitPython reports a killed command as status -9 with a stderr line
    # "Timeout: the command ... did not complete in N secs."; older paths
    # used "timed out". Only the fixed message is ever shown to a user.
    if (status == -9
            or 'did not complete' in error_text
            or 'timed out' in error_text
            or 'timed out' in _as_text(output).lower()):
        raise RemoteRefError(TIMEOUT_MESSAGE)
    if status != 0:
        # GitHub answers 128 for a missing/private repository and for
        # authentication failure; both mean "not publicly scannable".
        raise RemoteRefError(
            NOT_FOUND_MESSAGE if status == 128 else UNREADABLE_MESSAGE
        )

    branches = []
    hashes = []
    for line in _as_text(output).splitlines():
        if line.startswith(_REF_PREFIX) and line.endswith(_HEAD_SUFFIX):
            branches.append(line[len(_REF_PREFIX):-len(_HEAD_SUFFIX)])
        elif line.endswith(_HEAD_SUFFIX):
            hashes.append(line[:-len(_HEAD_SUFFIX)])

    if len(branches) != 1 or len(hashes) != 1:
        raise RemoteRefError(UNREADABLE_MESSAGE)

    branch = branches[0]
    commit = validate_commit_hash(hashes[0])
    if (commit is None or not branch or len(branch) > 255
            or '..' in branch or '@{' in branch
            or not all(0x21 <= ord(char) <= 0x7E for char in branch)):
        raise RemoteRefError(UNREADABLE_MESSAGE)

    return commit, branch
