"""Small, testable git operations used by the scan worker."""
import logging
import re

import git

from shared.validators import validate_commit_hash

logger = logging.getLogger(__name__)

# Bounded time for the two network-capable git calls (fetch, and the checkout
# that may trigger a lazy fetch). kill_after_timeout applies to both.
GIT_NETWORK_TIMEOUT_SECONDS = 30

_SHA_RE = re.compile(r'^[0-9a-f]{40}$')


class CommitCheckoutError(RuntimeError):
    """Exact commit could not be checked out; message is safe to display."""


def _validated_sha(commit_hash):
    """Return a safe 40-hex id, or None. Never passes options to git."""
    if not isinstance(commit_hash, str) or commit_hash.startswith('-'):
        return None
    sha = validate_commit_hash(commit_hash)
    if sha is None or not _SHA_RE.fullmatch(sha):
        return None
    return sha


def checkout_commit(clone_path, commit_hash):
    """
    Check out exactly `commit_hash` in an existing clone (detached HEAD).

    A full clone normally already contains the commit. If it does not (for
    example a force-pushed-away commit), one fetch of that exact SHA is tried.
    The verified HEAD must match the requested SHA. All detail goes to the
    application log; raised messages contain no URL, path or git output.
    """
    sha = _validated_sha(commit_hash)
    if sha is None:
        logger.error('[GIT] Refused an invalid commit id before any git call')
        raise CommitCheckoutError('Invalid commit id')

    try:
        repo = git.Repo(clone_path)
        # Never let git prompt for credentials, even if a host asks.
        with repo.git.custom_environment(GIT_TERMINAL_PROMPT='0', GIT_ASKPASS=''):
            try:
                repo.git.checkout(
                    '--detach', sha,
                    kill_after_timeout=GIT_NETWORK_TIMEOUT_SECONDS)
            except git.exc.GitCommandError as first_error:
                logger.warning(
                    '[GIT] Commit absent from clone; trying one exact fetch: %s',
                    first_error)
                try:
                    repo.git.fetch(
                        'origin', sha,
                        kill_after_timeout=GIT_NETWORK_TIMEOUT_SECONDS)
                except Exception as fetch_error:
                    logger.error('[GIT] Exact commit fetch failed: %s', fetch_error)
                    raise CommitCheckoutError('Commit could not be fetched') from None
                try:
                    repo.git.checkout(
                        '--detach', sha,
                        kill_after_timeout=GIT_NETWORK_TIMEOUT_SECONDS)
                except Exception as second_error:
                    logger.error(
                        '[GIT] Checkout after fetch failed: %s', second_error)
                    raise CommitCheckoutError(
                        'Commit could not be checked out') from None

            head_sha = repo.head.commit.hexsha.lower()
            if head_sha != sha.lower():
                logger.error(
                    '[GIT] HEAD verification failed: expected %s, got %s',
                    sha, head_sha)
                raise CommitCheckoutError('Commit verification failed')
    except CommitCheckoutError:
        raise
    except Exception:
        logger.exception('[GIT] Checkout failed unexpectedly')
        raise CommitCheckoutError('Commit could not be checked out') from None
