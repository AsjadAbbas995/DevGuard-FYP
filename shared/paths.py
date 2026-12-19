"""Pure helpers for turning scanner locations into repository-relative paths."""
import logging
import os
import posixpath
import re

logger = logging.getLogger(__name__)

_DRIVE_PREFIX = re.compile(r'^[A-Za-z]:/')


def _as_posix(value):
    """Scanner JSON uses Windows separators on Windows; treat both as '/'."""
    return value.replace('\\', '/')


def _has_drive(path):
    return bool(_DRIVE_PREFIX.match(path))


def _is_absolute(path):
    return path.startswith('/') or _has_drive(path)


def _real(path):
    # os.path.realpath is string-based here; no file is opened. Drive-prefixed
    # paths are kept raw because this process runs on POSIX in the test suite.
    if _has_drive(path):
        return path
    return os.path.realpath(path).replace('\\', '/')


def _trim(path):
    if len(path) > 1 and path.endswith('/'):
        return path.rstrip('/')
    return path


def _basename(path):
    return posixpath.basename(_trim(path))


def _inside(candidate, root):
    if not candidate or not root:
        return False
    try:
        return posixpath.commonpath([candidate, root]) == root
    except ValueError:  # mixed absolute/relative or different drives
        return False


def _collapse(value):
    """Strip './', drop '.' segments, and contain escaping '..' segments.

    A '..' that stays inside the repository is preserved verbatim: scanner
    output can legitimately contain such strings, and silently rewriting them
    would also remove a leading CSV-danger character that the export layer is
    responsible for neutralising.
    """
    segments = []
    depth = 0
    for segment in value.split('/'):
        if segment in ('', '.'):
            continue
        if segment == '..':
            if depth == 0:
                return _basename(value)
            depth -= 1
            segments.append(segment)
        else:
            segments.append(segment)
            depth += 1
    return '/'.join(segments) or '.'


def relativize_path(path, repo_root):
    """
    Return a scanner location as a path relative to the repository root.

    The function performs no filesystem access other than os.path.realpath on
    the supplied strings. Absolute paths outside the repository are reduced to
    their basename with a warning, so a server-side clone directory can never
    be written into the database or an export.
    """
    if path is None:
        return ''
    if not isinstance(path, str) or path == '':
        return path

    value = _as_posix(path)

    if not _is_absolute(value):
        return _collapse(value)

    raw_path = _trim(value)
    raw_root = _trim(_as_posix(repo_root)) if isinstance(repo_root, str) else ''
    real_path = _trim(_real(value))
    real_root = _trim(_real(raw_root)) if raw_root else ''

    for candidate, root in ((raw_path, raw_root),
                            (real_path, real_root),
                            (raw_path, real_root),
                            (real_path, raw_root)):
        if _inside(candidate, root):
            return _collapse(posixpath.relpath(candidate, root))

    logger.warning(
        '[PATHS] Absolute finding path outside the repository root; '
        'storing the basename only.'
    )
    return _basename(raw_path)
