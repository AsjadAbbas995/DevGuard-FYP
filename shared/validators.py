"""
Input validation helpers for untrusted data (GitHub webhook payloads).

Everything that comes from a webhook request is untrusted until it has
passed through this module. Nothing here touches the database or the
network, so it is safe to call from the request handler, the worker and
the Jinja templates.
"""
import re
from urllib.parse import urlsplit

# GitHub user / organization names: alphanumeric or single hyphens, max 39.
_OWNER_RE = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})')

# GitHub repository names: letters, digits, '.', '_' and '-', max 100.
# (".github" is a legitimate repository name, so a leading dot is allowed;
# "." and ".." are rejected separately.)
_REPO_RE = re.compile(r'[A-Za-z0-9._-]{1,100}')

_SHA_RE = re.compile(r'[0-9a-f]{40}')

_GITHUB_PREFIX = 'https://github.com/'

# Fixed, user-facing error for the dashboard add form. It never echoes input.
REPO_URL_ERROR = (
    'Enter a public GitHub repository URL, '
    'e.g. https://github.com/owner/repo.'
)


def validate_repo_name(name):
    """
    Return the repository name if it is a valid GitHub repository name,
    otherwise None.
    """
    if not isinstance(name, str):
        return None
    if name in ('.', '..'):
        return None
    if not _REPO_RE.fullmatch(name):
        return None
    return name


def parse_github_clone_url(url):
    """
    Strictly parse a GitHub HTTPS clone URL.

    Accepted shape (and nothing else):
        https://github.com/<owner>/<repo>.git
        https://github.com/<owner>/<repo>          (".git" is optional)

    Rejected: other schemes (http, ssh, file, git, javascript ...), other
    hosts, URL credentials, ports, query strings, fragments, percent
    encoding, backslashes, whitespace/control characters, extra path
    segments, trailing slashes and local filesystem paths.

    Returns (owner, repo) on success, or None.
    """
    if not isinstance(url, str) or not url or len(url) > 300:
        return None

    # Plain printable ASCII only: no whitespace, control chars, unicode tricks.
    if not all(0x21 <= ord(c) <= 0x7E for c in url):
        return None

    if not url.startswith(_GITHUB_PREFIX):
        return None
    if any(c in url for c in ('%', '\\', '?', '#', '@', ';')):
        return None

    path = url[len(_GITHUB_PREFIX):]
    parts = path.split('/')
    if len(parts) != 2:
        return None

    owner, repo = parts
    if repo.endswith('.git'):
        repo = repo[:-4]

    if not _OWNER_RE.fullmatch(owner):
        return None
    if validate_repo_name(repo) is None:
        return None

    # Belt and braces: the stdlib parser must agree about the host and
    # must see no credentials or port.
    try:
        parts_ = urlsplit(url)
        if (parts_.scheme != 'https' or parts_.hostname != 'github.com'
                or parts_.username or parts_.password or parts_.port):
            return None
    except ValueError:
        return None

    return owner, repo


def validate_clone_url(url):
    """
    Return the canonical clone URL (`https://github.com/<owner>/<repo>.git`)
    if `url` is an acceptable GitHub HTTPS clone URL, otherwise None.

    The canonical form always ends with ".git", which is what GitHub itself
    sends, so repositories that were already stored keep matching.
    """
    parsed = parse_github_clone_url(url)
    if parsed is None:
        return None
    owner, repo = parsed
    return f'{_GITHUB_PREFIX}{owner}/{repo}.git'


def normalise_github_repo_url(value):
    """
    Normalise a URL typed into the dashboard add form.

    Returns (clean_url, repo_name, error). On success `clean_url` is the
    canonical `https://github.com/<owner>/<repo>.git` form and `error` is
    None; on failure both values are None and `error` is a fixed, safe
    message. Surrounding whitespace, an optional trailing '/' and an
    optional '.git' suffix are accepted; everything else is delegated to
    the existing strict parser so there is only one set of URL rules.
    """
    if not isinstance(value, str):
        return None, None, REPO_URL_ERROR

    candidate = value.strip()
    if not candidate or len(value) > 300 or len(candidate) > 300:
        return None, None, REPO_URL_ERROR

    # A single trailing slash is the only form difference we forgive.
    if candidate.endswith('/'):
        candidate = candidate[:-1]

    clean_url = validate_clone_url(candidate)
    if clean_url is None:
        return None, None, REPO_URL_ERROR

    _, repo_name = parse_github_clone_url(clean_url)
    return clean_url, repo_name, None


def is_safe_github_url(url):
    """
    True only if `url` is a validated GitHub HTTPS repository URL.
    Used by the template layer to decide whether a stored value may be
    rendered as a clickable link.
    """
    return parse_github_clone_url(url) is not None


def validate_commit_hash(value):
    """
    Return the lower-case 40-hex commit id, or None.

    The all-zero id is rejected: GitHub uses it as the "null" commit for a
    created/deleted ref, so it never identifies a commit that can be scanned.
    """
    if not isinstance(value, str):
        return None
    value = value.strip().lower()
    if not _SHA_RE.fullmatch(value) or value == '0' * 40:
        return None
    return value


def validate_push_payload(payload):
    """
    Validate the parts of a GitHub `push` payload that DevGuard uses.

    Returns (clean, error):
      clean = {'repo_name', 'repo_url', 'commit_hash', 'branch'}  on success
      error = short, safe-to-return message on failure (clean is None)

    The returned values are the only ones the rest of the pipeline may use.
    Error messages never echo attacker-supplied values.
    """
    if not isinstance(payload, dict):
        return None, 'Payload must be a JSON object'

    repository = payload.get('repository')
    if not isinstance(repository, dict):
        return None, 'Missing repository information'

    repo_name = validate_repo_name(repository.get('name'))
    if repo_name is None:
        return None, 'Invalid repository name'

    repo_url = validate_clone_url(repository.get('clone_url'))
    if repo_url is None:
        return None, 'Invalid clone URL: only https://github.com/<owner>/<repo>.git is accepted'

    # The name must agree with the URL it came with.
    _, url_repo = parse_github_clone_url(repo_url)
    if url_repo.lower() != repo_name.lower():
        return None, 'Repository name does not match clone URL'

    commit_hash = validate_commit_hash(payload.get('after'))
    if commit_hash is None:
        return None, 'Invalid commit hash'

    ref = payload.get('ref', '')
    if not isinstance(ref, str) or len(ref) > 255:
        return None, 'Invalid ref'
    branch = ref[len('refs/heads/'):] if ref.startswith('refs/heads/') else ref

    return {
        'repo_name': repo_name,
        'repo_url': repo_url,
        'commit_hash': commit_hash,
        'branch': branch,
    }, None
