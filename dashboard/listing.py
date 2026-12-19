"""Pure helpers for the read-only Scans and Findings listings.

No Flask or SQLAlchemy imports here: these functions are unit-testable on
their own and never perform I/O. Untrusted query-string values are reduced
to small, predictable values before a route uses them.
"""


def parse_int(value, default, lo, hi):
    """Return an int in [lo, hi], silently falling back to ``default``.

    Malformed, empty and oversized values never raise. Values outside the
    range are clamped rather than discarded.
    """
    try:
        if isinstance(value, bool):
            return default
        parsed = int(str(value).strip())
    except (TypeError, ValueError, OverflowError):
        return default
    if lo <= parsed <= hi:
        return parsed
    if parsed < lo:
        return lo
    return hi


def choose(value, allowed, default):
    """Accept only a member of ``allowed``; otherwise return ``default``."""
    if isinstance(value, (str, int)) and value in allowed:
        return value
    return default


def escape_like(text):
    """Escape LIKE/ILIKE metacharacters for use with ``escape='\\'``.

    The backslash is escaped first so that a literal backslash in the user's
    input cannot turn the following character into a wildcard.
    """
    return (str(text)
            .replace('\\', '\\\\')
            .replace('%', '\\%')
            .replace('_', '\\_'))


def build_page_window(page, pages):
    """Short page list with ``None`` markers for elided ranges."""
    if pages <= 1:
        return [1]
    keep = {1, pages, page - 1, page, page + 1}
    numbers = sorted(n for n in keep if 1 <= n <= pages)
    result = []
    previous = None
    for number in numbers:
        if previous is not None and number - previous > 1:
            result.append(None)
        result.append(number)
        previous = number
    return result
