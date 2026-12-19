"""Canonical CWE normalization for DevGuard.

The function is deterministic, side-effect-free, and never raises for hostile
or malformed input. It is strict: one malformed member makes the whole input
malformed, so a scanner cannot silently contribute a partial CWE list.
"""
from __future__ import annotations

import re

_CWE_RE = re.compile(r"^(?:CWE-)?(\d{1,6})(?::.*)?$", re.IGNORECASE)


def _coerce_text(value):
    """Return a best-effort string, or None when the value is hostile."""
    if isinstance(value, (str, bytes, bytearray)):
        try:
            if isinstance(value, (bytes, bytearray)):
                return value.decode("utf-8", errors="ignore")
            return value
        except Exception:
            return None
    try:
        return str(value)
    except Exception:
        return None


def _parse_one(value):
    """Return a set of CWE numbers, or None when this value is malformed."""
    if value is None or isinstance(value, bool):
        return None

    if isinstance(value, dict):
        # Only {"id": 78} / {"id": "CWE-78"} shapes are accepted. Nested
        # containers and other objects are malformed.
        if "id" not in value:
            return None
        inner = value.get("id")
        if not isinstance(inner, (str, bytes, bytearray, int)) or isinstance(inner, bool):
            return None
        return _parse_one(inner)

    if isinstance(value, (list, tuple, set, frozenset)):
        items = list(value)
        if not items:
            return None
        found = set()
        for item in items:
            parsed = _parse_one(item)
            if parsed is None:
                return None
            found.update(parsed)
        return found or None

    if isinstance(value, int):
        number = value
    else:
        text = _coerce_text(value)
        if text is None:
            return None
        text = text.strip()
        if not text:
            return None
        # A stored canonical list is itself valid input. Every member must be
        # valid; an empty or malformed member rejects the whole value.
        parts = text.split(',') if ',' in text else [text]
        found = set()
        for part in parts:
            match = _CWE_RE.match(part.strip())
            if match is None:
                return None
            try:
                found.add(int(match.group(1)))
            except Exception:
                return None
        if not found:
            return None
        return {number for number in found if 0 < number <= 999999} or None

    if isinstance(number, bool) or number <= 0 or number > 999999:
        return None
    return {number}


def normalize_cwe(value):
    """Normalize CWE identifiers to a canonical comma-separated string.

    Accepts "CWE-78", "CWE-78: desc", 78, "78", list/tuple of these, or
    {"id": 78} / {"id": "CWE-78"}. Returns sorted unique canonical IDs like
    "CWE-78,CWE-89", or None for malformed/empty/hostile input. Never raises.
    """
    try:
        found = _parse_one(value)
        if not found:
            return None
        return ",".join(f"CWE-{number}" for number in sorted(found))
    except Exception:
        return None
