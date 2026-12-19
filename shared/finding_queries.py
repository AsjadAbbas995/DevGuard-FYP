"""Patch 21: one shared canonical-findings filter.

A duplicate row is retained for auditability, but it describes the same
underlying problem as its survivor.  Every user-facing count, list, chart and
export therefore works on *canonical* findings only: rows whose
``duplicate_of_id`` is NULL.

``canonical_findings`` deliberately accepts either a SQLAlchemy query or a
plain iterable of Finding objects.  Routes and access helpers pass queries so
the filter executes in SQL; the worker and exporters pass already-loaded lists
and get the same policy without a second query.  The helper is idempotent.
"""
from shared.models import Finding


def canonical_findings(findings):
    """Return findings with duplicates removed.

    Parameters
    ----------
    findings:
        A SQLAlchemy query whose primary entity is ``Finding``, or any
        iterable of Finding objects.

    Returns
    -------
    The same query with ``duplicate_of_id IS NULL`` added (SQL case), or a
    new list containing only canonical rows (list case).  A query is never
    mutated in place.
    """
    if hasattr(findings, 'filter') and hasattr(findings, 'filter_by'):
        return findings.filter(Finding.duplicate_of_id.is_(None))
    return [finding for finding in findings
            if getattr(finding, 'duplicate_of_id', None) is None]
