"""
Explicit per-scanner outcomes (DG-C01).

A scanner is SUCCESS only if it ran to completion AND its output was
parsed. An empty findings list is only meaningful for a SUCCESS outcome.
Every other status means "we do not know whether the code is clean".
"""
from dataclasses import dataclass, field
from typing import List, Optional

SUCCESS       = 'success'
FAILED        = 'failed'
TIMEOUT       = 'timeout'
NOT_INSTALLED = 'not_installed'
SKIPPED       = 'skipped'       # disabled in the repo configuration
PARSE_FAILED  = 'parse_failed'
NOT_APPLICABLE = 'not_applicable'  # no detected language this scanner supports

ALL_STATUSES = (SUCCESS, FAILED, TIMEOUT, NOT_INSTALLED, SKIPPED,
                PARSE_FAILED, NOT_APPLICABLE)

MAX_ERROR_CHARS = 1000


def clean_text(value, limit=MAX_ERROR_CHARS):
    """Bounded, NUL-free text (PostgreSQL rejects NUL bytes in text)."""
    if value is None:
        return None
    text = str(value).replace('\x00', '')
    return text[:limit]


@dataclass
class ScannerOutcome:
    scanner:          str
    status:           str
    findings:         List[dict] = field(default_factory=list)  # raw
    error:            Optional[str] = None
    exit_code:        Optional[int] = None
    duration_seconds: Optional[float] = None

    def __post_init__(self):
        if self.status not in ALL_STATUSES:
            raise ValueError(f'unknown scanner status: {self.status!r}')
        self.error = clean_text(self.error)
        if self.status != SUCCESS:
            # Findings from a scanner that did not succeed are never trusted.
            self.findings = []

    @property
    def ok(self):
        return self.status == SUCCESS
