"""Regression test for stray text nodes in the scans table rows."""
from html.parser import HTMLParser

from tests.test_dgc01_corrections import login, seed_scan
from tests.test_scanner_outcomes import app  # noqa: F401 - shared fixture


class _RowTextParser(HTMLParser):
    """Find non-whitespace text before a row's first td/th cell."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.offenders = []
        self.data_rows = 0
        self._in_row = False
        self._seen_cell = False
        self._counted_row = False

    def handle_starttag(self, tag, attrs):
        if tag == 'tr':
            self._in_row = True
            self._seen_cell = False
            self._counted_row = False
        elif self._in_row and tag in ('td', 'th'):
            self._seen_cell = True
            if tag == 'td' and not self._counted_row:
                self.data_rows += 1
                self._counted_row = True

    def handle_endtag(self, tag):
        if tag == 'tr':
            self._in_row = False
            self._seen_cell = False

    def handle_data(self, data):
        if self._in_row and not self._seen_cell and data.strip():
            self.offenders.append(data.strip())


def test_scans_rows_have_no_stray_text_before_first_cell(app):
    seed_scan(app, 'completed', 0, score=9, repo='repo-one')
    seed_scan(app, 'failed', -1, repo='repo-two')

    response = login(app).get('/scans')
    assert response.status_code == 200

    parser = _RowTextParser()
    parser.feed(response.get_data(as_text=True))

    assert parser.data_rows >= 2
    assert parser.offenders == []
