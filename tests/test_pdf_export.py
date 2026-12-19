"""PDF export honesty and clean layout: coverage, escaping, full finding text.

The tests read the PDF content stream with pageCompression disabled (the
same technique as tests/test_file_paths.py) instead of depending on an
external PDF utility. No PDF reader library is installed in the test venv,
so the %PDF/%%EOF bytes and the /Type /Page objects are checked directly.

Patch 26: the findings table is a two-row block per finding (Row A columns,
Row B full message), so the old fixed 7-tokens-per-row helpers are replaced
with structure-aware helpers. Every earlier behavioural assertion is kept.
"""
import re
from datetime import datetime

import pytest
from reportlab import rl_config

from dashboard.exports import COVERAGE_LABELS, POSTURE_SCORE_NOTE
from shared.schema import MESSAGES, SchemaUpgradeError
from tests.test_dgc01_corrections import login
from tests.test_scanner_outcomes import app  # noqa: F401  (shared fixture)

NOW = datetime(2026, 11, 1, 12, 0)
TOKEN_RE = re.compile(r'\(((?:\\.|[^()\\])*)\) Tj')
SEV_LEVELS = ('Critical', 'High', 'Medium', 'Low')
SCORE_RE = re.compile(r'^\s*\(.*\)$')
LINE_RE = re.compile(r'^\s*Line\s+\d+\s*$')


@pytest.fixture(autouse=True)
def uncompressed_pdf(monkeypatch):
    monkeypatch.setattr(rl_config, 'pageCompression', 0)


def make_scan(app, status, runs=(), findings=(), score=None):
    """Insert a scan directly; mirrors the seed helpers in the other suites."""
    from shared.models import (Repo, Scan, Finding, PostureScore,
                               ScanScannerRun, db)
    with app.app_context():
        repo = Repo.query.filter_by(name='pdf-test-repo').first()
        if not repo:
            repo = Repo(name='pdf-test-repo',
                        github_url='https://github.com/o/pdf-test-repo.git')
            db.session.add(repo)
            db.session.commit()
        scan = Scan(repo_id=repo.id, commit_hash='abcdef1234567890',
                    status=status, started_at=NOW,
                    completed_at=NOW.replace(minute=5))
        db.session.add(scan)
        db.session.commit()
        for name, state, retained, raw, error in runs:
            db.session.add(ScanScannerRun(
                scan_id=scan.id, scanner=name, status=state,
                finding_count=retained, raw_finding_count=raw,
                error_message=error))
        for spec in findings:
            if len(spec) == 5:      # legacy 5-tuple keeps its old line=1 seed
                tool, rule, path, message, severity = spec
                line = 1
            else:                   # tool, rule, line, path, message, severity
                tool, rule, line, path, message, severity = spec
            db.session.add(Finding(
                scan_id=scan.id, tool=tool, rule_id=rule, file_path=path,
                line_number=line, message=message, raw_severity='ERROR',
                normalized_severity=severity, confidence_label='Confirmed',
                confidence_score=9.0))
        if score is not None:
            db.session.add(PostureScore(scan_id=scan.id, repo_id=repo.id,
                                        score=score))
        db.session.commit()
        return scan.id


def pdf(client, scan_id):
    resp = client.get(f'/export/pdf/{scan_id}')
    assert resp.status_code == 200
    data = resp.get_data()
    assert data.startswith(b'%PDF-') and b'%%EOF' in data
    return resp


def tokens(resp):
    """Text strings in content-stream order, with PDF escaping undone."""
    raw = resp.get_data().decode('latin-1')
    return [re.sub(r'\\([()\\])', r'\1', m.group(1))
            for m in TOKEN_RE.finditer(raw)]


def text(resp):
    return ' '.join(tokens(resp))


def stream_text(resp):
    """Join Tj runs with no separator: CJK-wrapped Paragraph lines rejoin."""
    return ''.join(tokens(resp))


def scanner_tokens(resp):
    toks = tokens(resp)
    start = toks.index('Scanner Results')
    end = toks.index('Severity Breakdown')
    return toks[start + 1:end]


def scanner_row(resp, name, all_names):
    toks = scanner_tokens(resp)
    assert toks[:5] == ['Scanner', 'Status', 'Retained findings',
                        'Raw findings', 'Error']
    i = toks.index(name.upper(), 5)
    names = {n.upper() for n in all_names}
    j = i + 4                       # name, status, retained, raw
    error = []
    while j < len(toks) and toks[j].upper() not in names:
        error.append(toks[j])
        j += 1
    return {
        'status': toks[i + 1],
        'retained': toks[i + 2],
        'raw': toks[i + 3],
        'error': ' '.join(error),
    }


SUCCESS_RUNS = ['semgrep', 'trivy', 'gitleaks']


def warning_tokens(resp):
    """Tokens between the subtitle and the Scan Summary heading."""
    toks = tokens(resp)
    start = toks.index('DevGuard Security Report') + 2  # skip subtitle
    return toks[start:toks.index('Scan Summary')]


# ── Patch 26: structure-aware findings helpers ────────────────────────

FINDINGS_HEADER = ['Severity', 'Tool', 'Confidence', 'Rule', 'File']
SCANNER_HEADER = ['Scanner', 'Status', 'Retained findings',
                  'Raw findings', 'Error']


def _page_noise(token):
    return (token.startswith('Generated by DevGuard')
            or re.fullmatch(r'Page \d+', token) is not None)


def _new_finding(toks, i):
    return (toks[i] in SEV_LEVELS and i + 1 < len(toks)
            and SCORE_RE.match(toks[i + 1]) is not None)


def finding_section(resp):
    """All tokens after 'Findings Detail', minus footers and repeated headers."""
    toks = tokens(resp)
    section = [t for t in toks[toks.index('Findings Detail') + 1:]
               if not _page_noise(t) and t.strip()]
    stripped = []
    i = 0
    while i < len(section):
        if section[i:i + len(FINDINGS_HEADER)] == FINDINGS_HEADER:
            i += len(FINDINGS_HEADER)
            continue
        stripped.append(section[i])
        i += 1
    return stripped


def finding_rows(resp):
    """Row A + Row B for every finding, parsed by the written level/score pair."""
    toks = finding_section(resp)
    rows = []
    i = 0
    while i < len(toks):
        if not _new_finding(toks, i):
            i += 1
            continue
        level, score = toks[i], toks[i + 1].strip()
        i += 2
        tool, confidence, rule, path = toks[i:i + 4]
        i += 4
        line = None
        if i < len(toks) and LINE_RE.match(toks[i]):
            line = toks[i].strip().split()[-1]
            i += 1
        message = []
        while i < len(toks) and not _new_finding(toks, i):
            message.append(toks[i])
            i += 1
        rows.append({
            'Severity': level, 'Score': score, 'Tool': tool,
            'Confidence': confidence, 'Rule': rule, 'File': path,
            'Line': line, 'Message': ' '.join(message),
        })
    return rows


def breakdown_counts(resp):
    toks = tokens(resp)
    section = [t for t in toks[toks.index('Severity Breakdown') + 1:
                               toks.index('Findings Detail')]
               if not _page_noise(t)]
    assert section[:3] == ['Severity Level', 'Score Range', 'Count']
    body = section[3:]
    assert len(body) % 3 == 0
    return {body[i]: body[i + 2] for i in range(0, len(body), 3)}


def page_count(resp):
    return len(re.findall(rb'/Type\s*/Page\b', resp.get_data()))


STREAM_RE = re.compile(r'stream\r?\n(.*?)\r?\nendstream', re.S)


def page_tokens(resp):
    """Content-stream tokens per page (pageCompression is disabled above)."""
    pages = []
    for body in STREAM_RE.findall(resp.get_data().decode('latin-1')):
        toks = [re.sub(r'\\([()\\])', r'\1', m.group(1))
                for m in TOKEN_RE.finditer(body)]
        if toks:
            pages.append(toks)
    return pages


def page_texts(resp):
    return [''.join(page) for page in page_tokens(resp)]


def header_count(toks, header=FINDINGS_HEADER):
    return sum(1 for i in range(len(toks) - len(header) + 1)
               if toks[i:i + len(header)] == header)


def has_finding_row(page):
    # The severity Paragraph renders the &nbsp; between level and score as a
    # standalone whitespace token, so ignore blank tokens before matching.
    clean = [t for t in page if t.strip()]
    return any(_new_finding(clean, i) for i in range(len(clean)))


# ── Coverage, counts and scanner results ──────────────────────────────

def test_completed_pdf_has_no_coverage_warning_and_real_counts(app):
    sid = make_scan(app, 'completed', score=8.4,
                    runs=[('semgrep', 'success', 17, 43, None),
                          ('trivy', 'success', 2, 9, None),
                          ('gitleaks', 'success', 0, 6, None)])
    resp = pdf(login(app), sid)
    toks = tokens(resp)
    assert 'COMPLETE' not in toks
    assert 'Scanner Results' in toks and 'Status' in scanner_tokens(resp)
    row = scanner_row(resp, 'semgrep', SUCCESS_RUNS)
    assert (row['status'], row['retained'], row['raw']) == ('success', '17', '43')
    assert scanner_row(resp, 'trivy', SUCCESS_RUNS)['raw'] == '9'
    assert '8.4/10' in toks
    assert 'Total Findings' in toks


def test_partial_pdf_warns_names_error_and_has_no_score(app):
    sid = make_scan(
        app, 'partial', score=9.9,
        runs=[('semgrep', 'success', 1, 3, None),
              ('trivy', 'timeout', 0, None, 'timed out after 300s'),
              ('gitleaks', 'success', 0, 0, None)],
        findings=[('semgrep', 'RULE-1', 'a.py', 'injection', 9.5)])
    resp = pdf(login(app), sid)
    body = text(resp)
    assert 'PARTIAL - INCOMPLETE SCANNER COVERAGE' in body
    assert 'NOT A COMPLETE ASSESSMENT' in body
    assert 'Scan Summary' in tokens(resp)
    assert body.index('PARTIAL') < body.index('Scan Summary')
    assert 'timed out after 300s' in body
    assert scanner_row(resp, 'trivy', SUCCESS_RUNS) == {
        'status': 'timeout', 'retained': '-', 'raw': '-',
        'error': 'timed out after 300s'}
    assert 'N/A (scan not complete)' in body
    assert '9.9' not in body                 # stray score never shown
    assert 'Findings listed' in tokens(resp) and '(incomplete scan)' in body


def test_failed_pdf_with_rows_warns_and_never_scores(app):
    sid = make_scan(app, 'failed', score=3.3, runs=[
        ('semgrep', 'not_installed', 0, None, 'semgrep missing'),
        ('trivy', 'not_installed', 0, None, 'trivy missing'),
        ('gitleaks', 'not_installed', 0, None, 'gitleaks missing')])
    resp = pdf(login(app), sid)
    body = text(resp)
    assert 'FAILED - NOT A VALID ASSESSMENT' in body
    assert scanner_row(resp, 'semgrep', SUCCESS_RUNS)['error'] == 'semgrep missing'
    assert all(scanner_row(resp, n, SUCCESS_RUNS)['retained'] == '-'
               for n in SUCCESS_RUNS)
    assert 'N/A (scan not complete)' in body
    assert '3.3' not in body
    assert 'Findings listed' in tokens(resp)


def test_failed_pdf_without_rows_says_so(app):
    sid = make_scan(app, 'failed', score=1.1)
    resp = pdf(login(app), sid)
    body = text(resp)
    assert 'FAILED - NOT A VALID ASSESSMENT' in body
    assert 'No per-scanner results were recorded for this scan.' in body
    assert 'Scanner' not in scanner_tokens(resp)
    assert 'N/A (scan not complete)' in body
    assert '1.1' not in body


def test_legacy_null_raw_count_is_unknown_not_zero(app):
    sid = make_scan(app, 'completed',
                    runs=[('semgrep', 'success', 1, None, None)])
    row = scanner_row(pdf(login(app), sid), 'semgrep', SUCCESS_RUNS)
    assert row['status'] == 'success'
    assert row['retained'] == 'unknown' and row['raw'] == 'unknown'
    assert '0' not in (row['retained'], row['raw'])


def test_grype_appears_in_scanner_results_when_present(app):
    sid = make_scan(app, 'completed', runs=[
        ('grype', 'success', 3, 5, None),
        ('semgrep', 'success', 1, 2, None)])
    toks = scanner_tokens(pdf(login(app), sid))
    assert toks[:5] == SCANNER_HEADER
    assert 'GRYPE' in toks
    i = toks.index('GRYPE')
    assert toks[i + 1:i + 4] == ['success', '3', '5']


def test_scanner_rows_unavailable_shows_safe_notice_only(app, monkeypatch):
    import shared.schema as schema
    sid = make_scan(app, 'completed')

    def broken(db):
        raise SchemaUpgradeError('schema_mismatch') from Exception(
            'credential=SUPER_SECRET_TOKEN_DO_NOT_SHOW')

    monkeypatch.setattr(schema, 'ensure_schema', broken)
    resp = pdf(login(app), sid)
    body = text(resp)
    assert MESSAGES['schema_mismatch'] in body
    assert 'SUPER_SECRET_TOKEN_DO_NOT_SHOW' not in body
    assert 'credential=' not in body


def test_untrusted_markup_stays_literal_in_error_and_finding(app):
    markup = '<b>x</b> & <font color="red">y <img src="x"/> <para>'
    sid = make_scan(
        app, 'completed',
        runs=[('semgrep', 'failed', 0, None, markup)],
        findings=[('semgrep', 'RULE-X', 'a.py', markup, 8.5)])
    resp = pdf(login(app), sid)
    body = text(resp)
    assert '<b>x</b>' in body
    assert '<font color="red">' in body
    assert '<img src="x"/>' in body
    assert '<para>' in body
    assert '&amp;' in body or '&' in body
    assert scanner_row(resp, 'semgrep', SUCCESS_RUNS)['retained'] == '-'


@pytest.mark.parametrize('status,marker', [
    ('completed', ''),
    ('partial', '_PARTIAL'),
    ('failed', '_FAILED'),
])
def test_pdf_filename_matches_csv_marker(app, status, marker):
    sid = make_scan(app, status)
    disp = pdf(login(app), sid).headers['Content-Disposition']
    assert disp == (
        f'attachment; filename="devguard_report_{sid}_20261101{marker}.pdf"')


def test_long_error_wraps_with_bounded_page_count(app):
    sid = make_scan(app, 'failed', runs=[
        ('semgrep', 'not_installed', 0, None,
         ('error detail that must wrap ' * 120) + 'x' * 300)])
    resp = pdf(login(app), sid)
    raw = resp.get_data()
    pages = len(re.findall(rb'/Type\s*/Page\b', raw))
    assert 1 <= pages <= 4, f'unexpected page count: {pages}'
    assert 'error detail that must wrap' in text(resp)


# ── Incomplete statuses ───────────────────────────────────────────────

def test_running_pdf_is_incomplete_and_filename_matches_csv(app):
    client = login(app)
    sid = make_scan(app, 'running', score=9.9, findings=[
        ('semgrep', 'py.sqli', 3, 'app.py', 'sql injection', 8.5)])
    resp = pdf(client, sid)
    body = text(resp)
    assert COVERAGE_LABELS['running'] in body
    assert warning_tokens(resp)[0] == COVERAGE_LABELS['running']
    assert body.index('IN PROGRESS') < body.index('Scan Summary')
    assert 'N/A (scan not complete)' in body and '9.9' not in body
    assert 'Findings listed' in tokens(resp) and '(incomplete scan)' in body
    pdf_disp = resp.headers['Content-Disposition']
    csv_disp = client.get(f'/export/csv/{sid}').headers['Content-Disposition']
    assert '_RUNNING' in pdf_disp and '_RUNNING' in csv_disp
    assert pdf_disp == (csv_disp
                        .replace('devguard_scan', 'devguard_report')
                        .replace('.csv', '.pdf'))


def test_unknown_status_fallback_is_escaped_and_matches_csv_marker(app):
    client = login(app)
    status = 'weird<b>x</b>'
    sid = make_scan(app, status, score=7.7)
    resp = pdf(client, sid)
    warn = warning_tokens(resp)
    assert warn[0].startswith('UNKNOWN STATUS')
    assert 'NOT A COMPLETE ASSESSMENT' in ' '.join(warn)
    assert '<' in warn and 'b' in warn and '/b' in warn
    assert any('<b>x</b>' in t for t in tokens(resp))
    assert 'N/A (scan not complete)' in text(resp)
    pdf_disp = resp.headers['Content-Disposition']
    csv_disp = client.get(f'/export/csv/{sid}').headers['Content-Disposition']
    assert pdf_disp == (csv_disp
                        .replace('devguard_scan', 'devguard_report')
                        .replace('.csv', '.pdf'))


def test_completed_pdf_has_scan_id_score_and_formula_note(app):
    sid = make_scan(app, 'completed', score=8.4,
                    runs=[('semgrep', 'success', 1, 1, None)],
                    findings=[('semgrep', 'py.sqli', 3, 'a.py', 'm', 8.5)])
    resp = pdf(login(app), sid)
    toks = tokens(resp)
    body = text(resp)
    assert warning_tokens(resp) == []
    assert '8.4/10' in toks
    assert POSTURE_SCORE_NOTE in body
    assert body.index('8.4/10') < body.index('Score starts')
    assert body.index('Score starts') < body.index('Scanner Results')
    i = toks.index('Scan ID')
    assert toks[i + 1] == str(sid)


@pytest.mark.parametrize('status', ['partial', 'failed', 'running', 'weird'])
def test_score_formula_note_only_on_completed_with_score(app, status):
    sid = make_scan(app, status, score=8.4)
    assert POSTURE_SCORE_NOTE not in text(pdf(login(app), sid))


# ── Findings detail ───────────────────────────────────────────────────

def test_findings_table_has_line_and_rule_in_correct_positions(app):
    sid = make_scan(
        app, 'completed',
        runs=[('semgrep', 'success', 2, 2, None),
              ('trivy', 'success', 1, 1, None)],
        findings=[
            ('semgrep', 'RULE-ALPHA', 42, 'same.py', 'first message', 8.5),
            ('semgrep', 'RULE-BETA', 87, 'same.py', 'second message', 8.5),
            ('trivy', 'CVE-2026-9999', None, 'flask',
             'dependency issue', 7.5)])
    rows = finding_rows(pdf(login(app), sid))
    assert len(rows) == 3
    assert [r['Tool'] for r in rows] == ['SEMGREP', 'SEMGREP', 'TRIVY']
    assert [r['Line'] for r in rows] == ['42', '87', None]
    assert [r['Rule'] for r in rows] == [
        'RULE-ALPHA', 'RULE-BETA', 'CVE-2026-9999']
    assert rows[1]['File'] == 'same.py'
    assert [r['Message'] for r in rows] == [
        'first message', 'second message', 'dependency issue']


# Unique chunks (not a repeating phrase) so the assertion that text past the
# 1000-character cap is absent cannot pass by coincidence.
LONG_MESSAGE = ''.join(
    f'chunk {i:04d} must be preserved ' for i in range(60))  # 1800 chars
LONG_PATH = ('/srv/repositories/' + 'a' * 300 + '/critical_file.py')
def test_long_message_is_full_up_to_1000_then_dots(app):
    sid = make_scan(app, 'completed', findings=[
        ('semgrep', 'RULE-LONG', 5, 'a.py', LONG_MESSAGE, 8.5)])
    client = login(app)
    resp = pdf(client, sid)
    # ReportLab wraps long paragraphs at word boundaries; the content stream
    # re-joins wrapped lines without the separating space. Compare with all
    # whitespace removed so this still proves the full text is present.
    def squash(value):
        return re.sub(r'\s+', '', value)

    body = squash(stream_text(resp))
    assert squash(LONG_MESSAGE[:1000]) in body, 'first 1000 chars'
    assert '...' in body
    assert squash(LONG_MESSAGE[1000:]) not in body, 'text past 1000 cut'
    assert page_count(resp) <= 3
    # The CSV is still complete.
    assert LONG_MESSAGE in client.get(f'/export/csv/{sid}').get_data(as_text=True)


def test_long_path_keeps_the_end_file_name(app):
    sid = make_scan(app, 'completed', findings=[
        ('semgrep', 'RULE-PATH', 5, LONG_PATH, 'm', 8.5)])
    body = stream_text(pdf(login(app), sid))
    assert 'critical_file.py' in body
    assert '...' in body
    assert LONG_PATH[:12] not in body, 'the start of an overlong path is dropped'


def test_long_rule_ids_sharing_a_prefix_render_distinctly(app):
    resp = pdf(login(app), make_scan(app, 'completed', findings=[
        ('semgrep', LONG_RULE_A, 1, 'a.py', 'm1', 8.5),
        ('semgrep', LONG_RULE_B, 2, 'a.py', 'm2', 8.5),
        ('trivy', 'CVE-2026-1234', None, 'flask', 'm3', 5.3)]))
    body = stream_text(resp)
    assert LONG_RULE_A in body and LONG_RULE_B in body
    assert LONG_RULE_A != LONG_RULE_B
    assert 'CVE-2026-1234' in body


def test_markup_in_rule_path_and_message_stays_literal(app):
    sid = make_scan(app, 'completed', findings=[
        ('semgrep', '<b>R</b>&x', 4, '<img src="x"/>a.py',
         '<para> & <b>m</b>', 8.5)])
    resp = pdf(login(app), sid)
    row = finding_rows(resp)[0]
    assert row['Rule'] == '<b>R</b>&x'
    assert row['File'] == '<img src="x"/>a.py'
    assert row['Message'] == '<para> &amp; <b>m</b>' or (
        row['Message'] == '<para> & <b>m</b>')
    body = text(resp)
    assert '<para>' in body and '<b>m</b>' in body
    assert '&lt;b&gt;' not in body


def test_control_characters_are_stripped_from_all_untrusted_cells(app):
    sid = make_scan(app, 'completed', findings=[
        ('semgrep', 'RU\x00LE\x01', 4, 'a\x02.py', 'me\x03ssage', 8.5)])
    body = stream_text(pdf(login(app), sid))
    assert '\x00' not in body and '\x01' not in body
    assert '\x02' not in body and '\x03' not in body
    assert 'RULE' in body and 'a.py' in body and 'message' in body


def test_sixty_findings_keep_a_bounded_page_count(app):
    findings = [
        ('semgrep', f'RULE-{i}', i + 1, 'many.py', f'message {i}', 8.5)
        for i in range(60)
    ]
    sid = make_scan(app, 'completed', findings=findings)
    resp = pdf(login(app), sid)
    assert 1 <= page_count(resp) <= 9
    assert len(finding_rows(resp)) == 60


# ── Patch 26 new behaviours ───────────────────────────────────────────

def test_null_normalized_severity_does_not_crash_and_counts_as_low(app):
    sid = make_scan(app, 'completed', findings=[
        ('semgrep', 'RULE-NULL', 1, 'a.py', 'no severity', None),
        ('semgrep', 'RULE-CRIT', 2, 'b.py', 'critical one', 9.5)])
    resp = pdf(login(app), sid)
    counts = breakdown_counts(resp)
    assert counts['Critical'] == '1'
    assert counts['Low'] == '1'
    assert counts['High'] == counts['Medium'] == '0'


def test_finding_never_splits_across_pages(app):
    findings = [
        ('semgrep', f'SPLITRULE{i:03d}', i + 1, 'a.py',
         f'MARKER{i:03d} ' + 'body detail ' * 24, 8.5)
        for i in range(80)
    ]
    resp = pdf(login(app), make_scan(app, 'completed', findings=findings))
    pages = page_texts(resp)
    assert len(pages) >= 2
    for i in range(80):
        matching = [p for p in pages if f'SPLITRULE{i:03d}' in p]
        assert len(matching) == 1, f'rule {i} on {len(matching)} pages'
        assert f'MARKER{i:03d}' in matching[0], f'finding {i} split across pages'


def test_no_filled_dark_table_header(app):
    resp = pdf(login(app), make_scan(app, 'completed', findings=[
        ('semgrep', 'RULE', 1, 'a.py', 'm', 8.5)]))
    raw = resp.get_data()
    assert b'1e293b' not in raw
    assert b'0.118 0.161 0.231 rg' not in raw


# ── Layout, pagination and footer ────────────────────────────────────

LONG_RULE_A = 'python.lang.security.audit.subprocess-shell-true'
LONG_RULE_B = ('python.lang.security.dangerous-subprocess-use.'
               'dangerous-subprocess-use')


def layout_45_findings():
    """Same shape as the real 45-finding sample: long dotted ids + CVEs."""
    out = []
    for i in range(15):
        out.append(('semgrep', 'python.lang.security.audit.' + f'rule{i}' * 4,
                    i + 1, 'devguard-scan-test/app.py',
                    'SQL query built from user input', 8.5))
    for i in range(30):
        out.append(('trivy', f'CVE-2024-{2000+i}', None, 'flask',
                    'remote attacker could allow code execution', 5.3))
    return out


def pdf_45(app):
    runs = [('semgrep', 'success', 15, 15, None),
            ('trivy', 'success', 30, 30, None)]
    return pdf(login(app), make_scan(app, 'completed', runs=runs,
                                     findings=layout_45_findings(),
                                     score=4.0))


def test_45_findings_repeat_header_on_every_findings_page(app):
    resp = pdf_45(app)
    pages = page_tokens(resp)
    findings_pages = [p for p in pages if has_finding_row(p)]
    assert len(findings_pages) >= 2
    for page in findings_pages:
        assert header_count(page) == 1
    assert len(finding_rows(resp)) == 45


def test_footer_drawn_once_per_page_with_ordered_page_numbers(app):
    resp = pdf_45(app)
    pages = page_tokens(resp)
    assert len(pages) == page_count(resp)
    for number, page in enumerate(pages, start=1):
        footers = [t for t in page if t.startswith('Generated by DevGuard on')]
        assert len(footers) == 1
        assert footers[0].endswith('| Air University FYP 2026')
        assert f'Page {number}' in page
        besides = [t for t in page
                   if not t.startswith('Generated by DevGuard on')
                   and not re.fullmatch(r'Page \d+', t)]
        assert besides, f'page {number} has no content besides the footer'


def test_footer_timestamp_is_computed_once_for_all_pages(app):
    resp = pdf_45(app)
    stamps = set()
    for page in page_tokens(resp):
        footer = next(t for t in page
                      if t.startswith('Generated by DevGuard on'))
        stamps.add(re.search(r'on (\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC)',
                             footer).group(1))
    assert len(stamps) == 1


def test_clock_is_read_once_per_pdf_not_once_per_page(app, monkeypatch):
    import dashboard.exports as exports
    stamps = iter([datetime(2026, 1, 1, 1, 0),
                   datetime(2026, 1, 1, 2, 0),
                   datetime(2026, 1, 1, 3, 0)])

    class TickingClock:
        @staticmethod
        def utcnow():
            return next(stamps)

    monkeypatch.setattr(exports, 'datetime', TickingClock)
    resp = pdf_45(app)
    assert page_count(resp) >= 2
    stamps_seen = set()
    for page in page_tokens(resp):
        footer = next(t for t in page
                      if t.startswith('Generated by DevGuard on'))
        stamps_seen.add(re.search(r'on (\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC)',
                                  footer).group(1))
    assert len(stamps_seen) == 1


def test_three_finding_pdf_is_one_page(app):
    sid = make_scan(app, 'completed', findings=layout_45_findings()[:3])
    resp = pdf(login(app), sid)
    assert page_count(resp) == 1
    assert header_count(page_tokens(resp)[0]) == 1
    assert len(finding_rows(resp)) == 3


def test_two_hundred_findings_keep_bounded_pages_and_repeated_headers(app):
    findings = [('semgrep', f'RULE-{i}', i + 1, 'a.py', 'm', 8.5)
                for i in range(200)]
    resp = pdf(login(app), make_scan(app, 'completed', findings=findings))
    pages = page_tokens(resp)
    assert 1 <= len(pages) <= 25
    findings_pages = [p for p in pages if header_count(p)]
    rows_pages = [p for p in pages if has_finding_row(p)]
    assert findings_pages == rows_pages   # header on every findings page
    assert len(finding_rows(resp)) == 200
    for i, page in enumerate(pages, start=1):
        assert f'Page {i}' in page


def test_headings_are_followed_by_their_table_on_the_same_page(app):
    resp = pdf_45(app)
    for heading, follow in (
            ('Scanner Results', SCANNER_HEADER),
            ('Severity Breakdown', ['Severity Level', 'Score Range', 'Count']),
            ('Findings Detail', FINDINGS_HEADER)):
        matching = [p for p in page_tokens(resp) if heading in p]
        assert matching, heading
        for page in matching:
            i = page.index(heading)
            assert page[i + 1:i + 1 + len(follow)] == follow, heading


def test_scanner_table_repeats_its_header_when_it_spans_pages(app):
    runs = [(f'tool{i}', 'not_installed', 0, None,
             ('long scanner error detail ' * 40)) for i in range(10)]
    sid = make_scan(app, 'failed', runs=runs)
    resp = pdf(login(app), sid)
    scanner_pages = [p for p in page_tokens(resp)
                     if 'Retained findings' in p]
    assert len(scanner_pages) >= 2
    for page in scanner_pages:
        assert header_count(page, SCANNER_HEADER) == 1


def test_table_widths_stay_inside_the_17_cm_printable_area(app, monkeypatch):
    from reportlab.lib.units import cm
    import reportlab.platypus as platypus
    real_table = platypus.Table
    captured = []

    class RecordingTable(real_table):
        def __init__(self, data, *args, **kwargs):
            captured.append((tuple(data[0][:2]) if data else (),
                             kwargs.get('colWidths')))
            super().__init__(data, *args, **kwargs)

    monkeypatch.setattr(platypus, 'Table', RecordingTable)
    pdf_45(app)
    assert captured
    assert all(widths and sum(widths) <= 17 * cm + 1e-6
               for _, widths in captured)
    expected = {
        ('Severity', 'Tool'): [2.3, 1.9, 2.4, 4.2, 6.2],
        ('Scanner', 'Status'): [2.4, 2.2, 3.2, 2.6, 6.6],
    }
    seen = set()
    for first, widths in captured:
        if first in expected:
            assert widths == [n * cm for n in expected[first]], first
            seen.add(first)
    assert seen == set(expected)


def test_heading_style_keeps_headings_with_their_table(app, monkeypatch):
    import reportlab.lib.styles as styles
    real_style = styles.ParagraphStyle
    captured = {}

    class RecordingStyle(real_style):
        def __init__(self, name, *args, **kwargs):
            if name == 'CustomHeading':
                captured.update(kwargs)
            super().__init__(name, *args, **kwargs)

    monkeypatch.setattr(styles, 'ParagraphStyle', RecordingStyle)
    pdf_45(app)
    assert captured.get('keepWithNext') == 1
