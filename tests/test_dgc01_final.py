"""
DG-C01 v2 final pre-integration corrections:
F4 retained vs raw finding counts, F5 CSV status/per-scanner outcomes,
/posture shows only completed-scan scores, /findings keeps partial findings
with status and provenance, and deterministic tie-break for equal start
times. All assertions are on stored rows, rendered page cells or parsed CSV
content (never just HTTP status).
"""
import csv
import io
import re

import pytest

import pipeline.worker as worker
from pipeline.scanners.outcome import ScannerOutcome, SUCCESS, FAILED, TIMEOUT
from tests.test_scanner_outcomes import (
    ok, bad, set_scanners, job, fake_clone, app, SEMGREP_FINDING,
    TRIVY_FINDING, GITLEAKS_FINDING,
)
from tests.test_dgc01_corrections import login, seed_scan


def sg(rule, sev='ERROR', msg='m'):
    return {'check_id': rule, 'path': 'a.py', 'start': {'line': 1},
            'extra': {'message': msg, 'severity': sev}}


def runs_of(app, scan_id=None):
    from shared.models import ScanScannerRun
    with app.app_context():
        q = ScanScannerRun.query
        if scan_id:
            q = q.filter_by(scan_id=scan_id)
        return {r.scanner: (r.status, r.finding_count, r.raw_finding_count)
                for r in q}


def table_cells(html, label):
    """Cells of the scanner-results row whose first cell is `label`."""
    for row in re.findall(r'<tr>(.*?)</tr>', html, re.S):
        cells = [re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', '', c)).strip()
                 for c in re.findall(r'<td[^>]*>(.*?)</td>', row, re.S)]
        if cells and cells[0] == label:
            return cells
    return None


# ═════════════════ F4: retained vs raw counts ═════════════════

def test_f4_severity_threshold_raw_greater_than_retained(app, fake_clone, monkeypatch):
    set_scanners(monkeypatch,
                 ok('semgrep', [sg('r1', 'ERROR'), sg('r2', 'WARNING'), sg('r3', 'INFO')]),
                 ok('trivy'), ok('gitleaks'))
    worker.process_job(job(severity_threshold=5.0), app)
    assert runs_of(app)['semgrep'] == (SUCCESS, 2, 3)       # retained 2, raw 3
    html = login(app).get('/scans/1').get_data(as_text=True)
    cells = table_cells(html, 'SEMGREP')
    assert cells[2:4] == ['2', '3']
    assert 'Retained findings' in html and 'Raw (before filters)' in html


def test_f4_confidence_filtering_reduces_retained_not_raw(app, fake_clone, monkeypatch):
    set_scanners(monkeypatch, ok('semgrep', [sg('keep'), sg('drop1'), sg('drop2')]),
                 ok('trivy'), ok('gitleaks'))
    real = worker.apply_confidence_filter
    monkeypatch.setattr(worker, 'apply_confidence_filter',
                        lambda fs: [f for f in real(fs) if not f['rule_id'].startswith('drop')])
    worker.process_job(job(), app)
    assert runs_of(app)['semgrep'] == (SUCCESS, 1, 3)
    from shared.models import Finding
    with app.app_context():
        assert Finding.query.count() == 1                    # table agrees with the list


def test_f4_no_retained_findings(app, fake_clone, monkeypatch):
    set_scanners(monkeypatch, ok('semgrep', [sg('a'), sg('b')]), ok('trivy'), ok('gitleaks'))
    worker.process_job(job(severity_threshold=10.0), app)
    assert runs_of(app)['semgrep'] == (SUCCESS, 0, 2)
    assert table_cells(login(app).get('/scans/1').get_data(as_text=True), 'SEMGREP')[2:4] == ['0', '2']


def test_f4_multiple_scanners_with_different_retained_counts(app, fake_clone, monkeypatch):
    set_scanners(monkeypatch,
                 ok('semgrep', [sg('a', 'ERROR'), sg('b', 'INFO')]),     # 2 raw, 1 retained
                 ok('trivy', [TRIVY_FINDING, dict(TRIVY_FINDING, VulnerabilityID='CVE-2', Severity='LOW')]),
                 ok('gitleaks', [GITLEAKS_FINDING]))                     # 1 raw, 1 retained (7.5)
    worker.process_job(job(severity_threshold=7.0), app)
    r = runs_of(app)
    assert r['semgrep'][1:] == (1, 2)
    assert r['trivy'][2] == 2 and r['trivy'][1] < 2
    assert r['gitleaks'][1:] == (1, 1)
    from shared.models import Finding
    with app.app_context():
        assert sum(v[1] for v in r.values()) == Finding.query.count()


def test_f4_failed_scanner_shows_no_counts(app, fake_clone, monkeypatch):
    set_scanners(monkeypatch, ok('semgrep', [sg('a')]), bad('trivy', TIMEOUT, 'slow'), ok('gitleaks'))
    worker.process_job(job(), app)
    cells = table_cells(login(app).get('/scans/1').get_data(as_text=True), 'TRIVY')
    assert cells[2:4] == ['—', '—']


# ═════════════════ F5: CSV export ═════════════════

def csv_rows(resp):
    text = resp.get_data().decode('utf-8-sig')
    rows = list(csv.DictReader(io.StringIO(text)))
    return rows, resp.headers['Content-Disposition']


def make_scans(app, fake_clone, monkeypatch):
    # 1 completed, 2 partial (semgrep ok w/ finding, trivy timeout), 3 failed (all bad)
    set_scanners(monkeypatch, ok('semgrep', [SEMGREP_FINDING]), ok('trivy'), ok('gitleaks'))
    worker.process_job(job(), app)
    set_scanners(monkeypatch, ok('semgrep', [SEMGREP_FINDING]),
                 bad('trivy', TIMEOUT, 'timed out after 300s'), ok('gitleaks'))
    worker.process_job(job(), app)
    set_scanners(monkeypatch, bad('semgrep', FAILED, 'exit code 2'),
                 bad('trivy', TIMEOUT, 'slow'), bad('gitleaks', FAILED, 'crash'))
    worker.process_job(job(), app)


def test_f5_header_has_the_new_columns_at_the_end(app, fake_clone, monkeypatch):
    make_scans(app, fake_clone, monkeypatch)
    resp = login(app).get('/export/csv/1')
    header = resp.get_data().decode('utf-8-sig').splitlines()[0].split(',')
    assert header[:13][0] == 'Scan ID' and header[12] == 'Message'     # old layout intact
    assert header[13:] == ['Record Type', 'Scan Status', 'Coverage', 'Scanner Status',
                           'Scanner Retained Findings', 'Scanner Raw Findings', 'Scanner Error']


def test_f5_completed_export(app, fake_clone, monkeypatch):
    make_scans(app, fake_clone, monkeypatch)
    rows, disp = csv_rows(login(app).get('/export/csv/1'))
    assert 'COMPLETED' not in disp and 'PARTIAL' not in disp and 'FAILED' not in disp
    finding = [r for r in rows if r['Record Type'] == 'FINDING']
    scanners = {r['Tool']: r for r in rows if r['Record Type'] == 'SCANNER'}
    assert len(finding) == 1
    assert finding[0]['Scan Status'] == 'completed' and finding[0]['Coverage'] == 'COMPLETE'
    assert finding[0]['Scanner Status'] == 'success'
    assert {k: v['Scanner Status'] for k, v in scanners.items()} == {
        'SEMGREP': 'success', 'TRIVY': 'success', 'GITLEAKS': 'success'}
    assert scanners['SEMGREP']['Scanner Retained Findings'] == '1'
    assert scanners['SEMGREP']['Scanner Raw Findings'] == '1'
    assert scanners['TRIVY']['Scanner Retained Findings'] == '0'


def test_f5_partial_export_is_unmistakably_partial(app, fake_clone, monkeypatch):
    make_scans(app, fake_clone, monkeypatch)
    rows, disp = csv_rows(login(app).get('/export/csv/2'))
    assert '_PARTIAL' in disp
    assert all(r['Scan Status'] == 'partial' for r in rows)
    assert all('PARTIAL' in r['Coverage'] and 'NOT A COMPLETE ASSESSMENT' in r['Coverage'] for r in rows)
    scanners = {r['Tool']: r for r in rows if r['Record Type'] == 'SCANNER'}
    assert scanners['TRIVY']['Scanner Status'] == 'timeout'
    assert scanners['TRIVY']['Scanner Error'] == 'timed out after 300s'
    assert scanners['TRIVY']['Scanner Retained Findings'] == ''      # no count for a failed scanner
    assert scanners['SEMGREP']['Scanner Status'] == 'success'
    assert len([r for r in rows if r['Record Type'] == 'FINDING']) == 1   # partial findings still exported


def test_f5_failed_export_is_not_an_assessment(app, fake_clone, monkeypatch):
    make_scans(app, fake_clone, monkeypatch)
    rows, disp = csv_rows(login(app).get('/export/csv/3'))
    assert '_FAILED' in disp
    assert [r['Record Type'] for r in rows] == ['SCANNER'] * 3        # no findings, but explicit
    assert all(r['Scan Status'] == 'failed' and 'NOT A VALID ASSESSMENT' in r['Coverage'] for r in rows)
    assert {r['Tool']: r['Scanner Status'] for r in rows} == {
        'SEMGREP': 'failed', 'TRIVY': 'timeout', 'GITLEAKS': 'failed'}
    assert 'COMPLETE' not in {r['Coverage'] for r in rows}


def test_f5_scan_without_scanner_records_is_labelled_unknown(app):
    sid = seed_scan(app, 'completed', 0, score=8.0, findings=1)
    rows, _ = csv_rows(login(app).get(f'/export/csv/{sid}'))
    assert rows[0]['Record Type'] == 'FINDING' and rows[0]['Scanner Status'].startswith('unknown')
    assert rows[-1]['Record Type'] == 'SCAN' and rows[-1]['Scanner Status'].startswith('unknown')


# ═════════════════ /posture ═════════════════

def test_posture_shows_only_completed_scan_scores(app):
    seed_scan(app, 'completed', 0, score=8.4)
    seed_scan(app, 'partial', 10, score=9.9)       # stray scores (legacy / defect leftovers)
    seed_scan(app, 'failed', 20, score=3.3)
    seed_scan(app, 'completed', 30, score=6.1)
    html = login(app).get('/posture').get_data(as_text=True)
    assert re.search(r'posture-number[^>]*>\s*6\.1\s*<', html)      # current = newest COMPLETED
    assert '8.4/10' in html and '6.1/10' in html                    # history rows
    assert '9.9' not in html and '3.3' not in html                  # nothing from partial/failed
    assert re.search(r'data:\s*\[8\.4,\s*6\.1\]', html)             # chart data too


def test_posture_without_completed_scan_is_explicit(app):
    seed_scan(app, 'partial', 0, score=9.9)
    seed_scan(app, 'failed', 10, score=3.3)
    html = login(app).get('/posture').get_data(as_text=True)
    assert 'No completed scan yet' in html
    assert '9.9' not in html and '3.3' not in html
    assert not re.search(r'posture-number[^>]*>\s*\d', html)


# ═════════════════ /findings ═════════════════

def add_finding(app, scan_id, rule, tool='semgrep'):
    from shared.models import Finding, db
    with app.app_context():
        db.session.add(Finding(scan_id=scan_id, tool=tool, rule_id=rule,
                               file_path='x.py', line_number=1, message='m',
                               raw_severity='ERROR', normalized_severity=8.5,
                               confidence_label='Confirmed', confidence_score=9.0))
        db.session.commit()


def row_for(html, rule):
    for row in re.findall(r'<tr[^>]*finding-row.*?</tr>', html, re.S):
        if rule in row:
            return row
    return None


def test_findings_keeps_partial_findings_and_labels_them(app):
    c = seed_scan(app, 'completed', 0, score=8.0)
    p = seed_scan(app, 'partial', 10)
    f = seed_scan(app, 'failed', 20)
    add_finding(app, c, 'rule-completed', 'trivy')
    add_finding(app, p, 'rule-partial', 'semgrep')
    add_finding(app, f, 'rule-failed', 'gitleaks')
    html = login(app).get('/findings').get_data(as_text=True)
    done, part, fail = (row_for(html, r) for r in ('rule-completed', 'rule-partial', 'rule-failed'))
    assert done and part and fail                                    # nothing hidden
    assert 'Completed' in done and 'incomplete assessment' not in done
    assert 'Partial scan' in part and 'incomplete assessment' in part and f'#{p}' in part
    assert 'Failed scan' in fail and 'incomplete assessment' in fail and f'#{f}' in fail
    assert 'SEMGREP' in part and 'TRIVY' in done and 'GITLEAKS' in fail     # scanner provenance
    assert 'findings-incomplete-note' in html


def test_findings_note_absent_when_every_scan_is_completed(app):
    c = seed_scan(app, 'completed', 0, score=8.0)
    add_finding(app, c, 'rule-completed')
    html = login(app).get('/findings').get_data(as_text=True)
    assert 'findings-incomplete-note' not in html
    assert 'incomplete assessment' not in html


# ═════════════════ equal start times ═════════════════

def test_tie_break_equal_start_time_latest_completed_is_highest_id(app):
    a = seed_scan(app, 'completed', 0, score=5.0)
    b = seed_scan(app, 'completed', 0, score=9.0)      # same started_at, higher id
    assert b > a
    c = login(app)
    pages = [c.get('/dashboard').get_data(as_text=True) for _ in range(3)]
    assert pages[0] == pages[1] == pages[2]            # repeatable
    assert re.search(r'9\.0', pages[0]) and not re.search(r'posture-number[^>]*>\s*5\.0', pages[0])


def test_tie_break_equal_start_time_latest_attempt_is_highest_id(app):
    done = seed_scan(app, 'completed', 0, score=9.0)
    part = seed_scan(app, 'partial', 0)                # same started_at, higher id => latest attempt
    c = login(app)
    pages = [c.get('/dashboard').get_data(as_text=True) for _ in range(3)]
    assert pages[0] == pages[1] == pages[2]
    assert 'latest-attempt-banner' in pages[0]
    assert f'/scans/{part}' in pages[0] and 'Partial' in pages[0]
