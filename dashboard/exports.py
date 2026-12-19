import csv
import io
import logging
from datetime import datetime
from xml.sax.saxutils import escape

from shared.finding_queries import canonical_findings

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════
# CSV EXPORT
#
# Generates a CSV file containing all findings from a scan.
# Returns a BytesIO object that Flask can send as a download.
# ═══════════════════════════════════════════════════════════

COVERAGE_LABELS = {
    'completed': 'COMPLETE',
    'partial':   'PARTIAL - INCOMPLETE SCANNER COVERAGE - NOT A COMPLETE ASSESSMENT',
    'failed':    'FAILED - NOT A VALID ASSESSMENT',
    'running':   'IN PROGRESS - NOT A COMPLETE ASSESSMENT',
}


def coverage_label(status):
    return COVERAGE_LABELS.get(
        status, f'UNKNOWN STATUS ({status}) - NOT A COMPLETE ASSESSMENT')


# Short description of pipeline/posture_score.py::calculate_posture_score().
# Kept here so the PDF note cannot drift from the CSV/coverage wording above.
POSTURE_SCORE_NOTE = (
    'Score starts at 10; each finding deducts critical 2.0, high 1.0, '
    'medium 0.5 or low 0.1. Only Confirmed/Review Needed findings count '
    '(Low Confidence is ignored); the result is floored at 0 and rounded '
    'to 1 decimal.'
)


_FORMULA_TRIGGERS = ('=', '+', '-', '@')
# leading characters a spreadsheet may skip before deciding a cell is a
# formula: ASCII control chars (incl. TAB/CR/LF/NUL), space, DEL, NBSP and
# other Unicode whitespace
_SKIPPABLE = ''.join(chr(c) for c in range(0x21)) + '\x7f\xa0\u2000\u2001\u2002' \
             '\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029' \
             '\u202f\u205f\u3000\ufeff'


def csv_safe(value):
    """Neutralise spreadsheet formula injection (OWASP CSV injection).

    Every STRING exported is untrusted (scanner errors, file paths, rule
    ids, messages, repo names). A string whose first significant character
    (after any leading whitespace/control characters) is = + - @ , or that
    starts with TAB / CR / LF, gets a single quote prefix so Excel / Sheets
    / LibreOffice treat it as text. Non-strings (int/float counts, line
    numbers, scores) and None are returned unchanged so numeric columns are
    not corrupted. csv.writer still does the quoting/escaping.
    """
    if not isinstance(value, str) or not value:
        return value
    if value[0] in '\t\r\n' or value.lstrip(_SKIPPABLE)[:1] in _FORMULA_TRIGGERS \
            and value.lstrip(_SKIPPABLE) != '':
        return "'" + value
    return value


def generate_csv(scan, findings, scanner_runs=None, runs_error=None):
    """
    Generate a CSV export for a scan's findings.

    Parameters:
    - scan:     Scan object from the database
    - findings: list of Finding objects for this scan
    - scanner_runs: ScanScannerRun rows (or None/[] if unavailable)
    - runs_error: safe message if scanner rows could not be loaded; kept in
                  the Scanner Error column instead of being discarded

    Returns:
    - BytesIO object containing the CSV data
    """
    # Patch 21: defense in depth. Routes already pass canonical rows, but an
    # exporter must never emit a duplicate finding even if called directly.
    findings = canonical_findings(findings)
    output = io.StringIO()
    _writer = csv.writer(output)

    class writer:  # every data cell passes through csv_safe
        @staticmethod
        def writerow(row):
            _writer.writerow([csv_safe(c) for c in row])

    # ── Header row ──
    writer.writerow([
        'Scan ID',
        'Repository',
        'Commit Hash',
        'Scan Date',
        'Tool',
        'Rule ID',
        'File Path',
        'Line Number',
        'Severity (Raw)',
        'Severity (0-10)',
        'Confidence Label',
        'Confidence Score',
        'Message',
        # DG-C01 / F5: appended at the END so existing column positions
        # are unchanged.
        'Record Type',          # FINDING (one per finding) | SCANNER (one per scanner)
        'Scan Status',
        'Coverage',
        'Scanner Status',
        'Scanner Retained Findings',
        'Scanner Raw Findings',
        'Scanner Error',
    ])

    # ── Data rows ──
    repo_name   = scan.repo.name if scan.repo else 'Unknown'
    scan_date   = scan.started_at.strftime('%Y-%m-%d %H:%M') if scan.started_at else ''
    commit_hash = scan.commit_hash[:7] if scan.commit_hash else ''

    status   = scan.status or ''
    coverage = coverage_label(status)
    runs     = {r.scanner: r for r in (scanner_runs or [])}

    def scanner_cols(r):
        if r is None:
            return ['unknown (no scanner record)', '', '', runs_error or '']
        if r.status != 'success':
            return [r.status, '', '', r.error_message or '']
        if r.raw_finding_count is None:
            # legacy row: counts predate raw tracking -> UNKNOWN, never 0
            return [r.status, 'unknown', 'unknown', r.error_message or '']
        return [r.status, r.finding_count, r.raw_finding_count,
                r.error_message or '']

    for f in findings:
        writer.writerow([
            scan.id,
            repo_name,
            commit_hash,
            scan_date,
            f.tool.upper(),
            f.rule_id or '',
            f.file_path or '',
            f.line_number or '',
            f.raw_severity or '',
            f.normalized_severity or '',
            f.confidence_label or '',
            f.confidence_score or '',
            f.message or '',
            'FINDING', status, coverage,
        ] + scanner_cols(runs.get(f.tool)))

    # One row per scanner, so a scan with no findings (or a failed scan)
    # still states exactly what ran and what did not.
    for name, r in runs.items():
        writer.writerow([
            scan.id, repo_name, commit_hash, scan_date, name.upper(),
            '', '', '', '', '', '', '', '',
            'SCANNER', status, coverage,
        ] + scanner_cols(r))
    if not runs:
        writer.writerow([
            scan.id, repo_name, commit_hash, scan_date, '',
            '', '', '', '', '', '', '', '',
            'SCAN', status, coverage,
            'unknown (no scanner records)', '', '', runs_error or '',
        ])

    # Convert to bytes for Flask response
    output.seek(0)
    bytes_output = io.BytesIO()
    bytes_output.write(output.getvalue().encode('utf-8-sig'))
    bytes_output.seek(0)

    logger.info(
        f"[EXPORT] CSV generated for scan {scan.id} "
        f"with {len(findings)} findings"
    )
    return bytes_output


# ═══════════════════════════════════════════════════════════
# PDF EXPORT
#
# Generates a professional PDF report for a scan.
# Uses ReportLab for pure-Python PDF generation.
# ═══════════════════════════════════════════════════════════

# Patch 26: cap untrusted fields so wrapped PDF rows cannot grow without
# bound. CSV remains the full-fidelity export (unchanged above).
PDF_MAX_MESSAGE_CHARS = 1000
PDF_MAX_PATH_CHARS = 300
PDF_MAX_RULE_CHARS = 120

_CONTROL_DROP = set(range(0x20)) | {0x7f}
_SEV_COLOURS = {
    'Critical': '#b91c1c',
    'High': '#c2410c',
    'Medium': '#a16207',
    'Low': '#4b5563',
}


def _pdf_text(value, limit=None, keep_end=False, ellipsis=True):
    """Neutralise untrusted text before it enters a ReportLab Paragraph.

    Control characters (incl. NUL/tab/newline/DEL) are stripped, the value is
    capped, then XML-escaped. Only markup that WE write is ever added later.

    ``ellipsis=False`` preserves the historical scanner-error cap exactly
    (MAX_ERROR_CHARS characters, no marker) while still stripping controls.
    """
    raw = str('' if value is None else value)
    cleaned = ''.join(
        ch for ch in raw
        if not (ord(ch) in _CONTROL_DROP or 0x80 <= ord(ch) <= 0x9f)
    )
    if limit and len(cleaned) > limit:
        if keep_end:
            cleaned = ('...' if ellipsis else '') + cleaned[-limit:]
        elif ellipsis:
            cleaned = cleaned[:limit] + '...'
        else:
            cleaned = cleaned[:limit]
    return escape(cleaned)


def generate_pdf(scan, findings, posture_score=None,
                 scanner_runs=None, runs_error=None):
    """
    Generate a professional PDF report for a scan.

    Parameters:
    - scan:          Scan object from the database
    - findings:      list of Finding objects for this scan
    - posture_score: PostureScore object (optional)
    - scanner_runs:  ScanScannerRun rows (optional; appended to keep the old
                     positional signature working)
    - runs_error:    safe message if the rows could not be loaded

    Returns:
    - BytesIO object containing the PDF data
    """
    # Patch 21: defense in depth. Routes already pass canonical rows, but an
    # exporter must never emit a duplicate finding even if called directly.
    findings = canonical_findings(findings)
    from pipeline.scanners.outcome import MAX_ERROR_CHARS
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles   import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units    import cm
    from reportlab.lib           import colors
    from reportlab.platypus      import (
        SimpleDocTemplate, Paragraph, Spacer,
        Table, TableStyle, HRFlowable
    )

    buffer = io.BytesIO()
    # 2 cm bottom margin leaves room for the canvas-drawn footer below the
    # content area, so the table can never overlap it.
    doc    = SimpleDocTemplate(
        buffer,
        pagesize     = A4,
        rightMargin  = 2*cm,
        leftMargin   = 2*cm,
        topMargin    = 2*cm,
        bottomMargin = 2*cm
    )

    # FIX 2: compute the timestamp ONCE per PDF and draw the footer on every
    # page in a canvas callback. It is no longer a flowable that can spill
    # onto a page of its own. drawString takes plain text: no markup parsing.
    footer_stamp = datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')
    footer_text = (
        f'Generated by DevGuard on {footer_stamp} | '
        f'Air University FYP 2026'
    )

    def draw_footer(canvas, document):
        canvas.saveState()
        rule_y = 1.35*cm
        canvas.setStrokeColor(colors.HexColor('#e5e7eb'))
        canvas.setLineWidth(0.5)
        canvas.line(document.leftMargin, rule_y,
                    document.leftMargin + document.width, rule_y)
        canvas.setFillColor(colors.HexColor('#6b7280'))
        canvas.setFont('Helvetica', 8)
        canvas.drawString(document.leftMargin, 1.0*cm, footer_text)
        page_label = f'Page {document.page}'
        page_x = (document.leftMargin + document.width
                  - canvas.stringWidth(page_label, 'Helvetica', 8))
        canvas.drawString(page_x, 1.0*cm, page_label)
        canvas.restoreState()

    # ── Styles ──
    styles   = getSampleStyleSheet()
    elements = []

    title_style = ParagraphStyle(
        'CustomTitle',
        parent    = styles['Title'],
        fontSize  = 20,
        leading   = 24,
        textColor = colors.HexColor('#0d1428'),
        spaceAfter = 4,
        alignment = 0,
    )

    heading_style = ParagraphStyle(
        'CustomHeading',
        parent    = styles['Heading2'],
        fontSize  = 12,
        leading   = 15,
        textColor = colors.HexColor('#0d1428'),
        spaceAfter = 6,
        spaceBefore = 10,
        keepWithNext = 1,
    )

    normal_style = ParagraphStyle(
        'CustomNormal',
        parent   = styles['Normal'],
        fontSize = 9,
        leading  = 12,
        textColor = colors.HexColor('#374151'),
    )

    label_style = ParagraphStyle(
        'Label',
        parent    = styles['Normal'],
        fontSize  = 9,
        leading   = 12,
        textColor = colors.HexColor('#6b7280'),
    )

    warning_style = ParagraphStyle(
        'CoverageWarning',
        parent       = styles['Normal'],
        fontSize     = 10,
        leading      = 13,
        textColor    = colors.HexColor('#991b1b'),
        backColor    = colors.HexColor('#fef2f2'),
        borderColor  = colors.HexColor('#fca5a5'),
        borderWidth  = 1,
        borderPadding = 8,
        spaceAfter   = 8,
    )

    error_style = ParagraphStyle(
        'ScannerError',
        parent        = styles['Normal'],
        fontSize      = 7,
        leading       = 9,
        textColor     = colors.HexColor('#374151'),
        splitLongWords = 1,
        wordWrap      = 'CJK',
    )

    cell_style = ParagraphStyle(
        'Cell',
        parent        = styles['Normal'],
        fontSize      = 7.5,
        leading       = 9.5,
        textColor     = colors.HexColor('#111827'),
        splitLongWords = 1,
        wordWrap      = 'CJK',
    )

    message_style = ParagraphStyle(
        'FindingMessage',
        parent        = styles['Normal'],
        fontSize      = 7.5,
        leading       = 10,
        textColor     = colors.HexColor('#374151'),
        splitLongWords = 1,
        wordWrap      = 'CJK',
    )

    # ── HEADER ──
    elements.append(Paragraph('DevGuard Security Report', title_style))
    elements.append(Paragraph(
        'Intelligent DevSecOps Platform — Automated Vulnerability Detection',
        label_style,
    ))
    elements.append(Spacer(1, 0.10*cm))
    elements.append(HRFlowable(width='100%', thickness=1.5,
                               color=colors.HexColor('#0f766e'),
                               spaceBefore=0, spaceAfter=10))

    status     = scan.status or ''
    incomplete = status != 'completed'
    if incomplete:
        elements.append(
            Paragraph(escape(coverage_label(status)), warning_style)
        )
        elements.append(Spacer(1, 0.2*cm))

    # ── SCAN SUMMARY TABLE ──
    elements.append(Paragraph('Scan Summary', heading_style))

    repo_name   = scan.repo.name if scan.repo else 'Unknown'
    scan_date   = scan.started_at.strftime('%Y-%m-%d %H:%M UTC') if scan.started_at else 'N/A'
    commit_hash = scan.commit_hash[:7] if scan.commit_hash else 'N/A'
    score_val   = ('N/A (scan not complete)' if incomplete else
                   str(posture_score.score) + '/10' if posture_score else 'N/A')

    summary_data = [
        ['Field', 'Value'],
        ['Scan ID',        str(scan.id)],
        ['Repository',     repo_name],
        ['Commit',         commit_hash],
        ['Scan Date',      scan_date],
        ['Status',         status.capitalize()],
        ['Posture Score',  score_val],
        ['Findings listed' if incomplete else 'Total Findings',
         f'{len(findings)} (incomplete scan)' if incomplete
         else str(len(findings))],
    ]

    summary_table = Table(summary_data, colWidths=[5*cm, 12*cm])
    summary_table.setStyle(TableStyle([
        ('BACKGROUND',  (0,0), (-1,-1), colors.white),
        ('FONTNAME',    (0,0), (-1,0),  'Helvetica-Bold'),
        ('FONTSIZE',    (0,0), (-1,0),  8),
        ('TEXTCOLOR',   (0,0), (-1,0),  colors.HexColor('#6b7280')),
        ('LINEBELOW',   (0,0), (-1,0),  0.8, colors.HexColor('#111827')),
        ('FONTNAME',    (0,1), (0,-1),  'Helvetica-Bold'),
        ('FONTNAME',    (1,1), (1,-1),  'Helvetica'),
        ('FONTSIZE',    (0,1), (-1,-1), 9),
        ('TEXTCOLOR',   (0,1), (0,-1),  colors.HexColor('#6b7280')),
        ('TEXTCOLOR',   (1,1), (1,-1),  colors.HexColor('#374151')),
        ('LINEBELOW',   (0,1), (-1,-2), 0.4, colors.HexColor('#e5e7eb')),
        ('VALIGN',      (0,0), (-1,-1), 'TOP'),
        ('TOPPADDING',  (0,0), (-1,-1), 5),
        ('BOTTOMPADDING', (0,0), (-1,-1), 5),
        ('LEFTPADDING', (0,0), (-1,-1), 4),
        ('RIGHTPADDING', (0,0), (-1,-1), 4),
    ]))

    elements.append(summary_table)
    if not incomplete and posture_score:
        elements.append(Paragraph(POSTURE_SCORE_NOTE, label_style))
    elements.append(Spacer(1, 0.4*cm))

    # ── SCANNER RESULTS (same information as the CSV export) ──
    elements.append(Paragraph('Scanner Results', heading_style))

    def scanner_cells(run):
        """[status, retained, raw, error] using the CSV's semantics."""
        if run is None:
            return ['unknown (no scanner record)', '-', '-', runs_error or '']
        if run.status != 'success':
            return [run.status, '-', '-', run.error_message or '']
        if run.raw_finding_count is None:
            # legacy row: counts predate raw tracking -> unknown, never 0
            return [run.status, 'unknown', 'unknown', run.error_message or '']
        return [run.status, str(run.finding_count),
                str(run.raw_finding_count), run.error_message or '']

    runs = list(scanner_runs or [])
    if runs_error:
        elements.append(Paragraph(escape(str(runs_error)), warning_style))
    elif runs:
        scanner_data = [[
            'Scanner', 'Status', 'Retained findings', 'Raw findings', 'Error'
        ]]
        for run in runs:
            state, retained, raw, error = scanner_cells(run)
            safe_error = _pdf_text(error, limit=MAX_ERROR_CHARS,
                                   ellipsis=False)
            scanner_data.append([
                str(run.scanner or '').upper(),
                str(state),
                retained,
                raw,
                Paragraph(safe_error or '-', error_style),
            ])
        scanner_table = Table(
            scanner_data,
            colWidths=[2.4*cm, 2.2*cm, 3.2*cm, 2.6*cm, 6.6*cm],
            repeatRows=1,
        )
        scanner_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), colors.white),
            ('FONTNAME',   (0,0), (-1,0),  'Helvetica-Bold'),
            ('FONTSIZE',   (0,0), (-1,0),  8),
            ('TEXTCOLOR',  (0,0), (-1,0),  colors.HexColor('#6b7280')),
            ('LINEBELOW',  (0,0), (-1,0),  0.8, colors.HexColor('#111827')),
            ('FONTNAME',   (0,1), (-1,-1), 'Helvetica'),
            ('FONTSIZE',   (0,1), (-1,-1), 7.5),
            ('TEXTCOLOR',  (0,1), (-1,-1), colors.HexColor('#374151')),
            ('LINEBELOW',  (0,1), (-1,-2), 0.4, colors.HexColor('#e5e7eb')),
            ('VALIGN',     (0,0), (-1,-1), 'TOP'),
            ('PADDING',    (0,0), (-1,-1), 4),
        ]))
        elements.append(scanner_table)
    else:
        elements.append(Paragraph(
            'No per-scanner results were recorded for this scan.',
            normal_style
        ))
    elements.append(Spacer(1, 0.4*cm))

    # ── SEVERITY BREAKDOWN ──
    elements.append(Paragraph('Severity Breakdown', heading_style))

    # NULL/unknown severity is treated as 0 (Low), matching the findings table.
    severities = [f.normalized_severity or 0 for f in findings]
    critical = sum(1 for sev in severities if sev >= 9.0)
    high     = sum(1 for sev in severities if 7.0 <= sev < 9.0)
    medium   = sum(1 for sev in severities if 4.0 <= sev < 7.0)
    low      = sum(1 for sev in severities if sev < 4.0)

    breakdown_data = [
        ['Severity Level', 'Score Range', 'Count'],
        ['Critical',       '9.0 – 10.0', str(critical)],
        ['High',           '7.0 – 8.9',  str(high)],
        ['Medium',         '4.0 – 6.9',  str(medium)],
        ['Low',            '0.1 – 3.9',  str(low)],
    ]

    breakdown_table = Table(breakdown_data, colWidths=[5*cm, 5*cm, 7*cm])
    breakdown_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.white),
        ('FONTNAME',   (0,0), (-1,0),  'Helvetica-Bold'),
        ('FONTSIZE',   (0,0), (-1,0),  8),
        ('TEXTCOLOR',  (0,0), (-1,0),  colors.HexColor('#6b7280')),
        ('LINEBELOW',  (0,0), (-1,0),  0.8, colors.HexColor('#111827')),
        ('TEXTCOLOR',  (0,1), (0,1),  colors.HexColor('#b91c1c')),
        ('TEXTCOLOR',  (0,2), (0,2),  colors.HexColor('#c2410c')),
        ('TEXTCOLOR',  (0,3), (0,3),  colors.HexColor('#a16207')),
        ('TEXTCOLOR',  (0,4), (0,4),  colors.HexColor('#4b5563')),
        # Score range and count stay the normal body colour.
        ('TEXTCOLOR',  (1,1), (-1,-1), colors.HexColor('#374151')),
        ('FONTNAME',   (0,1), (-1,-1), 'Helvetica'),
        ('FONTSIZE',   (0,1), (-1,-1), 9),
        ('LINEBELOW',  (0,1), (-1,-2), 0.4, colors.HexColor('#e5e7eb')),
        ('VALIGN',     (0,0), (-1,-1), 'TOP'),
        ('PADDING',    (0,0), (-1,-1), 5),
    ]))

    elements.append(breakdown_table)
    elements.append(Spacer(1, 0.4*cm))

    # ── FINDINGS TABLE (two rows per finding) ──
    if findings:
        elements.append(Paragraph('Findings Detail', heading_style))

        findings_data = [['Severity', 'Tool', 'Confidence', 'Rule', 'File']]
        nosplit = [('NOSPLIT', (0, 0), (-1, 0))]  # keep header with first block

        for f in findings:
            sev = f.normalized_severity or 0
            if sev >= 9.0:
                level = 'Critical'
            elif sev >= 7.0:
                level = 'High'
            elif sev >= 4.0:
                level = 'Medium'
            else:
                level = 'Low'
            colour = _SEV_COLOURS[level]
            sev_para = Paragraph(
                f'<font color="{colour}"><b>{escape(level)}</b></font>'
                f'&nbsp;<font color="#6b7280">({escape(str(sev))})</font>',
                cell_style,
            )

            tool = _pdf_text((f.tool or '').upper()) or 'N/A'
            confidence = _pdf_text(f.confidence_label or 'N/A')
            rule_id = _pdf_text(f.rule_id, limit=PDF_MAX_RULE_CHARS, keep_end=True) or '-'

            file_path = _pdf_text(f.file_path, limit=PDF_MAX_PATH_CHARS,
                                  keep_end=True) or 'N/A'
            if f.line_number:
                file_path = (
                    f'{file_path}<br/>'
                    f'<font color="#6b7280">Line {int(f.line_number)}</font>'
                )
            file_para = Paragraph(file_path, cell_style)

            msg = _pdf_text(f.message, limit=PDF_MAX_MESSAGE_CHARS) or 'N/A'
            msg_para = Paragraph(msg, message_style)

            row_a = len(findings_data)
            findings_data.append([
                sev_para, Paragraph(tool, cell_style),
                Paragraph(confidence, cell_style),
                Paragraph(rule_id, cell_style),
                file_para,
            ])
            findings_data.append([msg_para, '', '', '', ''])
            row_b = row_a + 1
            nosplit.append(('SPAN', (0, row_b), (-1, row_b)))
            nosplit.append(('NOSPLIT', (0, row_a), (-1, row_b)))

        findings_table = Table(
            findings_data,
            colWidths=[2.3*cm, 1.9*cm, 2.4*cm, 4.2*cm, 6.2*cm],
            repeatRows=1,
        )
        findings_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), colors.white),
            ('FONTNAME',   (0,0), (-1,0),  'Helvetica-Bold'),
            ('FONTSIZE',   (0,0), (-1,0),  8),
            ('TEXTCOLOR',  (0,0), (-1,0),  colors.HexColor('#6b7280')),
            ('LINEBELOW',  (0,0), (-1,0),  0.8, colors.HexColor('#111827')),
            ('VALIGN',     (0,0), (-1,-1), 'TOP'),
            ('TOPPADDING', (0,0), (-1,-1), 4),
            ('BOTTOMPADDING', (0,0), (-1,-1), 4),
            ('LEFTPADDING', (0,0), (-1,-1), 3),
            ('RIGHTPADDING', (0,0), (-1,-1), 3),
        ] + nosplit))

        # Thin line under each finding block (under the message row).
        for row_index in range(2, len(findings_data), 2):
            findings_table.setStyle(TableStyle([
                ('LINEBELOW', (0, row_index), (-1, row_index), 0.4,
                 colors.HexColor('#e5e7eb')),
            ]))

        elements.append(findings_table)

    # ── Build PDF (footer is drawn by the canvas callbacks above) ──
    doc.build(elements, onFirstPage=draw_footer, onLaterPages=draw_footer)
    buffer.seek(0)

    logger.info(
        f"[EXPORT] PDF generated for scan {scan.id} "
        f"with {len(findings)} findings"
    )
    return buffer
