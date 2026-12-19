import logging
import os
import re

from shared.cwe import normalize_cwe

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════
# SEVERITY MAPPING TABLES
#
# Each scanner uses different severity labels.
# We convert everything to a unified 0-10 scale.
# This is aligned with CVSS v3 conventions:
#   Critical: 9.0-10.0
#   High:     7.0-8.9
#   Medium:   4.0-6.9
#   Low:      0.1-3.9
# ═══════════════════════════════════════════════════════════

SEMGREP_SEVERITY_MAP = {
    'ERROR':   8.5,   # High — definite security issue
    'WARNING': 5.0,   # Medium — potential security issue
    'INFO':    2.0,   # Low — informational
}

TRIVY_SEVERITY_MAP = {
    'CRITICAL': 9.5,  # Use CVSS score if available, else this
    'HIGH':     7.5,
    'MEDIUM':   5.0,
    'LOW':      2.0,
    'UNKNOWN':  1.0,
}

BANDIT_SEVERITY_MAP = {
    'HIGH':   8.5,   # High
    'MEDIUM': 5.0,   # Medium
    'LOW':    2.0,   # Low
}

OSV_SEVERITY_MAP = {
    'CRITICAL': 9.5,
    'HIGH':     7.5,
    'MODERATE': 5.0,
    'MEDIUM':   5.0,
    'LOW':      2.0,
}

# Grype reuses the Trivy severity score mapping (D6). Negligible and Unknown
# are the two lowest values; both are documented in the README.
GRYPE_SEVERITY_MAP = {
    'CRITICAL':   9.5,
    'HIGH':       7.5,
    'MEDIUM':     5.0,
    'MODERATE':   5.0,
    'LOW':        2.0,
    'UNKNOWN':    1.0,
    'NEGLIGIBLE': 0.5,
}

CVE_RE = re.compile(r'^CVE-\d{4}-\d+$', re.IGNORECASE)

# All Gitleaks findings are High by default
# A hardcoded secret is always a serious issue
GITLEAKS_DEFAULT_SEVERITY = 7.5


# ═══════════════════════════════════════════════════════════
# SEMGREP NORMALIZER
# ═══════════════════════════════════════════════════════════
def normalize_semgrep(raw_results):
    """
    Convert Semgrep raw JSON findings to common Finding format.

    Semgrep raw finding looks like:
    {
        "check_id": "python.lang.security.audit.subprocess-shell-true",
        "path": "app.py",
        "start": {"line": 42},
        "extra": {
            "message": "subprocess called with a shell",
            "severity": "ERROR"
        }
    }
    """
    findings = []

    for r in raw_results:
        raw_severity = r.get('extra', {}).get('severity', 'INFO').upper()

        finding = {
            'tool':                'semgrep',
            'rule_id':             r.get('check_id', 'unknown'),
            'file_path':           r.get('path', ''),
            'line_number':         r.get('start', {}).get('line'),
            'message':             r.get('extra', {}).get('message', ''),
            'raw_severity':        raw_severity,
            'normalized_severity': SEMGREP_SEVERITY_MAP.get(raw_severity, 2.0),
        }
        cwe = normalize_cwe(r.get('extra', {}).get('metadata', {}).get('cwe'))
        if cwe is not None:
            finding['cwe'] = cwe
        findings.append(finding)

    return findings


# ═══════════════════════════════════════════════════════════
# TRIVY NORMALIZER
# ═══════════════════════════════════════════════════════════
def normalize_trivy(raw_results):
    """
    Convert Trivy raw JSON findings to common Finding format.

    Trivy raw vulnerability looks like:
    {
        "VulnerabilityID": "CVE-2023-1234",
        "PkgName": "flask",
        "Severity": "HIGH",
        "Description": "A vulnerability in Flask...",
        "CVSS": {
            "nvd": {"V3Score": 7.8}
        }
    }

    We prefer the actual CVSS score over the label when available.
    """
    findings = []

    for v in raw_results:
        raw_severity = v.get('Severity', 'UNKNOWN').upper()

        # Try to get real CVSS v3 score from NVD
        cvss_score = None
        cvss_data = v.get('CVSS', {})
        for source_name, scores in cvss_data.items():
            if 'V3Score' in scores and scores['V3Score']:
                cvss_score = float(scores['V3Score'])
                break

        # Use real CVSS score if available, otherwise use our mapping
        normalized = cvss_score if cvss_score else TRIVY_SEVERITY_MAP.get(raw_severity, 1.0)
        normalized = min(normalized, 10.0)  # cap at 10

        findings.append({
            'tool':                'trivy',
            'rule_id':             v.get('VulnerabilityID', 'unknown'),
            'file_path':           v.get('PkgName', ''),
            'line_number':         None,   # Trivy doesn't give line numbers
            'message':             v.get('Description') or v.get('Title', ''),
            'raw_severity':        raw_severity,
            'normalized_severity': normalized,
        })

    return findings


# ═══════════════════════════════════════════════════════════
# GITLEAKS NORMALIZER
# ═══════════════════════════════════════════════════════════
def normalize_gitleaks(raw_results):
    """
    Convert Gitleaks raw JSON findings to common Finding format.

    Gitleaks raw finding looks like:
    {
        "RuleID": "aws-access-token",
        "File": "config.py",
        "StartLine": 15,
        "Secret": "AKIAIOSFODNN7EXAMPLE",
        "Description": "AWS Access Token"
    }

    We never store the actual secret value in the database —
    only the description and location.
    """
    findings = []

    for r in raw_results:
        description = r.get('Description') or r.get('RuleID', 'Unknown secret type')
        file_path   = r.get('File', '')
        line_number = r.get('StartLine')

        findings.append({
            'tool':                'gitleaks',
            'rule_id':             r.get('RuleID', 'unknown'),
            'file_path':           file_path,
            'line_number':         line_number,
            'message':             f"Hardcoded secret detected: {description}",
            'raw_severity':        'HIGH',
            'normalized_severity': GITLEAKS_DEFAULT_SEVERITY,
        })

    return findings


# ═══════════════════════════════════════════════════════════
# BANDIT NORMALIZER
# ═══════════════════════════════════════════════════════════
def normalize_bandit(raw_results):
    """Convert Bandit JSON results to the existing seven-key Finding shape.

    Bandit's `code` field contains a source snippet and is deliberately NOT
    copied: no snippet or secret is ever stored in DevGuard.
    """
    findings = []

    for r in raw_results:
        raw_severity = str(r.get('issue_severity', '')).upper()
        normalized = BANDIT_SEVERITY_MAP.get(raw_severity)
        if normalized is None:
            logger.warning("[BANDIT] unknown issue_severity %r; using LOW",
                           raw_severity)
            normalized = 2.0

        finding = {
            'tool':                'bandit',
            'rule_id':             r.get('test_id', 'unknown'),
            'file_path':           r.get('filename', ''),
            'line_number':         r.get('line_number'),
            'message':             r.get('issue_text', ''),
            'raw_severity':        raw_severity,
            'normalized_severity': normalized,
        }
        cwe = normalize_cwe(r.get('issue_cwe', {}).get('id')
                            if isinstance(r.get('issue_cwe'), dict) else None)
        if cwe is not None:
            finding['cwe'] = cwe
        findings.append(finding)

    return findings


# ═══════════════════════════════════════════════════════════
# OSV-SCANNER NORMALIZER (PATCH 25a)
# ═══════════════════════════════════════════════════════════
def normalize_package_name(name, ecosystem=None):
    """Return the stable package name used by SCA dedupe.

    All ecosystems are lower-cased. PyPI treats '_', '.' and '-' as the same
    separator; Maven keeps its 'group:artifact' form so it is not falsely
    linked to a Grype/Trivy short name from another tool.
    """
    text = str(name or '').strip()
    if not text:
        return ''
    if ':' in text or str(ecosystem or '').lower() == 'maven':
        return text.lower()
    normalized = text.lower()
    if str(ecosystem or '').lower() in ('', 'pypi', 'python'):
        normalized = re.sub(r'[._-]+', '-', normalized)
    return normalized


def _osv_cve_sort_key(value):
    match = re.match(r'^CVE-(\d+)-(\d+)$', str(value), re.IGNORECASE)
    if match:
        return (int(match.group(1)), int(match.group(2)), str(value).upper())
    return (10 ** 6, 10 ** 6, str(value).upper())


def _osv_canonical_id(ids):
    """Use the smallest CVE alias, otherwise the advisory's primary id."""
    clean = []
    for value in ids:
        text = str(value or '').strip()
        if text and text not in clean:
            clean.append(text)
    cves = [value for value in clean if CVE_RE.fullmatch(value)]
    if cves:
        return min(cves, key=_osv_cve_sort_key)
    return clean[0] if clean else 'unknown'


def _osv_severity(group, vulnerability):
    """Prefer OSV's numeric group max_severity, then its label map."""
    raw = ''
    database_specific = vulnerability.get('database_specific')
    if isinstance(database_specific, dict):
        raw = str(database_specific.get('severity') or '')
    if not raw:
        raw = str(vulnerability.get('severity_label') or '')

    normalized = None
    max_severity = group.get('max_severity')
    if max_severity not in (None, ''):
        try:
            value = float(max_severity)
            if 0.0 <= value <= 10.0:
                normalized = min(value, 10.0)
        except (TypeError, ValueError):
            pass
    if normalized is None:
        normalized = OSV_SEVERITY_MAP.get(raw.upper(), 1.0)
    if not raw:
        for label, score in OSV_SEVERITY_MAP.items():
            if score == normalized:
                raw = label
                break
    return (raw.upper() or 'UNKNOWN'), normalized


def _osv_fixed_version(vulnerability, package_name, ecosystem):
    """Return distinct fixed values for the finding's package and ecosystem.

    Package names are normalized with normalize_package_name and ecosystem
    names are compared case-insensitively. No version string is compared and
    no attempt is made to guess which range contains the installed version.
    """
    wanted_name = normalize_package_name(package_name, ecosystem)
    wanted_ecosystem = str(ecosystem or '').strip().lower()
    fixed_values = []
    for affected in vulnerability.get('affected') or []:
        if not isinstance(affected, dict):
            continue
        package = affected.get('package')
        if not isinstance(package, dict):
            continue
        affected_name = normalize_package_name(package.get('name'),
                                                package.get('ecosystem'))
        affected_ecosystem = str(package.get('ecosystem') or '').strip().lower()
        if affected_name != wanted_name:
            continue
        if wanted_ecosystem and affected_ecosystem != wanted_ecosystem:
            continue
        for version_range in affected.get('ranges') or []:
            if not isinstance(version_range, dict):
                continue
            for event in version_range.get('events') or []:
                if not isinstance(event, dict) or not event.get('fixed'):
                    continue
                value = str(event['fixed'])
                if value not in fixed_values:
                    fixed_values.append(value)
    return fixed_values[:3]


def _osv_vulnerability_index(raw_results):
    index = {}
    for result in raw_results or []:
        if not isinstance(result, dict):
            continue
        for entry in result.get('packages') or []:
            if not isinstance(entry, dict):
                continue
            for vulnerability in entry.get('vulnerabilities') or []:
                if isinstance(vulnerability, dict) and vulnerability.get('id'):
                    index[str(vulnerability['id'])] = vulnerability
    return index


def _osv_primary_vulnerability(group, index):
    for key in ('ids', 'aliases'):
        for value in group.get(key) or []:
            found = index.get(str(value))
            if found is not None:
                return found
    return {}


def _osv_message(canonical_id, vulnerability, version, fixed, source_path):
    summary = str(vulnerability.get('summary')
                  or vulnerability.get('details') or '').strip()
    parts = [summary or canonical_id]
    if version:
        parts.append(f'installed {version}')
    if len(fixed) == 1:
        parts.append(f'fixed {fixed[0]}')
    elif fixed:
        parts.append('fixed in ' + ' or '.join(fixed))
    else:
        parts.append('no fixed version')
    if source_path:
        parts.append('source ' + os.path.basename(str(source_path).rstrip('/\\')))
    return '; '.join(parts)


def normalize_osv(raw_results):
    """Convert OSV result groups into the existing seven-key Finding shape.

    OSV repeats one advisory in several `results[].packages[].groups[]` entries
    when the same dependency is found in more than one lock file. One finding
    is kept per (normalized package, canonical CVE alias) so a single advisory
    is not counted several times in a scan.
    """
    findings = []
    seen = set()
    index = _osv_vulnerability_index(raw_results)

    for result in raw_results or []:
        if not isinstance(result, dict):
            continue
        source = result.get('source')
        source_path = source.get('path') if isinstance(source, dict) else None
        for entry in result.get('packages') or []:
            if not isinstance(entry, dict):
                continue
            package = entry.get('package')
            if not isinstance(package, dict):
                continue
            name = normalize_package_name(package.get('name'),
                                          package.get('ecosystem'))
            version = str(package.get('version') or '')

            groups = entry.get('groups')
            if not isinstance(groups, list) or not groups:
                groups = [{
                    'ids': [v.get('id') for v in
                            (entry.get('vulnerabilities') or [])
                            if isinstance(v, dict)],
                    'aliases': [],
                    'max_severity': None,
                }]

            for group in groups:
                if not isinstance(group, dict):
                    continue
                vulnerability = _osv_primary_vulnerability(group, index)
                ids = []
                for key in ('ids', 'aliases'):
                    ids.extend(group.get(key) or [])
                ids.append(vulnerability.get('id'))
                ids.extend(vulnerability.get('aliases') or [])
                canonical = _osv_canonical_id(ids)
                key = (name, canonical)
                if not name or not canonical or key in seen:
                    continue
                seen.add(key)

                raw_severity, normalized = _osv_severity(group, vulnerability)
                findings.append({
                    'tool':                'osv',
                    'rule_id':             canonical,
                    'file_path':           name,
                    'line_number':         None,
                    'message':             _osv_message(
                        canonical, vulnerability, version,
                        _osv_fixed_version(
                            vulnerability, package.get('name'),
                            package.get('ecosystem')),
                        source_path),
                    'raw_severity':        raw_severity,
                    'normalized_severity': normalized,
                })
    return findings


# ═══════════════════════════════════════════════════════════
# GRYPE NORMALIZER (PATCH 25b)
# ═══════════════════════════════════════════════════════════
GRYPE_LANGUAGE_ECOSYSTEM = {
    'python': 'PyPI',
    'java': 'Maven',
    'javascript': 'npm',
    'go': 'Go',
}


def _grype_ecosystem(artifact):
    language = str(artifact.get('language') or '').strip().lower()
    if language in GRYPE_LANGUAGE_ECOSYSTEM:
        return GRYPE_LANGUAGE_ECOSYSTEM[language]
    artifact_type = str(artifact.get('type') or '').strip().lower()
    for key, value in GRYPE_LANGUAGE_ECOSYSTEM.items():
        if key in artifact_type:
            return value
    return ''


def _grype_purl_name(purl, ecosystem):
    """Return a package name from a Grype purl, or '' if it cannot be parsed.

    A purl is shaped like `pkg:<type>/<namespace>/<name>@<version>?<qualifiers>`.
    Maven uses `groupId/artifactId`; qualifiers and version must be stripped and
    percent-encoding decoded before building `groupId:artifactId`.
    """
    text = str(purl or '').strip()
    if not text.lower().startswith('pkg:'):
        return ''
    try:
        from urllib.parse import unquote

        body = text[4:]
        body = body.split('?', 1)[0]
        body = body.split('#', 1)[0]
        if '/' in body:
            kind, rest = body.split('/', 1)
        else:
            kind, rest = body, ''
        kind = unquote(kind).lower()
        rest = rest.split('@', 1)[0]
        if not rest:
            return ''
        parts = [unquote(part) for part in rest.split('/') if part]
        if not parts:
            return ''
        if kind == 'maven' and len(parts) >= 2:
            return f'{parts[0]}:{parts[1]}'
        return parts[-1]
    except Exception:
        return ''


def _grype_package_name(artifact):
    ecosystem = _grype_ecosystem(artifact)
    purl_name = _grype_purl_name(artifact.get('purl'), ecosystem)
    if ecosystem == 'Maven' and ':' in purl_name:
        return normalize_package_name(purl_name, ecosystem), ecosystem
    raw_name = purl_name or str(artifact.get('name') or '')
    return normalize_package_name(raw_name, ecosystem or None), ecosystem


def _grype_canonical_id(vulnerability, related):
    ids = []
    for value in [vulnerability.get('id')] + list(related or []):
        text = str(value or '').strip()
        if text and text not in ids:
            ids.append(text)
    cves = [value for value in ids if CVE_RE.fullmatch(value)]
    if cves:
        return min(cves, key=_osv_cve_sort_key)
    return ids[0] if ids else 'unknown'


def _grype_fixed_versions(vulnerability):
    fix = vulnerability.get('fix')
    if not isinstance(fix, dict):
        return []
    raw = fix.get('versions')
    if raw is None:
        raw = []
    if isinstance(raw, (str, bytes)) or not hasattr(raw, '__iter__'):
        raw = [raw]
    values = []
    for value in raw:
        text = str(value or '').strip()
        if text and text not in values:
            values.append(text)
        if len(values) == 3:
            break
    return values


def _grype_message(canonical_id, vulnerability, version, fixed, source_path):
    summary = str(vulnerability.get('description')
                  or vulnerability.get('summary') or '').strip()
    parts = [summary or canonical_id]
    if version:
        parts.append(f'installed {version}')
    if len(fixed) == 1:
        parts.append(f'fixed {fixed[0]}')
    elif fixed:
        parts.append('fixed in ' + ' or '.join(fixed))
    else:
        parts.append('no fixed version')
    if source_path:
        parts.append('source ' + os.path.basename(str(source_path).rstrip('/\\')))
    return '; '.join(parts)


def normalize_grype(raw_results):
    """Convert Grype matches into the existing seven-key Finding shape.

    D5: `rule_id` is the smallest CVE among the primary and related ids,
    otherwise the primary id. Package name comes from the purl for Maven
    groupId:artifactId and is normalized with normalize_package_name for SCA
    dedupe. Repeated (normalized package, canonical id) matches are folded.
    """
    findings = []
    seen = set()
    for entry in raw_results or []:
        if not isinstance(entry, dict):
            continue
        vulnerability = entry.get('vulnerability')
        if not isinstance(vulnerability, dict):
            vulnerability = {}
        artifact = entry.get('artifact')
        if not isinstance(artifact, dict):
            artifact = {}
        related = []
        for rel in entry.get('relatedVulnerabilities') or []:
            if isinstance(rel, dict) and rel.get('id'):
                related.append(rel.get('id'))
        canonical = _grype_canonical_id(vulnerability, related)
        name, ecosystem = _grype_package_name(artifact)
        if not name or not canonical:
            continue
        key = (name, canonical)
        if key in seen:
            continue
        seen.add(key)

        severity = str(vulnerability.get('severity') or 'UNKNOWN').upper()
        normalized = GRYPE_SEVERITY_MAP.get(severity, 1.0)
        version = str(artifact.get('version') or '')
        source_path = None
        raw_locations = entry.get('locations') or []
        if raw_locations and isinstance(raw_locations[0], dict):
            source_path = raw_locations[0].get('path')
        findings.append({
            'tool':                'grype',
            'rule_id':             canonical,
            'file_path':           name,
            'line_number':         None,
            'message':             _grype_message(
                canonical, vulnerability, version,
                _grype_fixed_versions(vulnerability), source_path),
            'raw_severity':        severity,
            'normalized_severity': normalized,
        })
    return findings


# ═══════════════════════════════════════════════════════════
# COMBINE ALL RESULTS
# ═══════════════════════════════════════════════════════════
def parse_all_results(semgrep_raw, trivy_raw, gitleaks_raw):
    """
    Normalize and combine results from all three scanners
    into one unified list of findings.

    This is the single handoff point between raw scanner
    output and your database schema.
    """
    semgrep_findings  = normalize_semgrep(semgrep_raw)
    trivy_findings    = normalize_trivy(trivy_raw)
    gitleaks_findings = normalize_gitleaks(gitleaks_raw)

    logger.info(f"[PARSER] Semgrep findings:  {len(semgrep_findings)}")
    logger.info(f"[PARSER] Trivy findings:    {len(trivy_findings)}")
    logger.info(f"[PARSER] Gitleaks findings: {len(gitleaks_findings)}")

    all_findings = semgrep_findings + trivy_findings + gitleaks_findings

    logger.info(f"[PARSER] Total unified findings: {len(all_findings)}")
    return all_findings