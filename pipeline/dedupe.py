"""Pure duplicate-finding planning for DevGuard scans.

The planner is deterministic, side-effect-free, and does not mutate findings
or touch the database. Callers guarantee findings belong to one scan.
"""
from __future__ import annotations

from collections import defaultdict

from pipeline.scanners.parser import normalize_package_name
from shared.cwe import normalize_cwe


def _safe_int(value):
    try:
        if isinstance(value, bool):
            return None
        return int(value)
    except Exception:
        return None


def _finding_attr(finding, name, default=None):
    try:
        if isinstance(finding, dict):
            return finding.get(name, default)
        return getattr(finding, name, default)
    except Exception:
        return default


def _normalized_severity(finding):
    value = _finding_attr(finding, "normalized_severity", None)
    try:
        if value is None or isinstance(value, bool):
            return 0.0
        return float(value)
    except Exception:
        return 0.0


def _registry_index_map():
    """Return {tool_id: index} from the live scanner registry."""
    try:
        from pipeline.scanners.registry import list_scanners

        scanners = list_scanners() or []
        mapping = {}
        for i, spec in enumerate(scanners):
            tool_id = getattr(spec, "id", None)
            if isinstance(tool_id, str) and tool_id:
                mapping[tool_id] = i
        return mapping
    except Exception:
        return {}


def _category_map():
    try:
        from pipeline.scanners.registry import list_scanners

        scanners = list_scanners() or []
        mapping = {}
        for spec in scanners:
            tool_id = getattr(spec, "id", None)
            cat = getattr(spec, "category", None)
            if isinstance(tool_id, str) and tool_id and isinstance(cat, str):
                mapping[tool_id] = cat
        return mapping
    except Exception:
        return {}


def _is_candidate(finding, categories):
    if _finding_attr(finding, "duplicate_of_id", None) is not None:
        return False
    fid = _safe_int(_finding_attr(finding, "id", None))
    if fid is None:
        return False
    tool = _finding_attr(finding, "tool", None)
    if not isinstance(tool, str) or not tool:
        return False
    category = categories.get(tool)
    if category == "secrets":
        return False
    if category not in ("sast", "sca"):
        return False
    return True


def _sast_key(finding):
    file_path = _finding_attr(finding, "file_path", None)
    line_number = _safe_int(_finding_attr(finding, "line_number", None))
    if not isinstance(file_path, str) or not file_path or line_number is None:
        return None
    cwe_text = normalize_cwe(_finding_attr(finding, "cwe", None))
    if not cwe_text:
        return None
    cwes = frozenset(cwe_text.split(","))
    if not cwes:
        return None
    return ("sast", file_path, line_number, cwes)


def _sca_key(finding):
    file_path = _finding_attr(finding, "file_path", None)
    rule_id = _finding_attr(finding, "rule_id", None)
    if not isinstance(file_path, str) or not file_path:
        return None
    if not isinstance(rule_id, str):
        return None
    rule_id = rule_id.strip().upper()
    if not rule_id:
        return None
    # Patch 25a: OSV's PyPI names use a different case/separator convention
    # from Trivy's. Normalize the package before comparing, but keep Maven's
    # group:artifact form so a short Grype name is not falsely linked.
    ecosystem = 'Maven' if ':' in file_path else 'PyPI'
    package = normalize_package_name(file_path, ecosystem)
    return ("sca", package, rule_id)


def _survivor_rank(finding, registry_index):
    fid = _safe_int(_finding_attr(finding, "id", None))
    tool = _finding_attr(finding, "tool", None)
    unknown_index = len(registry_index) + 1000
    tool_index = registry_index.get(tool, unknown_index) if isinstance(tool, str) else unknown_index
    # Higher severity wins, then earlier registry order, then lowest id.
    return (-_normalized_severity(finding), tool_index, fid if fid is not None else 10 ** 12)


def plan_duplicates(findings):
    """Return {duplicate_id: survivor_id} for one scan.

    Only rows with duplicate_of_id None and usable integer ids are candidates.
    Secrets are never merged. Same tool is never merged, including indirectly.
    """
    try:
        items = list(findings or [])
    except Exception:
        return {}

    registry_index = _registry_index_map()
    categories = _category_map()

    candidates = []
    for f in items:
        try:
            if _is_candidate(f, categories):
                candidates.append(f)
        except Exception:
            continue

    # Build SAST groups by overlapping CWE sets.
    sast_groups = []
    sast_candidates = []
    for f in candidates:
        if categories.get(_finding_attr(finding=f, name="tool")) != "sast":
            continue
        key = _sast_key(f)
        if key is None:
            continue
        sast_candidates.append((f, key[3]))  # (finding, cwe_set)

    # Group by file+line first, then merge by CWE overlap.
    by_file_line = defaultdict(list)
    for f, cwes in sast_candidates:
        by_file_line[( _finding_attr(f, "file_path"), _safe_int(_finding_attr(f, "line_number")) )].append((f, cwes))

    for group_items in by_file_line.values():
        # Union-find/connected components by overlapping CWE sets.
        n = len(group_items)
        parent = list(range(n))

        def find(a):
            while parent[a] != a:
                parent[a] = parent[parent[a]]
                a = parent[a]
            return a

        def union(a, b):
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[rb] = ra

        for i in range(n):
            for j in range(i + 1, n):
                if group_items[i][1] & group_items[j][1]:
                    union(i, j)
        comps = defaultdict(list)
        for i, (f, _cwes) in enumerate(group_items):
            comps[find(i)].append(f)
        for comp in comps.values():
            if len(comp) > 1:
                sast_groups.append(comp)

    # SCA groups by exact key.
    sca_map = defaultdict(list)
    for f in candidates:
        if categories.get(_finding_attr(finding=f, name="tool")) != "sca":
            continue
        key = _sca_key(f)
        if key is None:
            continue
        sca_map[key].append(f)
    sca_groups = [g for g in sca_map.values() if len(g) > 1]

    mapping = {}
    for group in sast_groups + sca_groups:
        try:
            by_tool = defaultdict(list)
            for f in group:
                tool = _finding_attr(f, "tool")
                fid = _safe_int(_finding_attr(f, "id"))
                if isinstance(tool, str) and tool and fid is not None:
                    by_tool[tool].append(f)
            if len(by_tool) < 2:
                continue
            representatives = []
            for tool, tool_findings in by_tool.items():
                # Pick one representative per tool; extras stay unmerged.
                rep = min(tool_findings, key=lambda x: _survivor_rank(x, registry_index))
                representatives.append(rep)
            if len(representatives) < 2:
                continue
            survivor = min(representatives, key=lambda x: _survivor_rank(x, registry_index))
            survivor_id = _safe_int(_finding_attr(survivor, "id"))
            if survivor_id is None:
                continue
            for rep in representatives:
                rep_id = _safe_int(_finding_attr(rep, "id"))
                if rep_id is None or rep_id == survivor_id:
                    continue
                # Do not override an existing mapping; deterministic first wins is avoided
                # by building from stable groups, but keep safe.
                if rep_id not in mapping:
                    mapping[rep_id] = survivor_id
        except Exception:
            continue

    return mapping


def apply_duplicate_links(db, findings):
    """Compute duplicate plan and set duplicate_of_id on duplicate rows only.

    Sets attributes only and returns mapping. Caller commits. Never raises.
    """
    try:
        mapping = plan_duplicates(findings)
        if not mapping:
            return {}
        by_id = {}
        for f in list(findings or []):
            fid = _safe_int(_finding_attr(f, "id", None))
            if fid is not None:
                by_id[fid] = f
        for dup_id, survivor_id in mapping.items():
            dup = by_id.get(dup_id)
            if dup is None:
                continue
            try:
                if _finding_attr(dup, "duplicate_of_id", None) is None:
                    setattr(dup, "duplicate_of_id", survivor_id)
            except Exception:
                continue
        return mapping
    except Exception:
        return {}
