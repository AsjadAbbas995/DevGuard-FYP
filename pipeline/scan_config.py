"""Build and validate per-repo scan configuration.

All job-config build paths should use build_scan_config so run_* flags,
severity threshold, and scanner options are normalized consistently.
"""
import json
import logging

from pipeline.scanners import registry

logger = logging.getLogger(__name__)

SCANNER_RUN_FIELDS = (
    'run_semgrep', 'run_trivy', 'run_gitleaks', 'run_bandit', 'run_osv',
    'run_grype',
)


def _coerce_scanner_options(raw):
    if raw is None:
        return {}
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        raw = raw.strip()
        if not raw:
            return {}
        try:
            value = json.loads(raw)
        except Exception:
            logger.warning("[CONFIG] Ignoring malformed scanner_options JSON")
            return {}
        return value if isinstance(value, dict) else {}
    return {}


def normalize_scanner_options(raw, *, warn=True):
    """Return a safely validated {scanner_id: [option_id,...]} mapping.

    Unknown scanners/options, malformed shapes, duplicates, and conflicts are
    ignored with warnings. This is used when reading stored config (S5) and
    when building job configs.
    """
    data = _coerce_scanner_options(raw)
    if not data:
        if raw not in (None, '', {}):
            if warn:
                logger.warning("[CONFIG] Ignoring malformed scanner_options")
        return {}

    normalized = {}
    for scanner_id, option_ids in data.items():
        if not isinstance(scanner_id, str):
            if warn:
                logger.warning("[CONFIG] Ignoring non-string scanner in scanner_options")
            continue
        spec = registry.get_scanner(scanner_id)
        if spec is None or not spec.config_selectable:
            if warn:
                logger.warning("[CONFIG] Ignoring unknown/stale scanner in scanner_options: %r",
                               scanner_id)
            continue
        raw_ids = option_ids
        if isinstance(raw_ids, (str, bytes)) or not hasattr(raw_ids, '__iter__'):
            if warn:
                logger.warning("[CONFIG] Ignoring malformed option list for %s", scanner_id)
            continue
        clean = []
        seen = set()
        for option_id in raw_ids:
            if not isinstance(option_id, str):
                if warn:
                    logger.warning("[CONFIG] Ignoring non-string option id for %s",
                                   scanner_id)
                continue
            if option_id in seen:
                if warn:
                    logger.warning("[CONFIG] Ignoring duplicate option id for %s: %s",
                                   scanner_id, option_id)
                continue
            if option_id not in {o.id for o in spec.options}:
                if warn:
                    logger.warning("[CONFIG] Ignoring unknown/stale option id for %s: %s",
                                   scanner_id, option_id)
                continue
            seen.add(option_id)
            clean.append(option_id)
        if not clean:
            continue
        try:
            resolved = registry.resolve_options(scanner_id, clean)
        except ValueError as e:
            if warn:
                logger.warning("[CONFIG] Ignoring invalid scanner_options for %s: %s",
                               scanner_id, e)
            continue
        ids = [o.id for o in resolved]
        if ids:
            normalized[scanner_id] = ids
    return normalized


def serialize_scanner_options(options):
    normalized = normalize_scanner_options(options, warn=False)
    if not normalized:
        return None
    return json.dumps(normalized, sort_keys=True, separators=(',', ':'))


def build_scan_config(repo_or_config):
    """Build the job/config dict from a Repo or RepoConfig-like object.

    Defaults match today's behavior: all six scanners enabled, no options,
    severity threshold 0.0.
    """
    cfg = repo_or_config
    if cfg is not None and hasattr(cfg, 'config'):
        cfg = cfg.config
    if cfg is None:
        cfg = {}

    def get(name, default):
        if isinstance(cfg, dict):
            return cfg.get(name, default)
        return getattr(cfg, name, default)

    data = {
        'run_semgrep': bool(get('run_semgrep', True)),
        'run_trivy': bool(get('run_trivy', True)),
        'run_gitleaks': bool(get('run_gitleaks', True)),
        'run_osv': bool(get('run_osv', True)),
        'run_grype': bool(get('run_grype', True)),
        'severity_threshold': float(get('severity_threshold', 0.0) or 0.0),
    }
    # Patch 21b job shapes are preserved for the default (enabled) setting:
    # the engine already defaults Bandit to enabled. Only an explicit
    # disable is carried into the job config.
    bandit_value = get('run_bandit', None)
    if bandit_value is not None and not bool(bandit_value):
        data['run_bandit'] = False
    options = normalize_scanner_options(get('scanner_options', None))
    # S6: keep disabled tool options remembered in storage, but inactive for run.
    active_options = {}
    for scanner_id, ids in options.items():
        flag = f'run_{scanner_id}'
        if data.get(flag, True):
            active_options[scanner_id] = ids
    if active_options:
        data['scanner_options'] = active_options
    return data


def any_scanner_enabled(config):
    config = config or {}
    return any(bool(config.get(flag, False)) for flag in SCANNER_RUN_FIELDS)
