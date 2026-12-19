"""Static guard: every third-party runtime import must be pinned in requirements.txt."""
import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCAN_PATHS = ('pipeline', 'shared', 'dashboard', 'run.py')

# Import name -> distribution name when they differ.
IMPORT_TO_DISTRIBUTION = {
    'git': 'GitPython',
    'dotenv': 'python-dotenv',
    'flask_login': 'Flask-Login',
    'flask_sqlalchemy': 'Flask-SQLAlchemy',
    'flask_bcrypt': 'Flask-Bcrypt',
    'PIL': 'pillow',
    'psycopg2': 'psycopg2-binary',
    'reportlab': 'reportlab',
    'bcrypt': 'bcrypt',
}

_REQ_NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]*')


def _normalise(name):
    """PEP 503 style: lower-case and collapse runs of -_. into one hyphen."""
    return re.sub(r'[-_.]+', '-', name).lower()


def _requirement_names():
    names = set()
    for raw in (ROOT / 'requirements.txt').read_text().splitlines():
        line = raw.split('#', 1)[0].strip()
        if not line or line.startswith('-'):
            continue
        match = _REQ_NAME.match(line)
        if match:
            names.add(_normalise(match.group(0)))
    return names


def _local_top_level_names():
    """Packages/modules shipped by this repository, not third-party code."""
    names = {'tests'}
    for entry in ROOT.iterdir():
        if entry.name.startswith('.') or entry.name in {'venv', 'tmp_scans', '__pycache__'}:
            continue
        if entry.is_dir() and not (entry / '__init__.py').exists():
            continue
        if entry.is_file() and entry.suffix != '.py':
            continue
        names.add(entry.stem if entry.is_file() else entry.name)
    return names


def _python_files():
    for relative in SCAN_PATHS:
        path = ROOT / relative
        if path.is_dir():
            yield from sorted(
                p for p in path.rglob('*.py') if '__pycache__' not in p.parts
            )
        elif path.is_file():
            yield path


def _third_party_imports():
    stdlib = set(sys.stdlib_module_names)
    local = _local_top_level_names()
    found = set()
    for path in _python_files():
        tree = ast.parse(path.read_text(), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                modules = [node.module]
            else:
                continue
            for module in modules:
                top = module.split('.', 1)[0]
                if top in {'__future__'} or top in stdlib or top in local:
                    continue
                found.add(top)
    return found


def test_runtime_imports_are_declared_in_requirements():
    declared = _requirement_names()
    missing = {}
    for module in sorted(_third_party_imports()):
        distribution = IMPORT_TO_DISTRIBUTION.get(module, module)
        if _normalise(distribution) not in declared:
            missing[module] = distribution
    assert not missing, (
        'Runtime imports missing from requirements.txt: '
        + ', '.join(f'{module} -> {dist}' for module, dist in missing.items())
    )
