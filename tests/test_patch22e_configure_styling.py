"""Patch 22e failing-first CSS coverage test for the Configure page.

Static project classes used by repo_config.html must each have at least one
rule in main.css. Jinja fragments, dynamic class suffixes and external
FontAwesome icon classes are excluded: they are not owned by main.css.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / 'dashboard/templates/repo_config.html'
CSS = ROOT / 'dashboard/static/css/main.css'


def _static_classes(html):
    classes = set()
    for value in re.findall(r'class="([^"]*)"', html):
        cleaned = re.sub(r'\{\{.*?\}\}|\{%.*?%\}', ' ', value)
        for token in cleaned.split():
            if token == 'fas' or token.startswith('fa-'):
                continue
            if token.endswith('-'):
                continue
            if not re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]*', token):
                continue
            classes.add(token)
    return sorted(classes)


def test_every_static_configure_class_has_a_css_rule():
    classes = _static_classes(TEMPLATE.read_text(encoding='utf-8'))
    css = CSS.read_text(encoding='utf-8')
    print('classes checked: ' + ', '.join(classes))

    missing = [
        name for name in classes
        if not re.search(r'\.' + re.escape(name) + r'(?![\w-])', css)
    ]
    assert not missing, 'classes without a main.css rule: ' + ', '.join(missing)


def _css():
    return CSS.read_text(encoding='utf-8')


def test_configure_actions_use_the_app_button_footprint():
    css = _css()
    assert re.search(r'\.btn-save\s*\{[^}]*background:\s*var\(--accent\)', css)
    assert re.search(r'\.btn-save\s*\{[^}]*color:\s*var\(--bg-base\)', css)
    assert re.search(r'\.btn-save\s*,\s*\.btn-cancel\s*\{[^}]*padding:\s*'
                     r'var\(--space-1\)\s+var\(--space-4\)', css)
    assert re.search(r'\.btn-save\s*,\s*\.btn-cancel\s*\{[^}]*border-radius:\s*'
                     r'var\(--radius-md\)', css)
    assert re.search(r'\.btn-save:hover\s*\{[^}]*background:\s*'
                     r'var\(--bg-hover\)', css)
    assert re.search(r'\.btn-save:focus-visible[\s\S]{0,200}?\{[^}]*'
                     r'outline:', css)
    assert re.search(r'\.btn-save:disabled\s*\{[^}]*opacity:', css)
    assert re.search(r'\.btn-save\s*,\s*\.btn-cancel\s*\{[^}]*min-height:\s*'
                     r'var\(--control-height\)', css)
    assert re.search(r'\.btn-save\s*,\s*\.btn-cancel\s*\{[^}]*padding:\s*'
                     r'var\(--space-1\)\s+var\(--space-4\)', css)
    assert re.search(r'\.form-actions\s*\{[^}]*display:\s*flex[^}]*gap:', css)


def test_threshold_row_and_description_are_styled():
    css = _css()
    assert re.search(r'\.threshold-row\s*\{[^}]*display:\s*flex[^}]*gap:', css)
    assert re.search(r'\.threshold-value\s*,\s*\.threshold-max\s*\{[^}]*'
                     r'flex:\s*0\s+0\s+auto', css)
    slider = re.escape('.threshold-row input[type="range"]')
    assert re.search(slider + r'\s*\{[^}]*flex:\s*1\s+1\s+auto', css)
    assert re.search(slider + r'\s*\{[^}]*min-width:\s*0', css)
    assert re.search(slider + r'::-webkit-slider-thumb\s*\{[^}]*'
                     r'background:\s*var\(--accent\)', css)
    assert re.search(slider + r'::-moz-range-thumb\s*\{[^}]*'
                     r'background:\s*var\(--accent\)', css)
    assert re.search(r'\.form-description\s*\{[^}]*overflow-wrap:\s*'
                     r'anywhere', css)


def test_dead_button_and_toggle_selectors_are_removed():
    css = _css()
    assert '.btn-save-config' not in css
    assert '.toggle-switch' not in css
    assert '.toggle-slider' in css
