"""Unit tests for the pure listing helpers (no Flask app required)."""
from dashboard.listing import (
    build_page_window, choose, escape_like, parse_int,
)


def test_parse_int_falls_back_and_clamps():
    assert parse_int('12', 1, 1, 10) == 10
    assert parse_int('-3', 1, 1, 10) == 1
    assert parse_int('abc', 7, 1, 10) == 7
    assert parse_int('', 7, 1, 10) == 7
    assert parse_int(None, 7, 1, 10) == 7
    assert parse_int(True, 7, 1, 10) == 7
    assert parse_int('999999999999999999999999', 1, 1, 100) == 100


def test_choose_only_accepts_whitelisted_values():
    allowed = {'25', '50', '100'}
    assert choose('50', allowed, '25') == '50'
    assert choose('7', allowed, '25') == '25'
    assert choose('<script>', allowed, '25') == '25'
    assert choose(None, allowed, '25') == '25'


def test_escape_like_metacharacters():
    assert escape_like('100%_\\x') == '100\\%\\_\\\\x'
    assert escape_like('plain') == 'plain'
    assert escape_like(123) == '123'


def test_build_page_window_is_short_and_includes_edges():
    assert build_page_window(1, 1) == [1]
    assert build_page_window(1, 8) == [1, 2, None, 8]
    assert build_page_window(4, 8) == [1, None, 3, 4, 5, None, 8]
    assert build_page_window(8, 8) == [1, None, 7, 8]
