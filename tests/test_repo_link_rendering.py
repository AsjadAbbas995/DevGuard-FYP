"""DG-C02: only validated GitHub HTTPS URLs may become clickable links."""
import re
from datetime import datetime

import pytest

from shared.validators import is_safe_github_url


@pytest.fixture(scope='module')
def app():
    from dashboard.app import create_app
    return create_app()


def render_repos(app, urls):
    from flask import render_template
    from shared.models import Repo
    repos = [
        Repo(id=i + 1, name=f'repo{i}', github_url=u,
             created_at=datetime(2026, 1, 1), blocked_pushes=0)
        for i, u in enumerate(urls)
    ]
    with app.test_request_context('/repositories'):
        return render_template('repositories.html', repos=repos)


def hrefs(html):
    return re.findall(r'href="([^"]*)"', html)


# 11. Safe repository link rendering ------------------------------------------
def test_valid_github_url_is_a_clickable_link(app):
    html = render_repos(app, ['https://github.com/octocat/my-project.git'])
    assert 'href="https://github.com/octocat/my-project.git"' in html
    assert 'rel="noopener noreferrer"' in html


@pytest.mark.parametrize('bad', [
    'javascript:alert(document.cookie)',
    'JaVaScRiPt:alert(1)',
    'data:text/html,<script>alert(1)</script>',
    'vbscript:msgbox(1)',
    'file:///etc/passwd',
    'http://github.com/octocat/r.git',
    'https://evil.example/octocat/r.git',
    'https://user:pw@github.com/octocat/r.git',
    '//evil.example/x',
    '/relative/path',
])
def test_unsafe_urls_are_never_rendered_as_links(app, bad):
    html = render_repos(app, [bad])
    assert not is_safe_github_url(bad)
    assert bad not in hrefs(html)
    assert not any(h.lower().startswith(('javascript:', 'data:', 'vbscript:', 'file:'))
                   for h in hrefs(html))


def test_unsafe_value_is_shown_as_escaped_plain_text(app):
    html = render_repos(app, ['javascript:alert("x")<b>'])
    assert 'javascript:alert(&#34;x&#34;)&lt;b&gt;' in html
    assert '<b>' not in html.split('Connected Repositories')[1]


def test_mixed_list_only_links_the_valid_one(app):
    good = 'https://github.com/octocat/ok.git'
    html = render_repos(app, ['javascript:alert(1)', good, 'file:///x'])
    repo_links = [h for h in hrefs(html) if 'github.com' in h]
    assert repo_links == [good]
