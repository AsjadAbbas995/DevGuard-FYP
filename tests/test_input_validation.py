"""DG-C02: untrusted webhook input must be validated before use."""
import json

import pytest

from shared.validators import (
    validate_clone_url, validate_repo_name, validate_push_payload,
    is_safe_github_url,
)
from tests.conftest import VALID_SHA, push_payload, post_push

VALID_URLS = [
    'https://github.com/octocat/my-project.git',
    'https://github.com/octocat/my-project',
    'https://github.com/Octo-Cat/Hello_World.v2.git',
    'https://github.com/octocat/.github.git',
]

INVALID_URLS = [
    '',
    None,
    123,
    ['https://github.com/o/r.git'],
    'http://github.com/octocat/r.git',               # not https
    'git://github.com/octocat/r.git',
    'ssh://git@github.com/octocat/r.git',
    'git@github.com:octocat/r.git',
    'file:///etc/passwd',
    '/home/user/private-repo',
    'C:\\Users\\me\\repo',
    '../../etc',
    'javascript:alert(1)',
    'https://evil.example/octocat/r.git',            # other host
    'https://github.com.evil.example/octocat/r.git',
    'https://evil.example/github.com/octocat/r.git',
    'https://gist.github.com/octocat/r.git',
    'https://www.github.com/octocat/r.git',
    'https://GITHUB.COM/octocat/r.git',
    'https://user:pass@github.com/octocat/r.git',    # credentials
    'https://token@github.com/octocat/r.git',
    'https://github.com:8443/octocat/r.git',         # port
    'https://github.com:443/octocat/r.git',
    'https://github.com/octocat/r.git?x=1',          # query
    'https://github.com/octocat/r.git#frag',         # fragment
    'https://github.com/octocat/r.git;param',
    'https://github.com/octocat',                    # missing repo
    'https://github.com/',
    'https://github.com',
    'https://github.com/octocat/r/extra.git',        # extra segment
    'https://github.com/octocat/r.git/',             # trailing slash
    'https://github.com//r.git',
    'https://github.com/octocat/../r.git',
    'https://github.com/octocat/..',
    'https://github.com/octocat/.',
    'https://github.com/octocat/r%2e%2e.git',        # percent-encoding
    'https://github.com/octocat/r.git\n',            # trailing newline
    'https://github.com/octocat/r.git ',
    ' https://github.com/octocat/r.git',
    'https://github.com/octo cat/r.git',
    'https://github.com/octocat/r\\x.git',
    'https://github.com/-octocat/r.git',             # invalid owner
    'https://github.com/' + 'a' * 40 + '/r.git',      # owner too long
    'https://github.com/octocat/' + 'r' * 101,       # repo too long
    'https://github.com/octocat/r.git\x00',
    'https://github.com/octocat/réné.git',           # non-ASCII
]


# 6. Valid GitHub HTTPS clone URL -------------------------------------------
@pytest.mark.parametrize('url', VALID_URLS)
def test_valid_github_https_urls_are_accepted(url):
    canonical = validate_clone_url(url)
    assert canonical is not None
    assert canonical.startswith('https://github.com/')
    assert canonical.endswith('.git')
    assert is_safe_github_url(url)


def test_canonical_form_matches_what_github_sends():
    assert (validate_clone_url('https://github.com/octocat/my-project')
            == 'https://github.com/octocat/my-project.git')
    assert (validate_clone_url('https://github.com/octocat/my-project.git')
            == 'https://github.com/octocat/my-project.git')


# 5. Invalid clone URL --------------------------------------------------------
@pytest.mark.parametrize('url', INVALID_URLS)
def test_invalid_clone_urls_are_rejected(url):
    assert validate_clone_url(url) is None
    assert not is_safe_github_url(url)


@pytest.mark.parametrize('url', [
    'https://evil.example/octocat/my-project.git',
    'file:///etc/passwd',
    '/home/user/private-repo',
    'https://user:pw@github.com/octocat/my-project.git',
    'https://github.com:8443/octocat/my-project.git',
    'javascript:alert(1)',
])
def test_webhook_rejects_invalid_clone_url_and_queues_nothing(webhook_env, queued, url):
    client, jobs = queued
    payload = push_payload()
    payload['repository']['clone_url'] = url
    resp = post_push(client, payload)
    assert resp.status_code == 400
    assert jobs == []


def test_webhook_queues_the_canonical_url(webhook_env, queued):
    client, jobs = queued
    payload = push_payload()
    payload['repository']['clone_url'] = 'https://github.com/octocat/my-project'
    assert post_push(client, payload).status_code == 200
    assert jobs[0]['repo_url'] == 'https://github.com/octocat/my-project.git'


# 7. Malformed webhook payload -----------------------------------------------
@pytest.mark.parametrize('payload', [
    [],                                              # not an object
    'a string',
    42,
    {},                                              # nothing
    {'after': VALID_SHA},                            # no repository
    {'after': VALID_SHA, 'repository': 'x'},         # repository not an object
    {'after': VALID_SHA, 'repository': {}},          # empty repository
    push_payload(after=''),                          # empty commit
    push_payload(after='abc123'),                    # too short
    push_payload(after='g' * 40),                    # not hex
    push_payload(after=None),
    push_payload(after=['a' * 40]),
    push_payload(ref=['refs/heads/main']),           # ref wrong type
    push_payload(ref='r' * 300),                     # ref too long
])
def test_malformed_payloads_are_rejected(webhook_env, queued, payload):
    client, jobs = queued
    resp = post_push(client, payload)
    assert resp.status_code == 400
    assert jobs == []


def test_missing_individual_fields_are_rejected(webhook_env, queued):
    client, jobs = queued
    for removal in ('name', 'clone_url'):
        payload = push_payload()
        del payload['repository'][removal]
        assert post_push(client, payload).status_code == 400
    payload = push_payload()
    del payload['after']
    assert post_push(client, payload).status_code == 400
    assert jobs == []


def test_signed_but_non_json_body_is_rejected(webhook_env, queued):
    from tests.conftest import sign
    client, jobs = queued
    body = b'this is not json'
    resp = client.post('/webhook', data=body, headers={
        'Content-Type': 'application/json',
        'X-GitHub-Event': 'push',
        'X-Hub-Signature-256': sign(body),
    })
    assert resp.status_code == 400
    assert jobs == []


def test_name_must_match_clone_url(webhook_env, queued):
    client, jobs = queued
    payload = push_payload()
    payload['repository']['name'] = 'another-repo'
    assert post_push(client, payload).status_code == 400
    assert jobs == []


def test_error_responses_do_not_echo_attacker_input(webhook_env, queued):
    client, _ = queued
    payload = push_payload()
    payload['repository']['clone_url'] = 'https://evil.example/<script>x</script>'
    resp = post_push(client, payload)
    assert resp.status_code == 400
    assert 'evil.example' not in resp.get_data(as_text=True)
    assert '<script>' not in resp.get_data(as_text=True)


# 8. Repository name containing path traversal characters -------------------
TRAVERSAL_NAMES = [
    '../../etc/passwd', '..', '.', '../x', 'a/b', 'a\\b', '/etc/passwd',
    'C:\\Windows', 'repo/../../x', 'name\x00', 'name\n', ' name', 'na me',
    '', None, 5, 'a' * 101, '%2e%2e%2f', 'x;rm -rf /',
]


@pytest.mark.parametrize('name', TRAVERSAL_NAMES)
def test_repo_name_validator_rejects_traversal_and_junk(name):
    assert validate_repo_name(name) is None


@pytest.mark.parametrize('name', ['my-project', 'Hello_World.v2', '.github', 'a'])
def test_repo_name_validator_accepts_real_github_names(name):
    assert validate_repo_name(name) == name


@pytest.mark.parametrize('name', ['../../etc/passwd', '/etc/passwd', 'a/b', '..'])
def test_webhook_rejects_traversal_repo_name(webhook_env, queued, name):
    client, jobs = queued
    payload = push_payload()
    payload['repository']['name'] = name
    resp = post_push(client, payload)
    assert resp.status_code == 400
    assert jobs == []


def test_worker_rejects_traversal_job_without_touching_db_or_disk(tmp_path, monkeypatch):
    """Defence in depth: even a job that bypassed the webhook is refused."""
    from unittest.mock import MagicMock
    import pipeline.worker as worker

    monkeypatch.setattr(worker, 'CLONE_BASE_DIR', str(tmp_path / 'scans'))
    app = MagicMock()

    for bad_job in (
        {'repo_name': '../../evil', 'repo_url': 'https://github.com/o/r.git',
         'commit_hash': VALID_SHA, 'config': {}},
        {'repo_name': 'r', 'repo_url': 'file:///etc',
         'commit_hash': VALID_SHA, 'config': {}},
        {'repo_name': 'r', 'repo_url': 'https://github.com/o/r.git',
         'commit_hash': 'nothex', 'config': {}},
        {},
    ):
        worker.process_job(bad_job, app)

    app.app_context.assert_not_called()          # no DB session was opened
    assert not (tmp_path / 'scans').exists()     # nothing was created on disk
