"""DG-C02: webhook authentication must fail closed."""
import json
import logging

from tests.conftest import (
    TEST_SECRET, VALID_SHA, push_payload, post_push, sign,
)


# 1. Valid webhook signature -------------------------------------------------
def test_valid_signature_is_accepted_and_job_queued(webhook_env, queued):
    client, jobs = queued
    resp = post_push(client, push_payload())

    assert resp.status_code == 200
    assert len(jobs) == 1
    assert jobs[0]['repo_url'] == 'https://github.com/octocat/my-project.git'
    assert jobs[0]['repo_name'] == 'my-project'
    assert jobs[0]['commit_hash'] == VALID_SHA


def test_valid_signature_with_uppercase_hex_is_accepted(webhook_env, queued):
    client, jobs = queued
    body = json.dumps(push_payload()).encode()
    sig = 'sha256=' + sign(body)[len('sha256='):].upper()
    resp = client.post('/webhook', data=body, headers={
        'Content-Type': 'application/json',
        'X-GitHub-Event': 'push',
        'X-Hub-Signature-256': sig,
    })
    assert resp.status_code == 200
    assert len(jobs) == 1


def test_ping_event_is_acknowledged_not_queued(webhook_env, queued):
    client, jobs = queued
    resp = post_push(client, {'zen': 'hello'}, event='ping')
    assert resp.status_code == 200
    assert jobs == []


def test_non_monitored_branch_is_ignored(webhook_env, queued):
    client, jobs = queued
    resp = post_push(client, push_payload(ref='refs/heads/feature-x'))
    assert resp.status_code == 200
    assert jobs == []


def test_branch_deletion_push_is_ignored(webhook_env, queued):
    client, jobs = queued
    resp = post_push(client, push_payload(deleted=True, after='0' * 40))
    assert resp.status_code == 200
    assert jobs == []


# 2. Missing signature -------------------------------------------------------
def test_missing_signature_is_rejected(webhook_env, queued):
    client, jobs = queued
    resp = post_push(client, push_payload(), secret=None)
    assert resp.status_code == 401
    assert jobs == []


# 3. Invalid signature -------------------------------------------------------
def test_wrong_secret_signature_is_rejected(webhook_env, queued):
    client, jobs = queued
    resp = post_push(client, push_payload(), secret='some-other-secret')
    assert resp.status_code == 401
    assert jobs == []


def test_tampered_body_is_rejected(webhook_env, queued):
    client, jobs = queued
    body = json.dumps(push_payload()).encode()
    sig = sign(body)
    tampered = body.replace(b'my-project', b'evil-project')
    resp = client.post('/webhook', data=tampered, headers={
        'Content-Type': 'application/json',
        'X-GitHub-Event': 'push',
        'X-Hub-Signature-256': sig,
    })
    assert resp.status_code == 401
    assert jobs == []


def test_malformed_signature_headers_are_rejected(webhook_env, queued):
    client, jobs = queued
    body = json.dumps(push_payload()).encode()
    good = sign(body)[len('sha256='):]
    for bad in (
        'sha1=' + good[:40],      # wrong algorithm
        good,                     # missing "sha256=" prefix
        'sha256=',                # empty digest
        'sha256=' + good[:-1],    # too short
        'sha256=' + good + '00',  # too long
        'sha256=' + 'z' * 64,     # not hex
        'sha256=' + good + '=x',  # extra '=' (old code crashed-by-split here)
    ):
        resp = client.post('/webhook', data=body, headers={
            'Content-Type': 'application/json',
            'X-GitHub-Event': 'push',
            'X-Hub-Signature-256': bad,
        })
        assert resp.status_code == 401, bad
    assert jobs == []


# 4. Missing / empty WEBHOOK_SECRET ----------------------------------------
def test_missing_webhook_secret_rejects_everything(monkeypatch, queued):
    monkeypatch.delenv('WEBHOOK_SECRET', raising=False)
    client, jobs = queued

    # unsigned request: the old code accepted this
    assert post_push(client, push_payload(), secret=None).status_code == 503
    # request "signed" with an empty key must not be accepted either
    assert post_push(client, push_payload(), secret='').status_code == 503
    assert jobs == []


def test_blank_webhook_secret_rejects_everything(monkeypatch, queued):
    client, jobs = queued
    for blank in ('', '   ', '\t\n'):
        monkeypatch.setenv('WEBHOOK_SECRET', blank)
        assert post_push(client, push_payload(), secret=None).status_code == 503
        assert post_push(client, push_payload(), secret='').status_code == 503
    assert jobs == []


def test_secret_never_appears_in_logs_or_responses(webhook_env, queued, caplog):
    client, jobs = queued
    with caplog.at_level(logging.DEBUG):
        bad = post_push(client, push_payload(), secret='wrong')
        ok = post_push(client, push_payload())
    assert TEST_SECRET not in bad.get_data(as_text=True)
    assert TEST_SECRET not in ok.get_data(as_text=True)
    assert TEST_SECRET not in caplog.text


def test_unconfigured_error_does_not_leak_secret_name_or_value(monkeypatch, queued, caplog):
    monkeypatch.delenv('WEBHOOK_SECRET', raising=False)
    client, _ = queued
    with caplog.at_level(logging.DEBUG):
        resp = post_push(client, push_payload(), secret=None)
    assert resp.status_code == 503
    assert resp.get_json() == {'error': 'Webhook is not configured'}


def test_signature_checked_before_payload_is_parsed(webhook_env, queued):
    """An unsigned request with a bad payload must get 401, not 400."""
    client, jobs = queued
    resp = client.post('/webhook', data=b'not json', headers={
        'Content-Type': 'application/json',
        'X-GitHub-Event': 'push',
    })
    assert resp.status_code == 401
    assert jobs == []
