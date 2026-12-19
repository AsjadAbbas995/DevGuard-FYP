"""Review follow-up: raw-body signing, duplicate headers, size limit,
deeply nested JSON, all-zero SHA and deleted-branch handling."""
import io
import json

import pytest

from shared.config import (
    ConfigError, DEFAULT_MAX_REQUEST_BYTES, get_max_request_bytes,
)
from tests.conftest import TEST_SECRET, VALID_SHA, push_payload, post_push, sign

HEADERS = {'Content-Type': 'application/json', 'X-GitHub-Event': 'push'}


def post_raw(client, body, signature, extra=None):
    hdrs = dict(HEADERS)
    if signature is not None:
        hdrs['X-Hub-Signature-256'] = signature
    if extra:
        hdrs.update(extra)
    return client.post('/webhook', data=body, headers=hdrs)


# ── Raw-body signature verification ────────────────────────────────────────
def _variants():
    p = push_payload(pusher={'name': 'Zoë'})
    return {
        'default':        json.dumps(p).encode(),
        'pretty':         json.dumps(p, indent=2).encode(),
        'compact':        json.dumps(p, separators=(',', ':')).encode(),
        'sorted':         json.dumps(p, sort_keys=True).encode(),
        'unicode_raw':    json.dumps(p, ensure_ascii=False).encode('utf-8'),
        'trailing_crlf':  json.dumps(p).encode() + b'\r\n',
        'utf8_bom':       b'\xef\xbb\xbf' + json.dumps(p).encode(),
    }


@pytest.mark.parametrize('name', list(_variants()))
def test_signature_is_checked_over_the_exact_bytes_sent(webhook_env, queued, name):
    client, jobs = queued
    variants = _variants()
    body = variants[name]

    # Signed over exactly these bytes: accepted.
    resp = post_raw(client, body, sign(body))
    assert resp.status_code == 200, name
    assert len(jobs) == 1

    # Signed over a differently formatted copy of the same JSON: rejected.
    jobs.clear()
    for other_name, other in variants.items():
        if other != body:
            assert post_raw(client, body, sign(other)).status_code == 401, (name, other_name)
    assert jobs == []


# ── Duplicate signature headers ────────────────────────────────────────────
def test_duplicate_signature_headers_are_rejected_in_either_order(webhook_env, queued):
    from werkzeug.datastructures import Headers
    client, jobs = queued
    body = json.dumps(push_payload()).encode()
    good, bad = sign(body), 'sha256=' + '0' * 64
    for first, second in ((bad, good), (good, bad), (good, good)):
        h = Headers()
        h.add('Content-Type', 'application/json')
        h.add('X-GitHub-Event', 'push')
        h.add('X-Hub-Signature-256', first)
        h.add('X-Hub-Signature-256', second)
        assert client.post('/webhook', data=body, headers=h).status_code == 401
    assert jobs == []


# ── Request-size limit ─────────────────────────────────────────────────────
LIMIT = 4096


def padded_body(size):
    """A valid signed push payload of exactly `size` bytes."""
    base = json.dumps(push_payload(pad='')).encode()
    body = json.dumps(push_payload(pad='x' * (size - len(base)))).encode()
    assert len(body) == size
    return body


@pytest.fixture
def small_limit(monkeypatch):
    monkeypatch.setenv('DEVGUARD_MAX_REQUEST_BYTES', str(LIMIT))


def test_request_at_the_limit_is_accepted(webhook_env, queued, small_limit):
    client, jobs = queued
    body = padded_body(LIMIT)
    assert post_raw(client, body, sign(body)).status_code == 200
    assert len(jobs) == 1


def test_request_over_the_limit_gets_413_and_queues_nothing(webhook_env, queued, small_limit):
    client, jobs = queued
    body = padded_body(LIMIT + 1)
    resp = post_raw(client, body, sign(body))       # even with a VALID signature
    assert resp.status_code == 413
    assert resp.get_json() == {'error': 'Request too large'}
    assert jobs == []


def test_oversized_unsigned_request_is_refused_before_authentication(webhook_env, queued, small_limit):
    client, jobs = queued
    resp = post_raw(client, b'x' * (LIMIT + 1), None)
    assert resp.status_code == 413
    assert jobs == []


class CountingStream(io.BytesIO):
    """Records how many bytes the application actually pulled from it."""
    def __init__(self, data):
        super().__init__(data)
        self.bytes_read = 0

    def read(self, size=-1):
        chunk = super().read(size)
        self.bytes_read += len(chunk)
        return chunk

    def readinto(self, buf):
        n = super().readinto(buf)
        self.bytes_read += n or 0
        return n


def test_declared_oversized_body_is_not_read_at_all(webhook_env, queued, small_limit):
    client, jobs = queued
    stream = CountingStream(b'x' * (LIMIT * 100))
    resp = client.post('/webhook', input_stream=stream,
                       content_length=LIMIT * 100, headers=HEADERS)
    assert resp.status_code == 413
    assert stream.bytes_read == 0
    assert jobs == []


def test_undeclared_length_body_is_cut_off_at_the_limit(webhook_env, queued, small_limit):
    """No Content-Length (chunked): reading stops shortly after the limit."""
    client, jobs = queued
    stream = CountingStream(b'x' * (LIMIT * 1000))
    resp = client.post('/webhook', input_stream=stream, headers=HEADERS,
                       environ_overrides={'wsgi.input_terminated': True})
    assert resp.status_code == 413
    assert stream.bytes_read < LIMIT * 10          # nowhere near the 4 MB offered
    assert jobs == []


def test_default_limit_covers_githubs_documented_25mb_cap():
    assert DEFAULT_MAX_REQUEST_BYTES >= 25 * 1000 * 1000
    assert get_max_request_bytes({}) == DEFAULT_MAX_REQUEST_BYTES


@pytest.mark.parametrize('value', ['abc', '0', '-5', '100', '999999999999', '1.5'])
def test_invalid_size_limit_is_rejected(value):
    with pytest.raises(ConfigError):
        get_max_request_bytes({'DEVGUARD_MAX_REQUEST_BYTES': value})


def test_valid_size_limit_override():
    assert get_max_request_bytes({'DEVGUARD_MAX_REQUEST_BYTES': '2048'}) == 2048


def test_invalid_limit_value_fails_closed_instead_of_guessing_a_default(webhook_env, queued, monkeypatch):
    monkeypatch.setenv('DEVGUARD_MAX_REQUEST_BYTES', 'garbage')
    client, jobs = queued
    resp = post_push(client, push_payload())
    assert resp.status_code == 503
    assert resp.get_json() == {'error': 'Server is misconfigured'}
    assert jobs == []


# ── No webhook is accepted when nothing can process jobs ───────────────────
@pytest.fixture
def no_worker(monkeypatch):
    import pipeline.worker as worker
    monkeypatch.setattr(worker, 'worker_is_running', lambda: False)


def test_valid_push_is_refused_with_503_when_no_worker_is_running(webhook_env, queued, no_worker):
    client, jobs = queued
    resp = post_push(client, push_payload())          # correctly signed, valid
    assert resp.status_code == 503
    assert resp.get_json() == {'error': 'Scan worker is not running'}
    assert jobs == []                                  # nothing queued


def test_worker_state_is_not_revealed_to_unauthenticated_senders(webhook_env, queued, no_worker):
    client, jobs = queued
    body = json.dumps(push_payload()).encode()
    assert post_raw(client, body, None).status_code == 401
    assert post_raw(client, body, 'sha256=' + '0' * 64).status_code == 401
    assert jobs == []


def test_invalid_payloads_are_still_reported_as_400_without_a_worker(webhook_env, queued, no_worker):
    client, _ = queued
    assert post_push(client, push_payload(after='g' * 40)).status_code == 400


def test_pushes_that_need_no_scan_do_not_need_a_worker(webhook_env, queued, no_worker):
    client, jobs = queued
    assert post_push(client, push_payload(deleted=True)).status_code == 200
    assert post_push(client, push_payload(ref='refs/heads/feature')).status_code == 200
    assert jobs == []


def test_push_is_accepted_when_a_worker_is_running(webhook_env, queued):
    client, jobs = queued                              # fixture: worker alive
    assert post_push(client, push_payload()).status_code == 200
    assert len(jobs) == 1


# ── Deeply nested / malformed JSON ─────────────────────────────────────────
@pytest.mark.parametrize('body', [
    b'[' * 100_000 + b']' * 100_000,
    b'{"a":' * 100_000 + b'1' + b'}' * 100_000,
    b'{"a":' * 100_000,
])
def test_signed_deeply_nested_json_gets_400_not_500(webhook_env, queued, body):
    client, jobs = queued
    resp = post_raw(client, body, sign(body))
    assert resp.status_code == 400
    assert resp.get_json() == {'error': 'Invalid payload'}
    assert jobs == []


def test_unsigned_deeply_nested_json_is_rejected_before_parsing(webhook_env, queued):
    client, _ = queued
    body = b'[' * 100_000 + b']' * 100_000
    assert post_raw(client, body, None).status_code == 401


# ── Commit SHA ─────────────────────────────────────────────────────────────
@pytest.mark.parametrize('after', [
    '0' * 40,           # null SHA without deleted:true
    'g' * 40, 'a' * 39, 'a' * 41, '', None, 123, ['a' * 40],
])
def test_invalid_or_null_commit_sha_is_rejected(webhook_env, queued, after):
    client, jobs = queued
    resp = post_push(client, push_payload(after=after))
    assert resp.status_code == 400
    assert resp.get_json() == {'error': 'Invalid commit hash'}
    assert jobs == []


def test_uppercase_sha_is_normalised_to_lowercase(webhook_env, queued):
    client, jobs = queued
    assert post_push(client, push_payload(after='A' * 40)).status_code == 200
    assert jobs[0]['commit_hash'] == 'a' * 40


# ── Deleted-branch behaviour is preserved ──────────────────────────────────
@pytest.mark.parametrize('after', ['0' * 40, VALID_SHA])
def test_deleted_branch_push_is_ignored_and_not_queued(webhook_env, queued, after):
    client, jobs = queued
    resp = post_push(client, push_payload(deleted=True, after=after))
    assert resp.status_code == 200
    assert resp.get_json() == {'message': 'Branch deletion ignored'}
    assert jobs == []


def test_deleted_false_is_treated_as_a_normal_push(webhook_env, queued):
    client, jobs = queued
    assert post_push(client, push_payload(deleted=False)).status_code == 200
    assert len(jobs) == 1


def test_worker_also_rejects_the_null_sha():
    from shared.validators import validate_commit_hash
    assert validate_commit_hash('0' * 40) is None
    assert validate_commit_hash(VALID_SHA) == VALID_SHA
