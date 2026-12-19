"""/webhook/blocked-push must be authenticated, validated and read-only for
unknown repositories."""
import json
import logging

import pytest

from tests.conftest import sign

SECRET = 'blocked-push-test-secret'
URL = 'https://github.com/octocat/my-project.git'


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv('BLOCKED_PUSH_SECRET', SECRET)


@pytest.fixture
def app():
    import pipeline.orchestrator as orch
    from dashboard.app import create_app
    from shared.models import db, Repo
    app = create_app()
    app.register_blueprint(orch.pipeline_bp)
    with app.app_context():
        db.create_all()
        db.session.add(Repo(name='my-project', github_url=URL))
        db.session.add(Repo(name='other', github_url='https://github.com/octocat/other.git'))
        db.session.commit()
    return app


def counts(app):
    from shared.models import Repo
    with app.app_context():
        return {r.name: r.blocked_pushes for r in Repo.query.all()}


def report(app, payload=None, *, body=None, secret=SECRET, header=True, extra=None):
    if body is None:
        body = json.dumps(payload).encode()
    hdrs = {'Content-Type': 'application/json'}
    if header and secret is not None:
        hdrs['X-DevGuard-Signature'] = sign(body, secret)
    if extra:
        hdrs.update(extra)
    return app.test_client().post('/webhook/blocked-push', data=body, headers=hdrs)


GOOD = {'repo_name': 'my-project', 'repo_url': URL}


# ── Valid request ──────────────────────────────────────────────────────────
def test_valid_signed_report_increments_only_that_repo(env, app):
    resp = report(app, GOOD)
    assert resp.status_code == 200
    assert resp.get_json() == {'message': 'Blocked push recorded', 'repo': 'my-project'}
    assert counts(app) == {'my-project': 1, 'other': 0}
    report(app, GOOD)
    assert counts(app)['my-project'] == 2


def test_url_without_dot_git_matches_the_stored_repo(env, app):
    resp = report(app, {'repo_name': 'my-project',
                        'repo_url': 'https://github.com/octocat/my-project'})
    assert resp.status_code == 200
    assert counts(app)['my-project'] == 1


def test_null_counter_in_database_is_handled(env, app):
    from shared.models import db, Repo
    with app.app_context():
        Repo.query.update({Repo.blocked_pushes: None})
        db.session.commit()
    assert report(app, GOOD).status_code == 200
    assert counts(app)['my-project'] == 1


# ── Authentication ─────────────────────────────────────────────────────────
def test_unset_or_blank_secret_rejects_everything(monkeypatch, app):
    for value in (None, '', '   '):
        if value is None:
            monkeypatch.delenv('BLOCKED_PUSH_SECRET', raising=False)
        else:
            monkeypatch.setenv('BLOCKED_PUSH_SECRET', value)
        assert report(app, GOOD, secret='').status_code == 503
        assert report(app, GOOD, header=False).status_code == 503
    assert counts(app) == {'my-project': 0, 'other': 0}


def test_missing_signature_is_rejected(env, app):
    assert report(app, GOOD, header=False).status_code == 401
    assert counts(app)['my-project'] == 0


def test_wrong_signature_is_rejected(env, app):
    assert report(app, GOOD, secret='nope').status_code == 401
    assert counts(app)['my-project'] == 0


def test_malformed_signature_headers_are_rejected(env, app):
    body = json.dumps(GOOD).encode()
    good = sign(body)[len('sha256='):]
    for bad in ('', good, 'sha1=' + good[:40], 'sha256=' + good[:-1], 'sha256=' + 'z' * 64):
        resp = report(app, body=body, extra={'X-DevGuard-Signature': bad})
        assert resp.status_code == 401, bad
    assert counts(app)['my-project'] == 0


def test_github_webhook_secret_does_not_authenticate_this_route(monkeypatch, app):
    monkeypatch.setenv('WEBHOOK_SECRET', 'github-secret')
    monkeypatch.setenv('BLOCKED_PUSH_SECRET', SECRET)
    assert report(app, GOOD, secret='github-secret').status_code == 401
    assert counts(app)['my-project'] == 0


def test_github_signature_header_name_is_not_accepted(env, app):
    body = json.dumps(GOOD).encode()
    resp = app.test_client().post(
        '/webhook/blocked-push', data=body,
        headers={'Content-Type': 'application/json',
                 'X-Hub-Signature-256': sign(body, SECRET)})
    assert resp.status_code == 401


def test_tampered_body_is_rejected(env, app):
    body = json.dumps(GOOD).encode()
    resp = app.test_client().post(
        '/webhook/blocked-push', data=body.replace(b'my-project', b'other'),
        headers={'Content-Type': 'application/json',
                 'X-DevGuard-Signature': sign(body, SECRET)})
    assert resp.status_code == 401
    assert counts(app) == {'my-project': 0, 'other': 0}


# ── Validation (all requests below are correctly signed) ───────────────────
@pytest.mark.parametrize('body', [b'', b'not json', b'[]', b'null', b'"x"', b'{"a":'])
def test_malformed_json_is_400_not_500(env, app, body):
    assert report(app, body=body).status_code == 400


def test_deeply_nested_json_is_400_not_500(env, app):
    assert report(app, body=b'[' * 100_000 + b']' * 100_000).status_code == 400


@pytest.mark.parametrize('payload', [
    {}, {'repo_name': 'my-project'}, {'repo_url': URL},
    {'repo_name': None, 'repo_url': URL},
    {'repo_name': ['my-project'], 'repo_url': URL},
    {'repo_name': 'my-project', 'repo_url': {'a': 1}},
    {'repo_name': 'my-project', 'repo_url': 5},
    {'repo_name': '../../etc', 'repo_url': URL},
    {'repo_name': 'my project', 'repo_url': URL},
    {'repo_name': 'my-project', 'repo_url': 'https://evil.example/octocat/my-project.git'},
    {'repo_name': 'my-project', 'repo_url': 'http://github.com/octocat/my-project.git'},
    {'repo_name': 'my-project', 'repo_url': 'https://u:p@github.com/octocat/my-project.git'},
    {'repo_name': 'other', 'repo_url': URL},           # name does not match URL
])
def test_invalid_input_is_400_and_changes_nothing(env, app, payload):
    assert report(app, payload).status_code == 400
    assert counts(app) == {'my-project': 0, 'other': 0}


def test_unknown_repository_is_404_and_nothing_is_created(env, app):
    from shared.models import Repo
    resp = report(app, {'repo_name': 'ghost',
                        'repo_url': 'https://github.com/octocat/ghost.git'})
    assert resp.status_code == 404
    with app.app_context():
        assert Repo.query.count() == 2
    assert counts(app) == {'my-project': 0, 'other': 0}


def test_untrusted_values_and_secret_are_not_logged_or_echoed(env, app, caplog):
    evil = 'x\n[FAKE] forged log line'
    with caplog.at_level(logging.DEBUG):
        r1 = report(app, {'repo_name': evil, 'repo_url': URL})
        r2 = report(app, {'repo_name': 'ghost',
                          'repo_url': 'https://github.com/octocat/ghost.git'})
        r3 = report(app, GOOD)
        r4 = report(app, GOOD, secret='wrong')
    assert 'forged log line' not in caplog.text
    assert 'ghost' not in caplog.text
    assert SECRET not in caplog.text
    for r in (r1, r2, r3, r4):
        assert SECRET not in r.get_data(as_text=True)
        assert 'forged' not in r.get_data(as_text=True)


# ── Size limit applies here too ────────────────────────────────────────────
def test_oversized_report_is_413_and_changes_nothing(env, app, monkeypatch):
    monkeypatch.setenv('DEVGUARD_MAX_REQUEST_BYTES', '2048')
    body = json.dumps({**GOOD, 'pad': 'x' * 5000}).encode()
    assert report(app, body=body).status_code == 413
    assert counts(app) == {'my-project': 0, 'other': 0}
