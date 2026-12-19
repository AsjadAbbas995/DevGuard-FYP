"""The worker scans the pushed commit, never the clone's branch HEAD.

Real git is used here: a local repository acts as the remote, so no network
is involved. Only the scanners are faked.
"""
import contextlib
import csv
import io
import os
import re
from types import SimpleNamespace

import git
import pytest
from reportlab import rl_config

import pipeline.git_ops as git_ops
import pipeline.worker as worker
from pipeline.scanners.outcome import ScannerOutcome, SUCCESS
from tests.test_dgc01_corrections import login
from tests.test_scanner_outcomes import (  # noqa: F401 - shared fixtures/helpers
    app, fake_clone, job, ok, set_scanners,
)

UNKNOWN_SHA = 'f' * 40


def _build_origin(tmp_path):
    """C1 (old.py) -> C2=HEAD (new.py). Side commit is added on demand."""
    path = tmp_path / 'origin'
    repo = git.Repo.init(str(path))
    with repo.config_writer() as cw:
        cw.set_value('user', 'name', 'Test')
        cw.set_value('user', 'email', 'test@example.invalid')
        # GitPython's local "server" must agree to fetch an exact SHA.
        cw.set_value('uploadpack', 'allowReachableSHA1InWant', 'true')
        cw.set_value('uploadpack', 'allowAnySHA1InWant', 'true')

    (path / 'old.py').write_text('old\n')
    repo.git.add(A=True)
    repo.git.commit('-m', 'C1')
    c1 = repo.head.commit

    (path / 'old.py').unlink()
    (path / 'new.py').write_text('new\n')
    repo.git.add(A=True)
    repo.git.commit('-m', 'C2')
    c2 = repo.head.commit

    assert repo.head.commit.hexsha == c2.hexsha
    return SimpleNamespace(path=path, repo=repo, c1=c1, c2=c2)


def _add_side_commit(origin):
    """Create C3 after a clone exists: it is absent from that clone."""
    path = origin.path
    default_branch = origin.repo.active_branch.name
    origin.repo.git.checkout('-b', 'side', origin.c1.hexsha)
    (path / 'side.py').write_text('side\n')
    origin.repo.git.add(A=True)
    origin.repo.git.commit('-m', 'C3')
    c3 = origin.repo.head.commit
    origin.repo.git.checkout(default_branch)
    return c3


def _clone(origin_path, clone_path):
    return git.Repo.clone_from(str(origin_path), str(clone_path))


def _tree(repo_path):
    return sorted(p for p in os.listdir(repo_path) if p != '.git')


# ─────────────────────── checkout_commit unit tests ───────────────────────

def test_checkout_head_commit_works(tmp_path):
    origin = _build_origin(tmp_path)
    clone_path = tmp_path / 'clone'
    _clone(origin.path, clone_path)

    git_ops.checkout_commit(str(clone_path), origin.c2.hexsha)

    repo = git.Repo(str(clone_path))
    assert repo.head.commit.hexsha == origin.c2.hexsha
    assert _tree(clone_path) == ['new.py']


def test_checkout_older_commit_matches_its_tree(tmp_path):
    origin = _build_origin(tmp_path)
    clone_path = tmp_path / 'clone'
    _clone(origin.path, clone_path)

    git_ops.checkout_commit(str(clone_path), origin.c1.hexsha)

    repo = git.Repo(str(clone_path))
    assert repo.head.commit.hexsha == origin.c1.hexsha
    assert _tree(clone_path) == ['old.py']
    assert 'new.py' not in _tree(clone_path)


def test_checkout_unknown_commit_raises(tmp_path):
    origin = _build_origin(tmp_path)
    clone_path = tmp_path / 'clone'
    _clone(origin.path, clone_path)

    with pytest.raises(git_ops.CommitCheckoutError):
        git_ops.checkout_commit(str(clone_path), UNKNOWN_SHA)


def test_checkout_side_branch_commit_uses_fetch_fallback(tmp_path):
    origin = _build_origin(tmp_path)
    clone_path = tmp_path / 'clone'
    _clone(origin.path, clone_path)

    # C3 is created only after the clone, so no local object or remote ref
    # can contain it. Only the exact-SHA fetch can make this checkout work.
    c3 = _add_side_commit(origin)
    assert c3.hexsha not in [
        c.hexsha for c in git.Repo(str(clone_path)).iter_commits()]

    git_ops.checkout_commit(str(clone_path), c3.hexsha)

    repo = git.Repo(str(clone_path))
    assert repo.head.commit.hexsha == c3.hexsha
    assert _tree(clone_path) == ['old.py', 'side.py']


def test_option_like_hash_is_rejected_before_any_git_call(tmp_path, monkeypatch):
    called = []

    def forbidden_repo(*args, **kwargs):
        called.append(args)
        raise AssertionError('git.Repo must not be touched')

    monkeypatch.setattr(git_ops.git, 'Repo', forbidden_repo)
    with pytest.raises(git_ops.CommitCheckoutError) as exc:
        git_ops.checkout_commit(str(tmp_path / 'clone'),
                                '--upload-pack=touch /tmp/pwned')
    assert called == []
    assert str(exc.value) == 'Invalid commit id'


def test_error_message_has_no_path_or_url(tmp_path):
    origin = _build_origin(tmp_path)
    clone_path = tmp_path / 'clone_with_a_unique_server_directory_name'
    _clone(origin.path, clone_path)

    with pytest.raises(git_ops.CommitCheckoutError) as exc:
        git_ops.checkout_commit(str(clone_path), UNKNOWN_SHA)

    message = str(exc.value)
    assert str(tmp_path) not in message
    assert 'clone_with_a_unique_server_directory_name' not in message
    assert 'http' not in message
    assert '/' not in message
    assert 'origin' not in message


def test_uppercase_hash_is_normalised_and_verified_lowercase(tmp_path):
    origin = _build_origin(tmp_path)
    clone_path = tmp_path / 'clone'
    _clone(origin.path, clone_path)

    git_ops.checkout_commit(str(clone_path), origin.c1.hexsha.upper())
    assert git.Repo(str(clone_path)).head.commit.hexsha == origin.c1.hexsha


def test_verification_compares_the_full_sha_not_a_prefix(monkeypatch, tmp_path):
    requested = 'a' * 40
    wrong = 'a' * 8 + 'b' * 32

    class FakeGit:
        def custom_environment(self, **kwargs):
            return contextlib.nullcontext()

        def checkout(self, *args, **kwargs):
            return None

        def fetch(self, *args, **kwargs):
            raise AssertionError('unexpected fetch')

    class FakeRepo:
        def __init__(self, path):
            self.git = FakeGit()
            self.head = SimpleNamespace(
                commit=SimpleNamespace(hexsha=wrong))

    monkeypatch.setattr(git_ops.git, 'Repo', FakeRepo)
    with pytest.raises(git_ops.CommitCheckoutError) as exc:
        git_ops.checkout_commit(str(tmp_path / 'clone'), requested)
    assert 'verification' in str(exc.value)


# ─────────────────────── worker integration ───────────────────────

@pytest.fixture
def real_git_setup(tmp_path, monkeypatch):
    """Wrap clone_from: keep the real clone, swap GitHub URL for local path."""
    origin = _build_origin(tmp_path)
    base = tmp_path / 'tmp_scans'
    monkeypatch.setattr(worker, 'CLONE_BASE_DIR', str(base))
    real_clone_from = git.Repo.clone_from
    clones = []

    def clone_local(url, path, *args, **kwargs):
        assert url == 'https://github.com/octocat/my-project.git'
        clones.append(path)
        return real_clone_from(str(origin.path), path, *args, **kwargs)

    monkeypatch.setattr(git.Repo, 'clone_from', staticmethod(clone_local))
    # The shared fake_clone fixtures stub this; these tests use the real one.
    monkeypatch.setattr(worker, 'checkout_commit', git_ops.checkout_commit)
    return SimpleNamespace(origin=origin, base=base, clones=clones)


def _recording_scanners(monkeypatch):
    seen = []

    def scanner(name):
        def run(repo_path):
            seen.append((name, _tree(repo_path)))
            return ScannerOutcome(name, SUCCESS, [], None, 0, 0.1)
        return run

    set_scanners(monkeypatch, scanner('semgrep'), scanner('trivy'),
                 scanner('gitleaks'))
    return seen


def _pushed_job(sha):
    pushed = job()
    pushed['commit_hash'] = sha
    return pushed


def _latest_scan(app):
    from shared.models import Scan
    with app.app_context():
        return Scan.query.order_by(Scan.id.desc()).first()


def test_worker_scans_the_pushed_older_commit(app, real_git_setup, monkeypatch):
    seen = _recording_scanners(monkeypatch)
    worker.process_job(_pushed_job(real_git_setup.origin.c1.hexsha), app)

    assert seen
    assert all(files == ['old.py'] for _, files in seen)
    scan = _latest_scan(app)
    assert scan.commit_hash == real_git_setup.origin.c1.hexsha
    assert scan.status == 'completed'


def test_worker_scans_the_pushed_head_commit(app, real_git_setup, monkeypatch):
    seen = _recording_scanners(monkeypatch)
    worker.process_job(_pushed_job(real_git_setup.origin.c2.hexsha), app)

    assert seen
    assert all(files == ['new.py'] for _, files in seen)
    assert _latest_scan(app).status == 'completed'


def test_unknown_commit_fails_without_scanners_or_rows_and_cleans_up(
        app, real_git_setup, monkeypatch):
    seen = _recording_scanners(monkeypatch)

    worker.process_job(_pushed_job(UNKNOWN_SHA), app)

    from shared.models import Finding, Scan, ScanScannerRun
    assert seen == []                       # scanners never ran
    with app.app_context():
        scan = Scan.query.order_by(Scan.id.desc()).first()
        assert scan.status == 'failed'
        assert scan.commit_hash == UNKNOWN_SHA
        assert ScanScannerRun.query.filter_by(scan_id=scan.id).count() == 0
        assert Finding.query.filter_by(scan_id=scan.id).count() == 0
    assert list(real_git_setup.base.iterdir()) == []


def test_worker_loop_continues_after_a_checkout_failure(
        app, real_git_setup, monkeypatch):
    seen = _recording_scanners(monkeypatch)
    pending = iter([_pushed_job(UNKNOWN_SHA),
                    _pushed_job(real_git_setup.origin.c1.hexsha)])
    monkeypatch.setattr(worker, 'get_job', lambda timeout=1: next(pending))
    monkeypatch.setattr(worker, 'mark_job_done', lambda: None)

    with pytest.raises(StopIteration):      # queue exhausted -> stop the loop
        worker.worker_loop(app)

    from shared.models import Scan
    with app.app_context():
        statuses = [s.status for s in Scan.query.order_by(Scan.id)]
    assert statuses == ['failed', 'completed']
    assert seen and all(files == ['old.py'] for _, files in seen)


def test_worker_passes_the_validated_hash_to_checkout_commit(
        app, fake_clone, monkeypatch):
    """Shared fixtures stub checkout; prove the worker calls it with the
    validated (lower-case) hash, not the raw webhook value."""
    calls = []

    def spy(clone_path, commit_hash):
        calls.append((clone_path, commit_hash))

    monkeypatch.setattr(worker, 'checkout_commit', spy)
    set_scanners(monkeypatch, ok('semgrep'), ok('trivy'), ok('gitleaks'))
    raw_job = job()
    raw_job['commit_hash'] = 'A' * 40

    worker.process_job(raw_job, app)

    assert len(calls) == 1
    assert calls[0][1] == 'a' * 40
    assert _latest_scan(app).commit_hash == 'a' * 40


def test_failed_checkout_scan_is_not_clean_in_pages_and_exports(
        app, real_git_setup, monkeypatch):
    seen = _recording_scanners(monkeypatch)
    worker.process_job(_pushed_job(UNKNOWN_SHA), app)
    scan_id = _latest_scan(app).id
    client = login(app)

    dashboard = client.get('/dashboard').get_data(as_text=True)
    scans_page = client.get('/scans').get_data(as_text=True)
    detail = client.get(f'/scans/{scan_id}').get_data(as_text=True)
    assert 'Failed' in dashboard
    assert 'Failed' in scans_page
    assert ('Scan failed before any scanner produced results' in detail and
            'This is NOT a clean result.' in detail)
    assert 'No per-scanner results were recorded' in detail
    assert re.search(
        r'No findings recorded\.\s+This scan is failed:\s+'
        r'this is not a clean result\.', detail)

    csv_text = client.get(f'/export/csv/{scan_id}').get_data(as_text=True)
    rows = list(csv.DictReader(io.StringIO(csv_text.lstrip('\ufeff'))))
    assert rows and all(r['Scan Status'] == 'failed' for r in rows)
    assert all(r['Coverage'] == 'FAILED - NOT A VALID ASSESSMENT' for r in rows)
    assert all(r['Record Type'] != 'SCANNER' for r in rows)
    assert rows[0]['Scanner Status'] == 'unknown (no scanner records)'

    monkeypatch.setattr(rl_config, 'pageCompression', 0)
    pdf_text = client.get(f'/export/pdf/{scan_id}').get_data().decode('latin-1')
    assert 'Failed' in pdf_text
    assert 'Findings listed' in pdf_text
    assert re.search(r'\\?\(incomplete scan\\?\)', pdf_text)
    assert r'N/A \(scan not complete\)' in pdf_text
    assert 'clean' not in pdf_text.lower()
