"""
Preserve existing behaviour: a valid job still produces a completed scan.

Uses an in-memory SQLite database. The git clone and the scanners are
mocked, so there is no network access and no real repository is cloned.
"""
import os

import pytest

import pipeline.worker as worker
from tests.conftest import VALID_SHA


@pytest.fixture
def app():
    from dashboard.app import create_app
    from shared.models import db
    app = create_app()
    with app.app_context():
        db.create_all()
    return app


@pytest.fixture
def fake_clone(monkeypatch, tmp_path):
    """Replace git clone + scanners; record where the clone was made."""
    import git

    base = tmp_path / 'tmp_scans'
    monkeypatch.setattr(worker, 'CLONE_BASE_DIR', str(base))
    clones = []

    def fake_clone_from(url, path, *a, **kw):
        clones.append({'url': url, 'path': path,
                       'existed_inside_base': os.path.realpath(path).startswith(
                           os.path.realpath(str(base)) + os.sep)})
        os.makedirs(os.path.join(path, '.git'))
        with open(os.path.join(path, 'app.py'), 'w') as fh:
            fh.write('print("hi")')

    monkeypatch.setattr(git.Repo, 'clone_from', staticmethod(fake_clone_from))

    def fake_checkout_commit(clone_path, commit_hash):
        return None

    monkeypatch.setattr(worker, 'checkout_commit', fake_checkout_commit)
    # DG-C01: the scanners "ran and succeeded with no findings" (explicit
    # outcomes) -- a bare [] no longer means anything.
    from pipeline.scan_engine import ScanRunResult
    from pipeline.scanners.outcome import ScannerOutcome, SUCCESS
    monkeypatch.setattr(
        worker, 'run_scanners_detailed',
        lambda path, cfg: ScanRunResult(
            outcomes={n: ScannerOutcome(n, SUCCESS)
                      for n in ('semgrep', 'trivy', 'gitleaks')}))
    return base, clones


def make_job(**over):
    job = {
        'repo_name': 'my-project',
        'repo_url': 'https://github.com/octocat/my-project.git',
        'commit_hash': VALID_SHA,
        'config': {'run_semgrep': True, 'run_trivy': True,
                   'run_gitleaks': True, 'severity_threshold': 0.0},
    }
    job.update(over)
    return job


def test_valid_job_completes_clones_inside_base_and_cleans_up(app, fake_clone):
    from shared.models import Repo, Scan
    base, clones = fake_clone

    worker.process_job(make_job(), app)

    assert len(clones) == 1
    assert clones[0]['url'] == 'https://github.com/octocat/my-project.git'
    assert clones[0]['existed_inside_base']
    assert os.path.basename(clones[0]['path']).startswith('scan_')
    assert 'my-project' not in clones[0]['path']      # name never in the path
    assert not os.path.exists(clones[0]['path'])      # cleaned up afterwards
    assert base.exists()

    with app.app_context():
        scan = Scan.query.one()
        assert scan.status == 'completed'
        assert os.path.basename(clones[0]['path']).startswith(f'scan_{scan.id}_')
        repo = Repo.query.one()
        assert repo.github_url == 'https://github.com/octocat/my-project.git'


def test_second_job_reuses_repo_record(app, fake_clone):
    from shared.models import Repo, Scan
    worker.process_job(make_job(), app)
    worker.process_job(make_job(), app)
    with app.app_context():
        assert Repo.query.count() == 1
        assert Scan.query.count() == 2


def test_traversal_name_never_reaches_database_or_disk(app, fake_clone):
    from shared.models import Repo, Scan
    base, clones = fake_clone

    worker.process_job(make_job(repo_name='../../evil'), app)
    worker.process_job(make_job(repo_url='file:///etc'), app)
    worker.process_job(make_job(repo_url='https://evil.example/o/r.git'), app)

    assert clones == []
    with app.app_context():
        assert Repo.query.count() == 0
        assert Scan.query.count() == 0


def test_failed_clone_still_cleans_up_inside_base_only(app, fake_clone, monkeypatch, tmp_path):
    import git
    from shared.models import Scan
    base, clones = fake_clone
    outside = tmp_path / 'important'
    outside.mkdir()
    (outside / 'keep.txt').write_text('keep')

    def failing_clone(url, path, *a, **kw):
        os.makedirs(path)                      # git leaves a partial dir
        raise RuntimeError('network down')

    monkeypatch.setattr(git.Repo, 'clone_from', staticmethod(failing_clone))
    worker.process_job(make_job(), app)

    assert (outside / 'keep.txt').exists()
    assert list(base.iterdir()) == []          # partial clone removed
    with app.app_context():
        assert Scan.query.one().status == 'failed'
