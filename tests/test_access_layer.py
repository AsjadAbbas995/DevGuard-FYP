"""Patch 15: the access layer is the only authorization decision point."""
import pytest
from flask import Flask

from dashboard import access
from shared.models import (
    Finding, PostureScore, Repo, Scan, User, db,
)


@pytest.fixture
def app():
    application = Flask(__name__)
    application.config.update(
        SQLALCHEMY_DATABASE_URI='sqlite://',
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SECRET_KEY='access-layer-test',
    )
    db.init_app(application)
    with application.app_context():
        db.create_all()
        yield application
        db.session.remove()


class FakeUser:
    is_authenticated = True

    def __init__(self, uid, admin=False):
        self.id = uid
        self.is_admin = admin


class FakeRepo:
    def __init__(self, owner_id):
        self.owner_id = owner_id


def _seed(app, admin=True):
    with app.app_context():
        owner = User(username='owner', password_hash='x', is_admin=False)
        other = User(username='other', password_hash='x', is_admin=False)
        root = User(username='root', password_hash='x', is_admin=admin)
        db.session.add_all([owner, other, root])
        db.session.commit()
        mine = Repo(name='mine', github_url='https://github.com/o/mine.git',
                    owner_id=owner.id)
        theirs = Repo(name='theirs',
                      github_url='https://github.com/o/theirs.git',
                      owner_id=other.id)
        db.session.add_all([mine, theirs])
        db.session.commit()
        mine_scan = Scan(repo_id=mine.id, commit_hash='a' * 40,
                         status='completed')
        theirs_scan = Scan(repo_id=theirs.id, commit_hash='b' * 40,
                           status='completed')
        db.session.add_all([mine_scan, theirs_scan])
        db.session.commit()
        db.session.add_all([
            Finding(scan_id=mine_scan.id, tool='semgrep', message='mine'),
            Finding(scan_id=theirs_scan.id, tool='semgrep', message='theirs'),
            PostureScore(scan_id=mine_scan.id, repo_id=mine.id, score=1.0),
            PostureScore(scan_id=theirs_scan.id, repo_id=theirs.id, score=9.0),
        ])
        db.session.commit()
        return {
            'owner': owner.id, 'other': other.id, 'root': root.id,
            'mine': mine.id, 'theirs': theirs.id,
            'mine_scan': mine_scan.id, 'theirs_scan': theirs_scan.id,
        }


def test_levels_are_strictly_ordered():
    assert access.LEVEL_ORDER == {None: 0, 'read': 1, 'write': 2,
                                  'manage': 3}
    assert not access.has_level('read', 'write')
    assert access.has_level('manage', 'write')
    assert access.has_level('read', 'read')
    assert not access.has_level(None, 'read')


def test_access_level_is_owner_admin_or_nothing():
    assert access.access_level(FakeRepo(7), FakeUser(7)) == 'manage'
    assert access.access_level(FakeRepo(8), FakeUser(7)) is None
    assert access.access_level(FakeRepo(8), FakeUser(7, admin=True)) == 'read'
    assert access.access_level(FakeRepo(8), None) is None
    assert access.access_level(None, FakeUser(7)) is None


def test_visible_repo_ids_and_scoping_are_sql_level(app):
    ids = _seed(app)
    with app.app_context():
        owner = User.query.get(ids['owner'])
        other = User.query.get(ids['other'])
        root = User.query.get(ids['root'])

        assert access.visible_repo_ids(owner) == {ids['mine']}
        assert access.visible_repo_ids(other) == {ids['theirs']}
        assert access.visible_repo_ids(root) == {ids['mine'], ids['theirs']}

        owner_repos = access.scope_repos(Repo.query, owner).all()
        assert [repo.id for repo in owner_repos] == [ids['mine']]

        owner_scans = access.scope_scans(Scan.query, owner).all()
        assert [scan.id for scan in owner_scans] == [ids['mine_scan']]

        owner_findings = access.scope_findings(Finding.query, owner).all()
        assert [finding.message for finding in owner_findings] == ['mine']

        owner_scores = access.scope_posture(PostureScore.query, owner).all()
        assert [score.score for score in owner_scores] == [1.0]

        # The scoping is in the SQL, not a Python filter after a full load.
        sql = str(access.scope_repos(Repo.query, owner))
        assert 'repos.id IN' in sql
        assert str(access.scope_scans(Scan.query, owner)).find(
            'scans.repo_id IN') != -1


def test_no_visible_repos_yields_no_rows(app):
    ids = _seed(app)
    with app.app_context():
        stranger = FakeUser(9999)
        assert access.scope_repos(Repo.query, stranger).all() == []
        assert access.scope_scans(Scan.query, stranger).all() == []
        assert access.scope_findings(Finding.query, stranger).all() == []
        assert access.scope_posture(PostureScore.query, stranger).all() == []


def test_resource_loaders_use_404_and_403(app):
    ids = _seed(app)
    with app.app_context():
        owner = User.query.get(ids['owner'])
        other = User.query.get(ids['other'])
        root = User.query.get(ids['root'])

        assert access.repo_or_404(ids['mine'], user=owner).id == ids['mine']
        assert access.scan_or_404(ids['mine_scan'], user=owner).id == (
            ids['mine_scan'])

        with pytest.raises(Exception) as exc:
            access.repo_or_404(ids['theirs'], user=owner)
        assert exc.value.code == 404

        with pytest.raises(Exception) as exc:
            access.scan_or_404(ids['theirs_scan'], user=owner)
        assert exc.value.code == 404

        # An administrator may read a foreign repo but not write to it.
        assert access.repo_or_404(ids['mine'], user=root).id == ids['mine']
        with pytest.raises(Exception) as exc:
            access.repo_or_404(ids['mine'], user=root,
                               required=access.WRITE)
        assert exc.value.code == 403

        # The owner may write.
        assert access.repo_or_404(ids['mine'], user=owner,
                                  required=access.MANAGE).id == ids['mine']
