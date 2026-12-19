"""DG-C02: clone directories must never depend on webhook data."""
import os

import pytest

import pipeline.worker as worker


# 9. Clone path remains inside the designated directory ---------------------
def test_clone_path_is_inside_base_dir(tmp_path):
    base = tmp_path / 'tmp_scans'
    base.mkdir()
    path = worker.build_clone_path(42, base_dir=str(base))

    real_base = os.path.realpath(base)
    assert os.path.commonpath([path, real_base]) == real_base
    assert path != real_base
    assert os.path.basename(path).startswith('scan_42_')


def test_clone_path_is_unique_per_call(tmp_path):
    a = worker.build_clone_path(1, base_dir=str(tmp_path))
    b = worker.build_clone_path(1, base_dir=str(tmp_path))
    assert a != b


@pytest.mark.parametrize('bad_id', ['../../etc', '1; rm -rf /', 'abc', None, '', '1/../2'])
def test_clone_path_only_accepts_numeric_scan_ids(tmp_path, bad_id):
    with pytest.raises((ValueError, TypeError)):
        worker.build_clone_path(bad_id, base_dir=str(tmp_path))


def test_clone_path_contains_no_repo_name(tmp_path):
    # The signature of build_clone_path takes only the scan id, so a repo
    # name cannot influence the directory. Check the default base too.
    path = worker.build_clone_path(7)
    assert os.path.commonpath([path, worker.CLONE_BASE_DIR]) == worker.CLONE_BASE_DIR
    assert os.path.basename(path).split('_')[0] == 'scan'


def test_default_base_dir_is_tmp_scans_next_to_project():
    assert os.path.basename(worker.CLONE_BASE_DIR) == 'tmp_scans'
    assert os.path.isabs(worker.CLONE_BASE_DIR)


# 10. Cleanup refuses paths outside the designated directory ----------------
def test_cleanup_removes_a_valid_clone_dir(tmp_path):
    base = tmp_path / 'tmp_scans'
    target = base / 'scan_1_abc'
    (target / '.git').mkdir(parents=True)
    (target / 'file.txt').write_text('x')

    assert worker.cleanup_clone(str(target), base_dir=str(base)) is True
    assert not target.exists()
    assert base.exists()


def test_cleanup_refuses_sibling_directory(tmp_path):
    base = tmp_path / 'tmp_scans'
    base.mkdir()
    outside = tmp_path / 'important'
    outside.mkdir()
    (outside / 'keep.txt').write_text('keep')

    assert worker.cleanup_clone(str(outside), base_dir=str(base)) is False
    assert (outside / 'keep.txt').exists()


def test_cleanup_refuses_the_base_dir_itself(tmp_path):
    base = tmp_path / 'tmp_scans'
    base.mkdir()
    (base / 'other_scan').mkdir()

    assert worker.cleanup_clone(str(base), base_dir=str(base)) is False
    assert (base / 'other_scan').exists()


def test_cleanup_refuses_dotdot_traversal(tmp_path):
    base = tmp_path / 'tmp_scans'
    base.mkdir()
    outside = tmp_path / 'important'
    outside.mkdir()
    (outside / 'keep.txt').write_text('keep')

    sneaky = os.path.join(str(base), '..', 'important')
    assert worker.cleanup_clone(sneaky, base_dir=str(base)) is False
    assert (outside / 'keep.txt').exists()


def test_cleanup_refuses_parent_and_root_paths(tmp_path):
    base = tmp_path / 'tmp_scans'
    base.mkdir()
    for p in (str(tmp_path), os.path.sep, os.path.dirname(str(tmp_path))):
        assert worker.cleanup_clone(p, base_dir=str(base)) is False
    assert base.exists()


@pytest.mark.skipif(not hasattr(os, 'symlink'), reason='symlinks unavailable')
def test_cleanup_refuses_symlink_pointing_outside(tmp_path):
    base = tmp_path / 'tmp_scans'
    base.mkdir()
    outside = tmp_path / 'important'
    outside.mkdir()
    (outside / 'keep.txt').write_text('keep')
    link = base / 'scan_9_link'
    try:
        os.symlink(str(outside), str(link), target_is_directory=True)
    except OSError:
        pytest.skip('cannot create symlinks here')

    assert worker.cleanup_clone(str(link), base_dir=str(base)) is False
    assert (outside / 'keep.txt').exists()


def test_cleanup_ignores_empty_input_and_missing_dirs(tmp_path):
    base = tmp_path / 'tmp_scans'
    base.mkdir()
    assert worker.cleanup_clone('', base_dir=str(base)) is False
    assert worker.cleanup_clone(None, base_dir=str(base)) is False
    # inside the base but already gone: fine, nothing to do
    assert worker.cleanup_clone(str(base / 'scan_5_gone'), base_dir=str(base)) is True
