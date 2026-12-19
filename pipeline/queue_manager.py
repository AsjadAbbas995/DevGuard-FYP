import queue
import logging

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────
# THE GLOBAL JOB QUEUE
#
# This is a thread-safe waiting list.
# The webhook receiver puts jobs IN here.
# The worker takes jobs OUT of here.
# Both happen at the same time without conflicts.
# ─────────────────────────────────────────────────────────
scan_queue = queue.Queue()

# Patch 15: at most five scans per user may be queued/running at once.
MAX_PENDING_PER_USER = 5


def add_job(repo_name, repo_url, commit_hash, config, repo_id=None,
            triggered_by_user_id=None, trigger_source='webhook'):
    """
    Add a new scan job to the queue.

    Parameters:
    - repo_name:   name of the repository (e.g. 'my-project')
    - repo_url:    full GitHub clone URL
    - commit_hash: the specific commit that triggered this scan
    - config:      dict of scanner settings for this repo
    - repo_id:     internal Repo row id, so the worker loads the exact owner
    - triggered_by_user_id: user who requested the scan (None for webhooks)
    - trigger_source:       'webhook' (default) or 'manual'
    """
    job = {
        'repo_name':   repo_name,
        'repo_url':    repo_url,
        'commit_hash': commit_hash,
        'config':      config,
        'repo_id':              repo_id,
        'triggered_by_user_id': triggered_by_user_id,
        'trigger_source':       trigger_source,
    }

    scan_queue.put(job)
    logger.info(f"[QUEUE] Job added for repo: {repo_name} | commit: {commit_hash[:7]}")
    return job


def get_job(timeout=1):
    """
    Get the next job from the queue.
    Waits up to `timeout` seconds before giving up.
    Returns None if queue is empty after timeout.
    """
    try:
        job = scan_queue.get(timeout=timeout)
        return job
    except queue.Empty:
        return None


def has_pending_job(repo_url, commit_hash, repo_id=None):
    """
    True if an identical (repository, commit) job is already waiting.
    With repo_id, a job for that same internal repo also counts as pending,
    because two rows can share one GitHub URL under different owners.
    Reads the queue under its own mutex; no other queue behaviour changes.
    """
    with scan_queue.mutex:
        for job in list(scan_queue.queue):
            if (job.get('repo_url') == repo_url
                    and job.get('commit_hash') == commit_hash):
                return True
            if (repo_id is not None
                    and job.get('repo_id') == repo_id
                    and job.get('commit_hash') == commit_hash):
                return True
    return False


def pending_for_user(user_id):
    """Number of queued jobs attributed to a user (running ones are added
    from the database by the dashboard before applying the cap)."""
    if user_id is None:
        return 0
    with scan_queue.mutex:
        return sum(1 for job in list(scan_queue.queue)
                   if job.get('triggered_by_user_id') == user_id)


def mark_job_done():
    """
    Tell the queue that the current job finished.
    This is required by Python's queue system.
    """
    scan_queue.task_done()


def queue_size():
    """
    Returns how many jobs are currently waiting.
    """
    return scan_queue.qsize()