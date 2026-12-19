# Dev-Guard

Intelligent DevSecOps Platform for Automated Vulnerability Detection.

## Stack
- Python / Flask
- PostgreSQL
- Semgrep, Trivy, Gitleaks, Bandit, OSV-Scanner, Grype
- Ollama (local AI)

### Installing scanners

Scanner binaries are installed separately: they are deliberately **not** in
`requirements.txt`. Do not install Semgrep into the application virtual
environment: its `typing_extensions` / `click` requirements conflict with the
pinned application dependencies. Install Semgrep with `pipx`, or in a private
venv that is symlinked into `~/.local/bin`:

```sh
# Option A: pipx (preferred)
python3 -m pip install --user pipx
python3 -m pipx ensurepath
pipx install semgrep

# One-line check (prints the directory pipx puts executables in):
pipx environment --value PIPX_BIN_DIR
# Only link when that directory is not ~/.local/bin:
if [ "$(pipx environment --value PIPX_BIN_DIR)" != "$HOME/.local/bin" ]; then
    ln -sf "$(pipx environment --value PIPX_BIN_DIR)/semgrep" ~/.local/bin/semgrep
fi
```

```sh
# Option B: private virtual environment
python3 -m venv ~/.semgrep-venv
~/.semgrep-venv/bin/python -m pip install --upgrade pip
~/.semgrep-venv/bin/pip install semgrep
mkdir -p ~/.local/bin
ln -sf ~/.semgrep-venv/bin/semgrep ~/.local/bin/semgrep
```

If Semgrep was ever installed into the application virtual environment, remove
it there and confirm the executable that `which` finds is outside that venv:

```sh
./venv/bin/pip uninstall semgrep
which semgrep   # must point outside ./venv, e.g. ~/.local/bin/semgrep
```

Bandit belongs in the **application** virtual environment (the same one used
to run DevGuard). Trivy, Gitleaks, OSV-Scanner and Grype are standalone
binaries installed from their official releases and placed on `PATH`:

```sh
# From the root of the application virtual environment:
./venv/bin/pip install bandit==1.9.4

# Install the official OS binaries (or use the upstream installer/package),
# then copy them into a PATH directory:
sudo install -m 0755 /path/to/downloaded/trivy /usr/local/bin/trivy
sudo install -m 0755 /path/to/downloaded/gitleaks /usr/local/bin/gitleaks
sudo install -m 0755 /path/to/downloaded/osv-scanner /usr/local/bin/osv-scanner
sudo install -m 0755 /path/to/downloaded/grype /usr/local/bin/grype
```

`~/.local/bin` must be on `PATH` in the shell that starts DevGuard and its scan
worker. Add it to your shell profile if it is not already there:

```sh
export PATH="$HOME/.local/bin:$PATH"
```

Verify every tool from that same shell before starting the app:

```sh
semgrep --version
bandit --version
trivy --version
gitleaks --version    # older releases use: gitleaks version
osv-scanner --version
grype --version
```

Restart the application and worker after installing or upgrading a scanner, so
they inherit the updated `PATH` and executable. If a tool is missing, the
Configure page and scan Details column show
`<tool> not found on PATH; see README, Installing scanners`.

Bandit scans Python files only. DevGuard ignores `# nosec` comments and any
`.bandit` file in the scanned repository, so a repository cannot hide its own
findings: it passes `--ignore-nosec` and an empty, private `--ini` file created
outside the clone, which replaces Bandit's automatic config discovery. No `-c`
is passed, and `setup.cfg`, `pyproject.toml` and `tox.ini` are not
auto-discovered. Semgrep's command is unchanged. The empty private `--ini`
behaviour was verified with Bandit 1.9.4.

OSV-Scanner runs from a private per-run directory with an empty TOML `--config`,
`--no-ignore` and a fixed `--recursive` flag, so nested lock files are found and
a repository-controlled `osv-scanner.toml` cannot hide advisories. Exit codes
0 and 1 are clean and vulnerable scans respectively, but only a fresh JSON
report is accepted. A no-sources message with exit code 128 is recorded as
`Not applicable`; an extraction error, unexpected exit code or unreadable
report is a failed scan and never a clean one. Duplicate OSV groups are folded
by normalized package and canonical CVE alias; `rule_id` is the smallest CVE
alias when one exists, and `file_path` is the normalized package name. Maven's
`group:artifact` form is kept intact so it is not linked to a short name from
another tool.

OSV-Scanner sends package names and versions (not source code) to external OSV / deps.dev services to look up advisories.
A real-run trace verified only api.osv.dev and api.deps.dev as the OSV-Scanner endpoints.

Grype runs from a private per-run directory with a private empty `-c` config and
the fixed `dir:<repo>` positional argument, so a repository-controlled
`.grype.yaml` cannot suppress findings. The runner checks `grype db status`
before every scan using the same allow-listed environment and private cwd; a
non-zero `grype db status` exit means the database is unusable and the scan is
not started. If the output indicates the database does not exist, the scan fails
with the exact message
`Grype vulnerability database is not installed; run \`grype db update\` once (see README, Installing scanners)`.
An invalid/corrupt database is also reported as failed with the same install
instruction. DevGuard runs Grype with `GRYPE_DB_AUTO_UPDATE=false` and
`GRYPE_CHECK_FOR_APP_UPDATE=false`, so a scan does not download or update
the vulnerability database; the DB changes only when an operator runs
`grype db update`. An old database is still used as it is, so run `grype db
update` regularly; DevGuard does not refresh it.

The initial DB download contacts external Grype/Anchore endpoints. In the Phase
1 cold-run trace, the only decoded connect targets were 104.20.39.210:443,
104.20.39.210:53, 172.66.171.139:443, 172.66.171.139:53 and 127.0.0.53:53. No
DNS hostname was decoded from that trace, so this README does not name one.
Hostnames seen only by a separate manual string recovery are not listed as
verified network hosts. The app must not initiate those downloads during a
scan.

Grype exits 0 for a usable scan, including an empty `matches` list; DevGuard
records that as success with zero findings. A non-zero scan exit, missing or
unreadable report, or malformed JSON is a failed/parse-failed scan and never a
clean one. Grype does not have an OSV-style no-sources NOT_APPLICABLE signal in
the verified experiments, so no empty repository is synthesized as
NOT_APPLICABLE. `rule_id` is the smallest CVE among the primary and related
vulnerability IDs when one exists, otherwise the primary ID. Maven package names
use `groupId:artifactId` from the artifact purl (version and qualifiers stripped,
percent-decoded); duplicate reports are folded by normalized package and
canonical ID. Severity labels reuse Trivy's score map, with `NEGLIGIBLE` and
`UNKNOWN` treated as the two lowest values (0.5 and 1.0). `--fail-on` is never
used.

### Per-repository scanner options (Patch 22)

The Configure page stores scanner choices in `repo_configs`: `run_bandit`,
`run_osv` and `run_grype` (all default true for legacy rows via additive
schema defaults) and a JSON `scanner_options` column. Bandit, Semgrep, Trivy,
Gitleaks, OSV-Scanner and Grype each expose only registry-defined options.
Bandit is selectable by `run_bandit` and by an explicit list that also contains
a general scanner; a Bandit-only explicit list keeps the legacy behaviour and
is ignored.
User input selects an option id; every argv fragment is a constant tuple in
`pipeline/scanners/registry.py`. Unknown, stale, duplicated or conflicting ids
are ignored with a warning when reading stored config and rejected with a
flash message when saving. At least one scanner must remain enabled. Options
belonging to a disabled tool are remembered but are inactive for the run;
the ids actually used are stored per row in
`scan_scanner_runs.options_used` and shown on the scan detail page as labels.

Semgrep registry packs (`p/owasp-top-ten`, `p/security-audit`) need network
access and are labelled as such in the UI; the `--severity ERROR` and
fixed test-directory exclude options were verified locally with a local rule
file. Trivy's `--include-dev-deps`, `--severity`, `--ignore-unfixed` and
`--skip-db-update` options are registry constants. Gitleaks' history option
removes only the fixed `--no-git` token; clones are full clones (no `--depth`),
so history scanning is possible. No raw secret value is logged or stored as an
option. A `TypeError` raised inside a runner is a failed scan; it is never
retried without the selected options.

OSV-Scanner exposes `allow_no_lockfiles` (`--allow-no-lockfiles`) and
`all_vulns` (`--all-vulns`). `--recursive` and `--no-ignore` are fixed and are
not selectable. A cached-offline option was removed after a real empty-cache
run failed with exit code 127 and an extraction error; the app does not create
a local vulnerability cache. User input only selects these known
ids; no free-text flag or repository-derived value reaches the command.

Grype exposes `by_cve` (`--by-cve`), `only_fixed` (`--only-fixed`) and
`only_not_fixed` (`--only-notfixed`). `only_fixed` and `only_not_fixed`
conflict and cannot be selected together. `--fail-on` is never used. User input
only selects these known ids; no free-text flag or repository-derived value
reaches the command.

Schema upgrades are additive and idempotent at app start, `init_db.py` and
worker start: five columns are added (`repo_configs.run_bandit`,
`repo_configs.run_osv`, `repo_configs.run_grype`,
`repo_configs.scanner_options`, `scan_scanner_runs.options_used`). Legacy rows
keep `scanner_options`/`options_used` as NULL and get Bandit, OSV and Grype
enabled by their column defaults; no rows are rewritten.

### Duplicate findings

DevGuard keeps every tool's row and links a repeat report to its survivor with
`duplicate_of_id`; clearing that column undoes a wrong match. A SAST duplicate
requires a different tool, the same relative file and line, and an overlapping
CWE; an SCA duplicate requires a different tool, the same package and rule ID.
Secrets and same-tool rows are never merged, and old scans are never backfilled.
SCA dedupe lower-cases package names and folds "_", "." and "-" for every ecosystem, so two different npm or Go packages whose names differ only by those separators could in theory be linked.
Counts, scores, charts, lists and CSV/PDF exports use survivors only. The
validated `show_duplicates` query parameter reveals linked rows marked
`Duplicate of #<id>`; survivors show `Also found by <tool>`. Per-scanner
`finding_count`/`raw_finding_count` stay honest, including duplicates.

### Findings filters

The `/findings` and scan-detail tool filters include `semgrep`, `trivy`,
`gitleaks`, `bandit`, `osv` and `grype`.

## Status
Pipeline: Active ✅

## Configuration

Settings are read from environment variables (a `.env` file in the project
root is loaded automatically). They are validated **before** the application
or any background worker starts. An invalid value stops start-up with a
message that names the setting; nothing falls back to a default for an
invalid value.

| Variable | Required | Default | Validation rule |
|---|---|---|---|
| `DATABASE_URL` | yes | – | Must be set and not blank. DevGuard does not check at start-up that the database is reachable. |
| `SECRET_KEY` | yes | – | Must be set and not blank. Use a long random value; its strength is not checked. |
| `SESSION_COOKIE_SECURE` | no | `false` | Set it to `1` when served over HTTPS; only `1`/`true` enable the Secure cookie flag. |
| `SIGNUP_ENABLED` | no | `true` | Public self-service registration. `0`/`false`/`no`/`off` (any case) disables it: `/signup` answers 404 and the login page hides the link. |
| `WEBHOOK_SECRET` | for webhooks | – | Surrounding whitespace is ignored. If it is unset or blank, start-up still succeeds (the dashboard works) with a **warning**, and `/webhook` answers **503 to every request**. Webhook processing is not enabled until it is set. |
| `BLOCKED_PUSH_SECRET` | for `/webhook/blocked-push` | – | Same rules as `WEBHOOK_SECRET`; the route answers 503 until it is set. Strength is not checked. |
| `DEVGUARD_HOST` | no | `127.0.0.1` | An IP address, `localhost` or a hostname. Blank means the default. |
| `DEVGUARD_PORT` | no | `5000` | A whole number from 1 to 65535. Blank is invalid. |
| `DEVGUARD_DEBUG` | no | `false` | `true`/`false`, `1`/`0`, `yes`/`no`, `on`/`off` (any case); blank means false; anything else is invalid. `true` is refused unless the host is a loopback address. |
| `DEVGUARD_MAX_REQUEST_BYTES` | no | `26214400` (25 MiB) | A whole number from 1024 to 104857600. Blank means the default. Larger webhook requests get HTTP 413. |
| `SCAN_STALE_MINUTES` | no | `120` | Age limit for reaping `running` scans. A whole number from 10 to 10080. Unlike the variables above, an invalid value logs one safe warning and falls back to `120`; it never stops start-up. Read when a reap runs, not added to `.env`. |

`DEVGUARD_HOST`, `DEVGUARD_PORT` and `DEVGUARD_DEBUG` only take effect for
`python run.py` and `python -m dashboard.app`. A WSGI server takes its address
from its own command line, and under a WSGI server debug mode is always off.
`python -m dashboard.app` has no webhook, so it does not use
`DEVGUARD_MAX_REQUEST_BYTES`, but still refuses to start if it is invalid.
`FLASK_DEBUG` is a Flask setting, not a DevGuard
one, and has no effect on how DevGuard starts.

### Webhook secret

The secret you enter in GitHub (repository → Settings → Webhooks → *Secret*)
**must be exactly the same string as `WEBHOOK_SECRET`**. Leading and trailing
whitespace in `WEBHOOK_SECRET` is ignored, so do not put any in GitHub's
field. Set the webhook's *Content type* to `application/json`; other content
types are rejected with 400. A request whose `X-Hub-Signature-256` header is
missing, malformed or wrong is rejected with 401.

### Request size limit

Webhook routes refuse a body larger than `DEVGUARD_MAX_REQUEST_BYTES` with
HTTP 413, before authentication and before the body is read into memory. The
default, 25 MiB, is just above GitHub's documented 25 MB payload cap, so every
payload GitHub can deliver fits.

### Blocked-push reports

`POST /webhook/blocked-push` increments a repository's "blocked pushes"
counter. It requires `BLOCKED_PUSH_SECRET` and the header
`X-DevGuard-Signature: sha256=<HMAC-SHA256 of the raw request body>`,
computed the same way as GitHub's signature. The body is
`{"repo_name": "<name>", "repo_url": "https://github.com/<owner>/<repo>.git"}`
and the repository must already exist (404 otherwise). The bundled
`git_hooks/pre-push` script does **not** call this endpoint; it only runs
Gitleaks locally. A secret shared with developer machines cannot stop a holder
of that secret from reporting false counts, and there is no replay protection.

### Scanner environment

Scanner subprocesses receive an allow-list, never the full application
environment. The following names are passed through when present:

- `PATH`, `HOME`, `TMPDIR`, `LANG`, `LC_ALL` — locate the scanner binary and
  give it a writable home/temporary directory and locale.
- `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, `ALL_PROXY` and their lowercase
  forms — let Semgrep fetch rules and Trivy fetch its database through the
  configured proxy.
- `SSL_CERT_FILE`, `SSL_CERT_DIR`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE` —
  trust the configured certificate store for those downloads.
- `XDG_CACHE_HOME`, `XDG_CONFIG_HOME` — honour redirections of scanner caches
  and configuration.
- `TRIVY_CACHE_DIR`, `TRIVY_DB_REPOSITORY`, `TRIVY_JAVA_DB_REPOSITORY`,
  `TRIVY_SKIP_DB_UPDATE`, `TRIVY_OFFLINE_SCAN` — control Trivy's database
  location and refresh behaviour.

No other name is passed: application secrets and tokens are not visible to a
process scanning untrusted code. Proxy URLs containing credentials are passed
to scanners as configured, so keep them out of logs and error messages.

## Running

Supported start-up commands. The test suite starts every command in this
block for real (the gunicorn and waitress ones only when that server is
installed):

```
python run.py                                                         # full application, development
python -m dashboard.app                                               # dashboard only, development
gunicorn --workers 1 --threads 4 --bind 127.0.0.1:5000 run:app        # full application, production (Linux)
gunicorn --workers 2 --preload --bind 127.0.0.1:5000 run:app          # same, with --preload (Linux)
waitress-serve --listen=127.0.0.1:5000 run:app                        # full application, production (Windows/Linux)
```

The WSGI target is `run:app`. **Not supported:**
- `python dashboard/app.py` fails with `ModuleNotFoundError: No module named 'shared'`. Use `python -m dashboard.app`.
- `dashboard.app:app` is not a WSGI target; there is no such object.
- `flask run` (see "Debug mode").

### First run and accounts (DG-C03)

`init_db.py` creates tables only. It does **not** create any user and there is
no shipped default account. Create the first administrator explicitly, then
start the application:

```
python init_db.py
python create_user.py <username> --admin       # password is prompted for twice
python run.py                                  # or your WSGI server
```

`create_user.py <username>` (without `--admin`) creates a normal account.
Passwords must be 10–72 UTF-8 bytes; too-short and too-long values receive
separate fixed messages. They must not equal or contain the username, and must
not be a common password. Self-service registration at `/signup` creates
only non-administrator accounts and never accepts an administrator field;
set `SIGNUP_ENABLED=false` to turn that route off.

`python reset_password.py <username>` is the supported recovery path for a
forgotten password or for an old account that still has the removed default
credentials. It prompts twice, applies the same policy, and clears that
user's stored login attempts. Application start-up detects the old default
credentials on an account named `admin` and refuses login for that account
until the password is reset; the reason is logged only on the server.

### Reverse proxy and client IP

Login and sign-up throttling uses `request.remote_addr` only. It does not read
`X-Forwarded-For`, because that header is client-controlled. If DevGuard runs
behind a reverse proxy, configure the proxy to set the peer address correctly
and wrap the WSGI app with Werkzeug's `ProxyFix` using the **known, explicit**
number of trusted proxies. For exactly one trusted proxy in a WSGI entry
point:

```python
from werkzeug.middleware.proxy_fix import ProxyFix
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)
```

Change the counts only to match your real proxy chain. Never trust an
unbounded header chain from the public internet: doing so lets a client forge
its IP and bypass throttling.

### Development vs production

| | Development | Production |
|---|---|---|
| Command | `python run.py` | gunicorn or waitress with `run:app`, behind an HTTPS reverse proxy |
| Server | Flask's built-in development server | A production WSGI server |
| Debug mode | Off by default. `DEVGUARD_DEBUG=true` turns it on, only on a loopback address | Always off. `DEVGUARD_DEBUG` and `FLASK_DEBUG` are ignored, with a warning |
| Address | `DEVGUARD_HOST` / `DEVGUARD_PORT` (default `127.0.0.1:5000`) | The WSGI server's own `--bind` / `--listen` option. Expose only the proxy |
| Scan worker | Started before the server begins serving | Started by each serving process on its first request |

GitHub cannot reach `127.0.0.1`; to receive real webhooks during development,
expose the port with a tunnel of your choice. gunicorn and waitress are not in
`requirements.txt`; install the one you use.

### What happens at start-up

- **Invalid configuration:** `python run.py` and `python -m dashboard.app`
  print `Configuration error: ...` and exit with code 1. A WSGI server
  importing `run:app` gets a `ConfigError` from the import and refuses to load
  the application; gunicorn exits with an error and does not serve. No worker
  is started in any of these cases.
- **Missing `WEBHOOK_SECRET`:** not fatal. The dashboard starts, a warning is
  logged (and shown in the `python run.py` banner), and `/webhook` answers 503
  to everything until a secret is set.

### The scan worker, queue and multiple processes

The scan worker is a background thread inside each process that serves
requests. Each process has its own **in-memory** job queue.

- The worker is **never started while the module is merely imported**. Each
  serving process starts its own on its first request, and never more than one
  per process. The gunicorn master process never has one.
- **A push is refused with 503 if the process has no running worker.** This
  means a webhook is never answered with 200 and then lost because nothing
  could process it. GitHub shows a failed delivery, which can be redelivered.
- **`--preload`** is supported and was tested with gunicorn 23.0.0: the master
  starts no thread, and each forked worker process starts its own worker.
- **More than one process** (`--workers N`, N > 1): each process has its own
  worker and its own queue. A webhook delivery is handled by the one process
  that received it, so a delivery is **not** scanned several times. What
  changes is that up to N scans can run at the same time (more CPU, memory and
  disk use), and `/webhook/status` describes only the process that answered.
  `--workers 1` is the simplest setup.
- **Restarts lose jobs.** The queue is in memory. Queued and running scans are
  lost when a process stops or restarts (deployment, crash, gunicorn worker
  timeout or `--max-requests`). DevGuard does not retry them, and GitHub does
  not redeliver automatically, so a lost scan is only rescanned after another
  push or a manual redelivery from GitHub's webhook page. A crashed gunicorn
  worker process is replaced by gunicorn, and the new process starts a new
  worker on its first request.
- **Not provided:** a queue shared between processes, or a worker running as
  its own separate process. That would be an architectural change and is out
  of scope for the current design.

### Worker health: `/webhook/status`

Each process reports the state of its own worker thread:

| Worker state | `GET /webhook/status` | Meaning |
|---|---|---|
| running | **200** `{"status":"running","queue_size":N,"worker_restarts":R,"stuck_suspected":false}` | A worker thread is alive. |
| running, slow | **200**, same body with `"stuck_suspected":true` | Alive but a job has run for more than 30 minutes, or the idle loop has not ticked for 60 seconds. **Report only.** |
| not started | **503** `{"status":"unavailable","worker":"not_started",...}` | No worker exists and one could not be started. |
| dead | **503** `{"status":"unavailable","worker":"dead",...}` | The worker thread ended. |

The body never contains process ids, paths or error text, and the endpoint
is not authenticated.

**Dead worker.** If the worker thread ends (for example an unexpected
`SystemExit` inside a scan), the process has no worker until one is started
again:

- `/webhook/status` only reports it. It never replaces a dead worker, so a
  monitor can see the failure. (On a process that has never started a worker,
  a status request does start the first one; that is not a restart.)
- The next **ordinary** request (a dashboard page, a GitHub push, a blocked-push
  report) replaces the dead worker and is then served normally.
  `worker_restarts` goes up by one for each successful replacement, so a
  rising value is worth alerting on.
- If a replacement cannot be started, `/webhook` answers **503** and queues
  nothing, while the dashboard keeps working. The failure is logged.
- When a `SystemExit`, `KeyboardInterrupt` or `GeneratorExit` escapes a scan,
  `process_job` first rolls back and marks that scan `failed` with a
  `completed_at`, then re-raises the same exception. The clone folder is
  cleaned up in the existing `finally`. Re-raising preserves the
  thread-exit metadata and the restart accounting above.
- Jobs still waiting in the queue are kept and run by the replacement worker.
  That part is unchanged.
- There is no back-off: a worker that keeps dying is replaced again on the
  next ordinary request, and the restart count and log show it.

**Stale running scans (DG-H07).** A live thread cannot be killed safely, so
the worker also reaps old scan rows by age:

- On every successful worker thread start (first start or replacement) and
  from the idle loop at most once every 10 minutes, `reap_stale_scans()`
  marks `running` rows older than `SCAN_STALE_MINUTES` as `failed` and sets
  `completed_at`. Rows with no `started_at`, younger rows and every other
  status are left alone. The cut-off is strict: exactly at the limit is kept.
- `SCAN_STALE_MINUTES` must be a whole number from 10 to 10080 (default 120).
  Empty, non-numeric, negative, too-small or too-large values log one safe
  warning and use 120. It is read when a reap runs; it is not a start-up
  setting and is not added to `.env`.
- Reaping only writes existing scan columns; there is no schema change. Any
  database error is swallowed so it cannot break a worker start or the loop.
- Limits: a scan older than the limit that is still genuinely running (for
  example a huge clone; `git clone` has no timeout) can be marked failed
  while it is still running. A worker that finishes late then overwrites the
  status with its own result. Jobs waiting in the in-memory queue are still
  lost on restart; that is not addressed.

**Slow worker.** A worker that is alive is never replaced or stopped, however
long a job takes: Python cannot stop a thread, and a second worker would run
scans at the same time. `stuck_suspected` is only a report. Age-based reaping
changes the persisted row only; it does not stop the thread.

**Monitoring.** Only an ordinary request heals a dead worker, so a health check
that takes an instance out of rotation on a 503 from `/webhook/status` will
also stop the traffic that would have healed it. Use `/webhook/status` for
alerting and readiness, and a normal page such as `/login` as the liveness
check. A monitor that polls only `/webhook/status` sees the failure but does
not repair it.

### Debug mode

Two different things share the word "debug":

- **Flask's debug flag** (`app.debug`, set by `FLASK_DEBUG=1`) changes how Flask
  handles errors and templates.
- **The interactive Werkzeug debugger** lets anyone who reaches it run Python
  code. It is only served by Flask's own development server
  (`app.run(debug=True)` or `flask run --debug`); gunicorn and waitress never
  serve it.

DevGuard sets `app.debug = False` when `run.py` is imported, so
`FLASK_DEBUG=1` has no effect under a WSGI server (tested). `python run.py`
and `python -m dashboard.app` pass the debug setting explicitly from
`DEVGUARD_DEBUG`, which is refused on any non-loopback host.

DevGuard cannot control a command it does not run. `flask run --debug --host
0.0.0.0` bypasses all of the above and would expose the debugger to the
network. Do not start DevGuard that way.

## Tests

```
pip install -r requirements-dev.txt
pytest
```

The start-up tests launch real Python processes and, when gunicorn (Linux) or
waitress are installed, real servers on local ports; those tests are skipped
if the server is not installed.

### Running the tests safely

The test suite never reads `.env`: `tests/conftest.py` assigns
`DATABASE_URL=sqlite://` unconditionally before any app import, disables and
patches out `python-dotenv`, and replaces any non-SQLite URL in explicit
subprocess environments. A session-start guard and per-app guard refuse any
non-SQLite SQLAlchemy engine before it can connect. `db.drop_all()`,
`db.create_all()` and their `db.metadata` equivalents also refuse non-SQLite
engines. An exported `DATABASE_URL` pointing at PostgreSQL will therefore
abort the run rather than reach a real database.

## Adding a repository from the dashboard

The **Repositories** page has an “Add repository” form. Paste a public GitHub
HTTPS URL (`https://github.com/<owner>/<repo>`, with or without `.git`); it is
stored in canonical `https://github.com/<owner>/<repo>.git` form. “Scan
immediately” is checked by default and scans the repository's default-branch
head through the same queued job path as a webhook push. Every repository row
also has a “Scan now” button for a fresh head scan.

Public repositories only: no tokens, login, OAuth, private repositories or
credentials in URLs are supported. The webhook remains the way to scan
automatically on push; it needs a publicly reachable address and a configured
`WEBHOOK_SECRET`.

In short, all dashboard write routes (login, logout, config save, add repository, scan now) require a CSRF token; only the HMAC-signed webhook endpoints /webhook and /webhook/blocked-push are exempt. The sign-up POST is CSRF-protected as well; the two webhook endpoints remain the only exemptions.

## Filtering the scans and findings lists

The lists use bookmarkable GET query parameters. Invalid values fall back to
the defaults; search text is escaped so `%`, `_` and `\` match literally.

- `/findings`: `severity` (`all`, `critical`, `high`, `medium`, `low`), `tool`
  (`all`, `semgrep`, `trivy`, `gitleaks`, `bandit`, `osv`), `confidence` (`all`, `Confirmed`,
  `Review Needed`, `Low Confidence`), `repository` (connected repository id),
  `scan` (positive scan id), `scan_status` (`all`, `completed`, `partial`,
  `failed`), `q` (up to 100 characters searched in message, rule id and file
  path), `sort` (`severity`, `newest`, `confidence`, `file`), `page` (positive
  integer) and `per_page` (`25`, `50`, `100`). Default `per_page` is `50`.
- `/scans`: `status` (`all`, `running`, `completed`, `partial`, `failed`),
  `repository` (connected repository id), `q` (hexadecimal commit prefix, up
  to 40 characters; other values are ignored), `sort` (`newest`, `oldest`,
  `most_findings`), `page` and `per_page` as above. Default `per_page` is `25`.
- `/scans/<id>`: the same findings filters as `/findings` except `repository`,
  `scan` and `scan_status`; `page` and `per_page` default to `50`.

Active filters appear as removable chips. Pagination links preserve every
active filter.
