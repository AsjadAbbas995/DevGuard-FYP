# DG-C01 deployment notes (scanner outcomes)

DG-C01 adds one table, `scan_scanner_runs` (per-scanner outcome, error, retained and raw finding counts),
and a new scan status value, `partial`. The project has no migration framework (`init_db.py` = `db.create_all()`,
which creates missing **tables** only and never adds a column to an existing table; `fix_db.py` = a one-off ALTER).
`shared/schema.py: ensure_schema()` therefore checks the table **and** its columns itself.

## Fresh install
`python init_db.py` (or the first scan / first scan-detail page view) creates `scan_scanner_runs` with every column.
Nothing else is required.

## Existing installation (upgrade)
`ensure_schema()` runs automatically, idempotently, before the worker starts a scan and when a scan detail page or
CSV export is opened:
- table missing -> it is created;
- table present but `raw_finding_count` missing -> `ALTER TABLE scan_scanner_runs ADD COLUMN raw_finding_count INTEGER`
  (nullable, no default, no data rewrite; PostgreSQL form uses `ADD COLUMN IF NOT EXISTS`);
- table and columns complete -> nothing is done.
Existing scanner rows are **never** modified or deleted. Their `raw_finding_count` becomes `NULL`.

### Legacy data: UNKNOWN, never zero
Historical raw counts cannot be recovered (they were not stored), and the older `finding_count` of such rows used a
different definition. `NULL` therefore means **unknown**: the scan detail page and the CSV export show `unknown` for
both counts of a successful legacy scanner row; they are never shown as `0`. Runs recorded after the upgrade store the
real raw count (a genuine zero is stored as `0`). A scanner that did not succeed has no counts (`NULL`, shown as a dash / empty).

Older findings may still show absolute clone paths; existing rows are not rewritten, only newly stored Semgrep and Gitleaks paths are made repository-relative.

### Concurrency
Concurrent upgraders (threads or processes) are safe: the upgrade is serialized in-process by a lock, and a lost race
(another process created the table / added the column first) is detected by re-inspecting the schema and accepted.
Tested with 6 simultaneous threads on SQLite.

## Failure behaviour
If the table cannot be created or the column cannot be added (for example insufficient privileges):
- `ensure_schema()` raises `SchemaUpgradeError`; the schema is **not** cached as healthy, so the next call retries;
- the worker does **not** clone or scan; it records a scan with status `failed` and logs the error;
- the scan detail page and CSV export still work for everything else and show a specific, safe notice:
  "table is missing and could not be created" / "missing a required column and could not be upgraded" /
  "could not be read because of a database error". Database error text and connection strings are written to the
  application log only, never to the page or the CSV;
- the CSV keeps that notice in the `Scanner Error` column instead of dropping it.
Fix: grant the application user CREATE / ALTER on the table once, or run the manual migration below.

## Manual migration (when the application user lacks ALTER privilege)
1. **Back up first**: `pg_dump -Fc -t scan_scanner_runs -t scans <db> > dg_backup.dump` (SQLite: copy the database file
   while the application is stopped).
2. Run as a privileged user:
   - PostgreSQL: `ALTER TABLE scan_scanner_runs ADD COLUMN IF NOT EXISTS raw_finding_count INTEGER;`
   - SQLite: `ALTER TABLE scan_scanner_runs ADD COLUMN raw_finding_count INTEGER;`
   - table missing entirely: the DDL below, or `python init_db.py` (it creates tables only; create the first administrator
     with `python create_user.py <username> --admin`).
3. Do **not** run `UPDATE ... SET raw_finding_count = 0`; that would turn unknown into a false zero.
4. Recovery if something goes wrong: restore the dump (`pg_restore --clean -t scan_scanner_runs ...`) or, for the
   reverse, `ALTER TABLE scan_scanner_runs DROP COLUMN raw_finding_count` (older code ignores the column).

**Must the application be stopped?** Not required by the automatic upgrade, which is a single nullable `ADD COLUMN`
(on PostgreSQL normally a quick metadata change; this was not measured here). For a **manual** migration, stop the worker
and dashboard: it gives a consistent backup (mandatory for a SQLite file copy), and code that reads
`raw_finding_count` before the column exists would error until the column is added. This stop requirement is a
precaution, not something tested on PostgreSQL.

## Supported databases and limitations
- SQLite and PostgreSQL only (the project's two databases). Other dialects are not supported by the migration.
- **Executed only against SQLite.** The PostgreSQL statements below and above were rendered / reasoned about, **not run
  against a PostgreSQL server**.
- The upgrade handles exactly the known required column (`raw_finding_count`); it is not a general migration framework.
- Column types / constraints of an existing table are not verified, only column presence.

## PostgreSQL DDL for a fresh table (rendered with SQLAlchemy's PostgreSQL dialect; NOT executed against PostgreSQL)
```sql
CREATE TABLE scan_scanner_runs (
	id SERIAL NOT NULL,
	scan_id INTEGER NOT NULL,
	scanner VARCHAR(20) NOT NULL,
	status VARCHAR(20) NOT NULL,
	error_message TEXT,
	exit_code INTEGER,
	duration_seconds FLOAT,
	finding_count INTEGER NOT NULL,
	raw_finding_count INTEGER,
	PRIMARY KEY (id),
	FOREIGN KEY(scan_id) REFERENCES scans (id)
)
CREATE INDEX ix_scan_scanner_runs_scan_id ON scan_scanner_runs (scan_id);
```

## Rollback
Dropping `scan_scanner_runs` is safe for older code, which does not read it. Scans with status `partial` would
then show as an unknown status in older templates.

## Exact-commit scanning
The worker clones with full history (no shallow clone) and then checks out the webhook's exact pushed commit in a
detached HEAD before any scanner runs. The shallow/full-clone behaviour is deliberate: older commits must be reachable
without a second clone. If the commit is missing from the clone (for example it was force-pushed away), one fetch of that
exact SHA is attempted with a bounded timeout; network calls never prompt for credentials. If the checked-out HEAD cannot
be verified, the scan is recorded as `failed`, no scanners run and no scanner rows or findings are written. A commit that
has been force-pushed away therefore cannot be scanned unless the fetch succeeds.

## Not verified
Execution on a real PostgreSQL server, Windows, a real browser rendering of the CSV in Excel/Sheets/LibreOffice, and
real scanner binaries.
