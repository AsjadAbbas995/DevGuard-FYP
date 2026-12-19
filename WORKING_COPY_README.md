# DevGuard working copy: Phase 2A + DG-C01 v3 + v4 (NOT integrated into the official repository)

Built from the verified baseline ZIP (SHA-256 5a49101f66601832ce93accbc8d217b07409f409298ca1580506e1727fae0b71)
by applying, in order: Phase 2A cumulative patch, DG-C01 v3 A/B/C, DG-C01 v4 A/B/C.
File manifest identical to v4_p2a.manifest (62 files + this README). Full suite there: 511 passed (SQLite only).

Caveat for merging: the official repo (hamzaa-ali/Dev-Guard, main @ d7d8772) was NOT verified to equal the baseline
snapshot this copy is built from (routes.py, main.css and dashboard.html differ). Reconcile before merging.
No Git history is included; nothing was committed or pushed. Known open items: exact-commit checkout gap,
v4 review observations, F6 (real scanners), PostgreSQL unverified.
DG-H07 is patched in this working copy: BaseExceptions during a scan finalise the row as failed and are
re-raised; stale `running` rows are reaped by age (`SCAN_STALE_MINUTES`, default 120 minutes).

## Patch 10: dashboard add / scan

The Repositories page can add a public GitHub repository and scan its default-branch
head through the same queue as the webhook. Public repositories only; no tokens,
OAuth, private-repo support or credentials in URLs. The webhook still handles
automatic push scanning and requires a public address plus `WEBHOOK_SECRET`.
In short, all dashboard write routes (login, logout, config save, add repository, scan now) require a CSRF token; only the HMAC-signed webhook endpoints /webhook and /webhook/blocked-push are exempt.

## Patch 11: default-deny CSRF

All dashboard write routes now require a CSRF token; set `SESSION_COOKIE_SECURE=1` when served over HTTPS.

## Patch 16: sign-up, password policy, login throttling, DG-C03

`init_db.py` creates tables only: no default user is created. Create the first
administrator with `python create_user.py <username> --admin`, then run the
application. `python reset_password.py <username>` changes an existing
password and clears that user's throttle rows.

Password and username rules live in `shared/accounts.py` and are shared by
`create_user.py`, `/signup` and `reset_password.py`. Passwords must be 10–72
UTF-8 bytes and receive separate fixed too-short/too-long messages; they must
not equal or contain the username, and must not be a common password.
`/signup` is public, CSRF-protected, always creates a non-admin and
is disabled with `SIGNUP_ENABLED=false` (404 and no login-page link).

Login throttling is stored in the `login_attempts` table so it works across
worker processes: five failed attempts lock a username for 15 minutes and
twenty lock an IP for 15 minutes. All failures return the same generic
message; unknown usernames and locked requests still perform one bcrypt
comparison. Only `request.remote_addr` is trusted; see `README.md` for the
explicit `ProxyFix` setup behind a trusted reverse proxy. Session state is
cleared before login and the CSRF token is rotated.

## Patch 16a: oversized passwords fail safely

All bcrypt verification now goes through `shared/throttling.compare_password`,
including `User.check_password` and default-admin detection. A password over
72 UTF-8 bytes can never authenticate, returns `False`, still spends one real
dummy bcrypt comparison for timing, and is recorded as a normal failed login.
Form bodies with a password over 1024 characters are rejected before bcrypt:
`/login` returns the same generic 200 failure and `/signup` returns the fixed
too-long message.

## Patch 16b: clearer password length messages

`shared/accounts.py` now returns `ERR_PASSWORD_TOO_SHORT` for non-string,
unencodable, empty, 1-byte and 9-byte values, and `ERR_PASSWORD_TOO_LONG` for
values above 72 UTF-8 bytes. The byte limits and all other validation rules
are unchanged. The `/signup` placeholder, both CLI tools, this note and
`README.md` use the split wording; login still shows only the generic failure.
