# DigiCert DCV checker

A small Python (3.12+) web app that runs in a Docker container. Requirements:

- Check domain validation through DigiCert's CertCentral API on a configurable
  interval in hours (default 48 hours).
- Resubmit domains that are expired or expire within the Expiration days
  setting (default 4) using the persistent DCV method.

API documentation: <https://dev.digicert.com/certcentral-apis/>. Check endpoint
names and fields there; don't guess them. The check page (which resubmits
domains that are expired or expire within the Expiration days setting, default
4, with persistent DCV; the dashboard shows a banner when a domain is at the
resubmit limit or the last check failed), API log, settings page and scheduled
check exist. The scheduler stays idle until Start now is pressed, and Stop
turns it off again; the on/off state and last automatic check time are saved
in `scheduler.json` next to the settings file, so they survive a restart. The schedule lives in
the app process, so the Dockerfile keeps gunicorn at one worker
(`--workers 1`); more workers would each run checks. It adds `--threads 4` so
other pages and `/health` answer while a request is served. Start now runs the
check in a background thread (`dcv-check`) under `check_lock` and redirects at
once; the dashboard shows "Check running..." while the lock is held. The
Recent API calls card has a Refresh button that reloads the page.

## Layout

- `src/dcv_checker/`: application code (Flask app factory, login, check page,
  settings page and the background scheduler thread in `web.py`, CertCentral
  client that lists domains and submits validation in `certcentral.py`,
  page templates in `templates/`, sharing the sidebar layout in `base.html`).
  API calls are logged as JSON lines to `DCV_LOG_FILE` (default
  `logs/api.log`). It rotates at `DCV_LOG_MAX_BYTES` (default 5242880) and
  keeps `DCV_LOG_BACKUPS` old files (default 3, `api.log.1` newest); the
  dashboard reads only the tail of the current file plus `api.log.1`. Settings (saved API key, check interval, expiration days,
  time zone, excluded domains) are stored
  as JSON in `DCV_SETTINGS_FILE` (default `data/settings.json`). Dashboard
  times are shown in that time zone; the log stays in UTC. The single user's
  password hash and session version are in `DCV_AUTH_FILE` (default
  `data/auth.json`); a password change writes a new version, which ends every
  other session. The login lock is per client IP (`request.remote_addr`, the
  forwarded address when `DCV_TRUST_PROXY` is on): 10 failures lock that IP
  for 15 minutes. It is kept in memory only, in a table bounded to
  `LOGIN_MAX_TRACKED_IPS` (1024) addresses. Both files
  are written atomically (a 0600 temp file in the same folder, then replace).
  An unreadable settings file falls back to the last good settings read or
  saved by the process, or pauses checks when there are none. The
  scheduler's on/off state and last automatic check time are in
  `scheduler.json` next to the settings file (default `data/scheduler.json`).
  Resubmit attempts per domain are counted in `DCV_ATTEMPTS_FILE` (default
  `data/resubmit_attempts.json`). A domain is resubmitted at most 10 times
  (fixed, not a setting) while it stays expired or expiring; its count resets
  once a check no longer finds it expired or expiring.
- `tests/`: pytest tests
- `constraints.txt`: pins the runtime and dev versions; the Dockerfile and dev
  setup install with it, and the README explains how to update it.
- `compose.yaml`: the app only, on `127.0.0.1:8000`. `compose.npm.yaml`: the
  app plus Nginx Proxy Manager; the app is not published, NPM admin is on
  `127.0.0.1:81`. `DCV_TRUST_PROXY` (off by default; set in
  `compose.npm.yaml`) enables Werkzeug `ProxyFix` for one hop
  (`X-Forwarded-For`, `X-Forwarded-Proto`). The session cookie is Secure on
  HTTPS requests, and always HttpOnly and SameSite=Lax.
- `factory/`, `.claude/`: the software factory

## Rules

- The API key comes from the `DIGICERT_API_KEY` environment variable. Never
  commit, log or display it, or any real domain list or account data.
- Tests and dev runs by agents never call the real CertCentral API; mock it.

## Setup and commands

Development is on Windows with Git Bash. In a fresh checkout:

```bash
python -m venv .venv
.venv/Scripts/python -m pip install -c constraints.txt -e ".[dev]"
```

No env file is needed for tests or the skeleton app.

Dev server on a given port:

```bash
.venv/Scripts/python -m flask --app dcv_checker.web:create_app run --port <port>
```

Validation (same as `factory/checks.sh`):

```bash
.venv/Scripts/python -m ruff check .
.venv/Scripts/python -m ruff format --check .
.venv/Scripts/python -m pytest -q
```

## Software factory

`/factory run` builds every open GitHub issue labeled `factory` through
intake → spec → build → gate → review → approve, one PR per issue. State is in
`factory/jobs/` (gitignored); `factory/bin/job` is its only writer. Checks:
`factory/checks.sh`. Dashboard:
`cd factory && python -m http.server 8001 --bind 127.0.0.1`, then open
http://localhost:8001/dashboard.html (8000 is the app's Docker port).

Each job works in its own git worktree, a full checkout of the repo at
`.worktrees/<job-id>` (gitignored). A tool run from the repo root that doesn't
read `.gitignore` sees those copies too; exclude `.worktrees/` in its config.

The scripts in `factory/bin/` are a Windows port of
[software-factory-claude-code-v2](https://github.com/zazencodes/zazencodes-season-3/tree/main/src/software-factory-claude-code-v2)
(GPLv3). They no longer run on Linux or macOS. Intake runs on Sonnet.
