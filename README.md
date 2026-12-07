# DigiCert DCV checker

A small Python web app that runs in Docker. Every check interval (default 48 hours) it checks domain
validation through DigiCert's CertCentral API and resubmits domains that are
expired or expire within a set number of days with the persistent DCV method.

**Status:** every page except `/health` needs a login (see below). The
dashboard at `/` runs a domain validation check on demand ("Start now"),
resubmits domains that are expired or expire within the Expiration days
setting with the persistent DCV method (`persistent-txt`), rechecks, lists the
domains still expired or expiring and shows recent API calls from the log
(`logs/api.log`). The Settings page at `/settings` saves the API key, a check
interval in hours, the expiration days (1 to 15, default 4), the time zone for
dashboard times (default UTC) and excluded domains (one exact name per line,
ignoring case) that checks skip and never resubmit. Pressing
Start now also starts automatic checks every check interval (default 48 hours) until Stop is pressed; the dashboard shows them as
Running or Stopped. Checks that were on stay on after a restart (the state is
saved in `data/scheduler.json`); the next check is due one interval after the
last one, or right away if that time has passed. Start now runs the check in
the background: the dashboard shows "Check running..." until it finishes, and
the Refresh button on the Recent API calls card reloads the dashboard to show
the result in Last check and Recent API calls. A
domain that stays expired or expiring is resubmitted at most 10 times; after
that checks still list it but skip it, and the dashboard marks it as skipped.
Its count resets once a check no longer finds it expired or expiring.

API documentation: <https://dev.digicert.com/certcentral-apis/>

## Run

Copy `.env.example` to `.env` and set `DIGICERT_API_KEY` (or leave it empty and
save the key on the Settings page instead; a saved key takes precedence), then:

```bash
docker compose up -d --build
```

The app listens on <http://127.0.0.1:8000>. Stop it with `docker compose down`.
Settings and the resubmit attempt counts (`data/resubmit_attempts.json`) are
kept in the `data` volume and the API log in the `logs` volume.
The log rotates at `DCV_LOG_MAX_BYTES` (default 5 MB) and keeps
`DCV_LOG_BACKUPS` old files (default 3).
Settings and `auth.json` are saved atomically (a 0600 temp file, then replace),
and if the settings file can't be read the app uses the last good settings, or
pauses checks until you save the settings again.

### With Nginx Proxy Manager

`compose.npm.yaml` runs the app behind Nginx Proxy Manager (NPM), which
publishes ports 80 and 443. The app port is not published in this setup; NPM
reaches it at `app:8000` on the compose network.

```bash
docker compose -f compose.npm.yaml up -d --build
```

Stop it with `docker compose -f compose.npm.yaml down`.
The NPM image is pinned to a release tag; to update it, set a newer tag from
the [NPM releases](https://github.com/NginxProxyManager/nginx-proxy-manager/releases)
in `compose.npm.yaml` and run the start command again.

1. Open the NPM admin UI at <http://127.0.0.1:81>. It listens on localhost
   only; on a remote host use an SSH tunnel such as
   `ssh -L 81:127.0.0.1:81 <host>`.
2. Create the admin account on first open. Older images log in with
   `admin@example.com` / `changeme` instead; change it at once.
3. Add a Proxy Host for your domain that forwards to scheme `http`, host `app`,
   port `8000`, and request an SSL certificate for it on the SSL tab. Turn on
   **Force SSL** and **HSTS** there too: the proxy host also answers plain HTTP
   on port 80, and the app must not be used over plain HTTP.

`compose.npm.yaml` sets `DCV_TRUST_PROXY`, so the app trusts NPM's
`X-Forwarded-Proto` and `X-Forwarded-For` headers (one hop) and marks the
session cookie Secure over HTTPS. Force SSL and HSTS are still recommended,
because the proxy host also answers plain HTTP and a login there would send the
password in the clear. Do not set `DCV_TRUST_PROXY` when the app port is
reachable without the proxy: clients could then spoof those headers.

## Updating dependencies

The exact versions live in `constraints.txt`; `pyproject.toml` keeps the
allowed ranges. Install for development with the pins:

```bash
python -m venv .venv
.venv/Scripts/python -m pip install -c constraints.txt -e ".[dev]"
```

To update:

1. Create a fresh venv and install without constraints
   (`pip install -e ".[dev]"`), or raise a single version in `constraints.txt`
   and install with it.
2. Regenerate the file with `pip freeze --exclude-editable > constraints.txt`
   (on Windows, keep the `colorama` line).
3. Run `ruff check .`, `ruff format --check .` and `pytest -q`.
4. Rebuild the image with `docker compose up -d --build`.

## Login

There is one user, `admin` unless `DCV_ADMIN_USER` is set. The first password
is `DCV_ADMIN_PASSWORD`; when that is unset, it is `Change-me`. You must
change it on first login. Only its hash is stored, in `data/auth.json` on the
`data` volume.

The login lock is per client IP: 10 failed logins in a row from one IP lock
that IP for 15 minutes, while other IPs can still log in. Behind Nginx Proxy
Manager the IP is the forwarded client address. The lock is kept in memory, so
a restart clears it. Changing the password logs out every other
session.

Don't expose the app beyond `127.0.0.1`, or on any network, until the first
password has been changed.

Development setup and checks are in [AGENTS.md](AGENTS.md).
