"""DigiCert domain validation checker."""

import hmac
import json
import math
import os
import secrets
import tempfile
import threading
import time
import traceback
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo, available_timezones

from flask import Flask, abort, flash, redirect, render_template, request, session, url_for
from flask.sessions import SecureCookieSessionInterface
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

from dcv_checker import certcentral

RECENT_ENTRIES = 20
DEFAULT_LOG_MAX_BYTES = 5242880
DEFAULT_LOG_BACKUPS = 3
LOG_READ_BLOCK = 65536
DEFAULT_INTERVAL_HOURS = 48
INTERVAL_ERROR = "Check interval must be a whole number of hours from 1 to 8760"
DEFAULT_EXPIRATION_DAYS = 4
EXPIRATION_DAYS_ERROR = "Expiration days must be a whole number from 1 to 15"
TIME_ZONES = sorted(available_timezones())
TIME_ZONE_ERROR = "Unknown time zone"
MIN_PASSWORD_LENGTH = 12
DEFAULT_PASSWORD = "Change-me"
LOGIN_MAX_FAILURES = 10
LOGIN_LOCK_MINUTES = 15
LOGIN_MAX_TRACKED_IPS = 1024
OPEN_ENDPOINTS = ("health", "login", "static")
SCHEDULER_WAKE_SECONDS = 60
RESUBMIT_LIMIT = 10
SETTINGS_ERROR = (
    "The settings file cannot be read; checks are paused until settings are saved again"
)


def positive_int(value, default: int) -> int:
    """value as a positive integer, or default when it is missing or not one."""
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return number if number > 0 else default


class HttpsSessionInterface(SecureCookieSessionInterface):
    """Marks the session cookie Secure exactly when the request is HTTPS."""

    def get_cookie_secure(self, app: Flask) -> bool:
        return request.is_secure


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.update(
        DIGICERT_API_KEY=os.environ.get("DIGICERT_API_KEY") or None,
        DIGICERT_API_URL=os.environ.get("DIGICERT_API_URL") or certcentral.DEFAULT_API_URL,
        DCV_LOG_FILE=os.environ.get("DCV_LOG_FILE") or "logs/api.log",
        DCV_LOG_MAX_BYTES=os.environ.get("DCV_LOG_MAX_BYTES"),
        DCV_LOG_BACKUPS=os.environ.get("DCV_LOG_BACKUPS"),
        DCV_SETTINGS_FILE=os.environ.get("DCV_SETTINGS_FILE") or "data/settings.json",
        DCV_ADMIN_USER=os.environ.get("DCV_ADMIN_USER") or "admin",
        DCV_ADMIN_PASSWORD=os.environ.get("DCV_ADMIN_PASSWORD") or None,
        DCV_AUTH_FILE=os.environ.get("DCV_AUTH_FILE") or "data/auth.json",
        DCV_ATTEMPTS_FILE=os.environ.get("DCV_ATTEMPTS_FILE") or "data/resubmit_attempts.json",
        DCV_SCHEDULER=True,
        DCV_TRUST_PROXY=os.environ.get("DCV_TRUST_PROXY", "").strip().lower() in ("1", "true"),
        SECRET_KEY=secrets.token_hex(),
        CSRF_TOKEN=secrets.token_urlsafe(),
        SESSION_COOKIE_SAMESITE="Lax",
    )
    if test_config:
        app.config.update(test_config)
    if app.config["DCV_TRUST_PROXY"]:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
    app.session_interface = HttpsSessionInterface()
    for name, default in (
        ("DCV_LOG_MAX_BYTES", DEFAULT_LOG_MAX_BYTES),
        ("DCV_LOG_BACKUPS", DEFAULT_LOG_BACKUPS),
    ):
        app.config[name] = positive_int(app.config[name], default)
    log_file = Path(app.config["DCV_LOG_FILE"])
    log_file.parent.mkdir(parents=True, exist_ok=True)
    settings_file = Path(app.config["DCV_SETTINGS_FILE"])
    settings_file.parent.mkdir(parents=True, exist_ok=True)
    auth_file = Path(app.config["DCV_AUTH_FILE"])
    auth_file.parent.mkdir(parents=True, exist_ok=True)
    attempts_file = Path(app.config["DCV_ATTEMPTS_FILE"])
    attempts_file.parent.mkdir(parents=True, exist_ok=True)

    def write_private(path: Path, text: str) -> None:
        """Replace path atomically with a 0600 file, so a failed write keeps the old one."""
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(text)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        except BaseException:
            with suppress(OSError):
                os.unlink(tmp)
            raise
        try:
            os.chmod(path, 0o600)  # on Windows this only sets the read-only flag
        except OSError:
            pass

    def load_auth() -> dict:
        return json.loads(auth_file.read_text(encoding="utf-8"))

    def save_auth(password: str, must_change: bool) -> None:
        data = {
            "hash": generate_password_hash(password),
            "must_change": must_change,
            "session_version": secrets.token_hex(16),  # a new one ends every older session
        }
        write_private(auth_file, json.dumps(data))

    if not auth_file.exists():
        initial = app.config["DCV_ADMIN_PASSWORD"]
        if not initial:
            initial = DEFAULT_PASSWORD
            user = app.config["DCV_ADMIN_USER"]
            print(
                f"WARNING: {user} is using the default password; change it right away",
                flush=True,
            )
        save_auth(initial, must_change=True)

    # One lock for writes and reads, so no thread splits an entry or holds the file during a rename.
    log_lock = threading.Lock()
    log_max_bytes = app.config["DCV_LOG_MAX_BYTES"]
    log_backups = app.config["DCV_LOG_BACKUPS"]

    def log_backup(n: int) -> Path:
        return log_file.with_name(f"{log_file.name}.{n}")

    def write_log(**fields) -> None:
        entry = {"time": datetime.now(UTC).isoformat(timespec="seconds"), **fields}
        line = (json.dumps(entry) + "\n").encode("utf-8")
        with log_lock:
            try:
                size = log_file.stat().st_size
            except FileNotFoundError:
                size = 0
            if size and size + len(line) > log_max_bytes:
                log_backup(log_backups).unlink(missing_ok=True)
                for n in range(log_backups - 1, 0, -1):
                    if log_backup(n).exists():
                        os.replace(log_backup(n), log_backup(n + 1))
                os.replace(log_file, log_backup(1))
            with log_file.open("ab") as f:
                f.write(line)

    def tail_entries(path: Path) -> list[dict]:
        """The last RECENT_ENTRIES entries of path, newest first, read from the end."""
        try:
            f = path.open("rb")
        except FileNotFoundError:
            return []
        with f:
            pos = f.seek(0, os.SEEK_END)
            data = b""
            while pos > 0 and data.count(b"\n") <= RECENT_ENTRIES:
                step = min(LOG_READ_BLOCK, pos)
                pos -= step
                f.seek(pos)
                data = f.read(step) + data
        lines = data.decode("utf-8", errors="replace").splitlines()
        if pos > 0:
            lines = lines[1:]  # the first line may have started before the read
        entries = []
        for line in lines[-RECENT_ENTRIES:]:
            try:
                entries.append(json.loads(line))
            except ValueError:
                continue  # skip a partly written line instead of breaking the page
        return entries[::-1]

    def recent_entries() -> list[dict]:
        with log_lock:
            entries = tail_entries(log_file)
            if len(entries) < RECENT_ENTRIES:
                entries += tail_entries(log_backup(1))[: RECENT_ENTRIES - len(entries)]
        return entries

    last_good: dict | None = None

    def read_settings() -> dict | None:
        """Saved settings; the last good ones if the file is unreadable, None if there are none."""
        nonlocal last_good
        # Read on every request so several gunicorn workers see the same settings.
        try:
            settings = json.loads(settings_file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as error:
            problem = type(error).__name__  # never the message: it could quote the file
        else:
            if isinstance(settings, dict):
                last_good = settings
                return settings
            problem = "not a JSON object"
        print(f"WARNING: could not read the settings file {settings_file}: {problem}", flush=True)
        return last_good

    def write_settings(settings: dict) -> None:
        nonlocal last_good
        write_private(settings_file, json.dumps(settings))
        last_good = settings

    def read_attempts() -> dict[str, int]:
        """Resubmit attempts per domain name; empty if the file is missing or unreadable."""
        try:
            data = json.loads(attempts_file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as error:
            problem = type(error).__name__  # never the message: it could quote the file
            print(
                f"WARNING: could not read the attempts file {attempts_file}: {problem}", flush=True
            )
            return {}
        if not isinstance(data, dict):
            return {}
        return {k: v for k, v in data.items() if isinstance(k, str) and type(v) is int}

    def write_attempts(attempts: dict[str, int]) -> None:
        write_private(attempts_file, json.dumps(attempts))

    def keep_listed(attempts: dict[str, int], domains: list[dict]) -> dict[str, int]:
        """Drop the counts of domains no longer expired or expiring."""
        names = {domain["name"] for domain in domains}
        return {name: count for name, count in attempts.items() if name in names}

    def api_key(settings: dict) -> str | None:
        return settings.get("api_key") or app.config["DIGICERT_API_KEY"]

    def time_zone(settings: dict) -> str:
        zone = settings.get("time_zone")
        return zone if isinstance(zone, str) and zone in TIME_ZONES else "UTC"

    def excluded_domains(settings: dict) -> list[str]:
        names = settings.get("excluded_domains")
        return [n for n in names if isinstance(n, str)] if isinstance(names, list) else []

    def expiration_days(settings: dict) -> int:
        days = settings.get("expiration_days")
        return days if type(days) is int and 1 <= days <= 15 else DEFAULT_EXPIRATION_DAYS

    def found_fields(found: list[dict], days: int) -> dict:
        """Log fields for the domains a check found, split into expired and expiring."""
        expired = [domain["name"] for domain in found if domain["expired"]]
        expiring = [domain["name"] for domain in found if not domain["expired"]]
        return {
            "expired": len(expired),
            "expired_domains": expired,
            "expiring": len(expiring),
            "expiring_domains": expiring,
            "expiration_days": days,
        }

    @app.template_filter("local_time")
    def local_time(value, zone: str) -> str:
        try:
            moment = datetime.fromisoformat(value)
        except (TypeError, ValueError):
            return value or ""  # show a broken log time as is instead of breaking the page
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=UTC)
        return moment.astimezone(ZoneInfo(zone)).strftime("%Y-%m-%d %H:%M:%S")

    def check_csrf() -> None:
        token = request.form.get("csrf_token", "").encode()
        if not hmac.compare_digest(token, app.config["CSRF_TOKEN"].encode()):
            abort(403)

    def last_check(entries: list[dict]) -> dict | None:
        return next(
            (
                entry
                for entry in entries
                if entry.get("operation") == "list_domains" and entry.get("outcome") == "ok"
            ),
            None,
        )

    @app.before_request
    def require_login():
        if request.endpoint in OPEN_ENDPOINTS:
            return None
        if not session.get("logged_in"):
            return redirect(url_for("login"))
        auth = load_auth()
        if session.get("session_version") != auth.get("session_version"):
            session.clear()
            return redirect(url_for("login"))
        if auth["must_change"] and request.endpoint not in ("password", "logout"):
            return redirect(url_for("password"))
        return None

    @app.get("/health")
    def health():
        return {"status": "ok"}

    # In memory: one gunicorn worker shares it, and a restart ends every session anyway.
    login_lock = threading.Lock()
    # client address -> (failures, locked_until), least recently updated first
    login_failures: dict[str | None, tuple[int, float]] = {}

    def drop_ended_locks(now: float) -> None:
        for ip in [ip for ip, (_, until) in login_failures.items() if 0 < until <= now]:
            del login_failures[ip]

    def lock_message(ip: str | None) -> str | None:
        """The lock message while this address is locked, else None."""
        with login_lock:
            now = time.monotonic()
            drop_ended_locks(now)
            left = login_failures.get(ip, (0, now))[1] - now
        if left <= 0:
            return None
        minutes = max(1, math.ceil(left / 60))
        unit = "minute" if minutes == 1 else "minutes"
        return f"Too many failed attempts. Try again in {minutes} {unit}."

    def record_login(ip: str | None, ok: bool) -> None:
        with login_lock:
            now = time.monotonic()
            drop_ended_locks(now)
            failures, until = login_failures.pop(ip, (0, 0.0))
            if ok:
                return
            while len(login_failures) >= LOGIN_MAX_TRACKED_IPS:
                # Evict the oldest unlocked entry, or the oldest locked one if all are locked.
                unlocked = (key for key, (_, end) in login_failures.items() if end <= now)
                del login_failures[next(unlocked, next(iter(login_failures)))]
            failures += 1
            if failures >= LOGIN_MAX_FAILURES:
                failures, until = 0, now + LOGIN_LOCK_MINUTES * 60
            login_failures[ip] = (failures, until)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        ip = request.remote_addr
        locked = lock_message(ip)
        error, status = locked, 200
        if request.method == "POST":
            check_csrf()
            if not locked:  # while locked the password is never checked
                username = request.form.get("username", "").encode()
                user_ok = hmac.compare_digest(username, app.config["DCV_ADMIN_USER"].encode())
                auth = load_auth()
                password_ok = check_password_hash(auth["hash"], request.form.get("password", ""))
                record_login(ip, user_ok and password_ok)
                if user_ok and password_ok:
                    session.clear()
                    session["logged_in"] = True
                    session["session_version"] = auth.get("session_version")
                    return redirect(url_for("index"), 303)
                locked = lock_message(ip)  # this failure may have started the lock
                error = locked or "Invalid username or password"
            status = 429 if locked else 401
        return render_template(
            "login.html", csrf_token=app.config["CSRF_TOKEN"], error=error
        ), status

    @app.route("/password", methods=["GET", "POST"])
    def password():
        error = None
        if request.method == "POST":
            check_csrf()
            current = request.form.get("current_password", "")
            new = request.form.get("new_password", "")
            if not check_password_hash(load_auth()["hash"], current):
                error = "Current password is wrong"
            elif new != request.form.get("confirm_password", ""):
                error = "New passwords do not match"
            elif len(new) < MIN_PASSWORD_LENGTH:
                error = f"New password must be at least {MIN_PASSWORD_LENGTH} characters"
            elif new == current:
                error = "New password must differ from the current one"
            else:
                save_auth(new, must_change=False)
                session["session_version"] = load_auth()["session_version"]
                flash("Password changed")
                return redirect(url_for("index"), 303)
        return render_template(
            "password.html", csrf_token=app.config["CSRF_TOKEN"], error=error
        ), 400 if error else 200

    @app.post("/logout")
    def logout():
        check_csrf()
        session.clear()
        return redirect(url_for("login"), 303)

    @app.get("/")
    def index():
        entries = recent_entries()
        settings = read_settings()
        settings_error = settings is None
        settings = settings or {}
        newest = next((e for e in entries if e.get("operation") == "list_domains"), None)
        return render_template(
            "index.html",
            settings_error=settings_error,
            api_url=app.config["DIGICERT_API_URL"],
            key_set=bool(api_key(settings)),
            zone=time_zone(settings),
            expiration_days=expiration_days(settings),
            csrf_token=app.config["CSRF_TOKEN"],
            entries=entries,
            last_check=last_check(entries),
            limit_count=sum(count >= RESUBMIT_LIMIT for count in read_attempts().values()),
            last_check_failed=bool(newest) and newest.get("outcome") == "error",
            running=started,
            checking=check_lock.locked(),
        )

    @app.post("/check")
    def check():
        check_csrf()
        start(datetime.now(UTC))
        if not check_lock.acquire(blocking=False):
            flash("A check is already running")
            return redirect(url_for("index"), 303)
        try:
            settings = read_settings()
            threading.Thread(
                target=manual_check, args=(settings,), name="dcv-check", daemon=True
            ).start()
        except BaseException:
            check_lock.release()
            raise
        flash("Check started")
        return redirect(url_for("index"), 303)

    def manual_check(settings: dict | None) -> None:
        """Run a "Start now" check off the request; the request took check_lock for it."""
        try:
            run_check(settings)
        except Exception as error:  # noqa: BLE001 - the lock must still be released
            log_unexpected(error)
        finally:
            check_lock.release()

    @app.post("/stop", endpoint="stop")
    def stop_checks():
        check_csrf()
        stop()
        flash("Automatic checks stopped")
        return redirect(url_for("index"), 303)

    def run_check(settings: dict | None) -> str:
        """One check shared by "Start now" and the scheduler; the caller holds check_lock."""
        log = {"operation": "list_domains"}
        if settings is None:
            write_log(**log, status=None, outcome="error", error=SETTINGS_ERROR)
            return SETTINGS_ERROR
        key = api_key(settings)
        if not key:
            message = "API key is not set"
            write_log(**log, status=None, outcome="error", error=message)
            return message
        days = expiration_days(settings)
        # Pass exclusions only when some are saved, so a check without them calls as before.
        excluded = (set(names),) if (names := excluded_domains(settings)) else ()
        try:
            checked, found, status = certcentral.check_domains(
                app.config["DIGICERT_API_URL"], key, days, *excluded
            )
        except certcentral.CheckError as error:
            write_log(**log, status=error.status, outcome="error", error=str(error))
            return str(error)
        attempts = keep_listed(read_attempts(), found)
        skipped = [d["name"] for d in found if attempts.get(d["name"], 0) >= RESUBMIT_LIMIT]
        fields = found_fields(found, days)
        message = (
            f"Checked {checked} domains, {fields['expired']} expired, "
            f"{fields['expiring']} expiring within {days} day{'s' if days != 1 else ''}"
        )
        write_log(
            **log, status=status, outcome="ok", checked=checked, **fields, skipped_domains=skipped
        )
        if found:
            message = resubmit_and_recheck(key, message, found, days, excluded, attempts, skipped)
        else:
            write_attempts(attempts)
        return message

    def resubmit_and_recheck(
        key: str,
        message: str,
        found: list[dict],
        days: int,
        excluded: tuple[set[str], ...],
        attempts: dict[str, int],
        skipped: list[str],
    ) -> str:
        url = app.config["DIGICERT_API_URL"]
        resubmitted = failed = 0
        for domain in found:
            log = {
                "operation": "submit_validation",
                "domain": domain["name"],
                "domain_id": domain["id"],
            }
            if domain["name"] in skipped:
                reason = f"Resubmit limit of {RESUBMIT_LIMIT} reached"
                write_log(**log, status=None, outcome="skipped", reason=reason)
                continue
            attempts[domain["name"]] = attempts.get(domain["name"], 0) + 1
            try:
                status = certcentral.submit_validation(url, key, domain["id"], domain["types"])
            except certcentral.CheckError as error:
                failed += 1
                write_log(**log, status=error.status, outcome="error", error=str(error))
            else:
                resubmitted += 1
                write_log(**log, status=status, outcome="ok")
        write_attempts(attempts)
        message += (
            f", {resubmitted} resubmitted, {failed} failed to resubmit"
            f", {len(skipped)} skipped at the resubmit limit"
        )
        try:
            checked, still, status = certcentral.check_domains(url, key, days, *excluded)
        except certcentral.CheckError as error:
            write_log(
                operation="list_domains", status=error.status, outcome="error", error=str(error)
            )
            return f"{message}; recheck failed: {error}"
        write_attempts(keep_listed(attempts, still))
        fields = found_fields(still, days)
        write_log(
            operation="list_domains",
            status=status,
            outcome="ok",
            checked=checked,
            **fields,
            resubmitted=resubmitted,
            resubmit_failed=failed,
            resubmit_skipped=len(skipped),
            skipped_domains=skipped,
        )
        return (
            f"{message}, {fields['expired']} still expired, "
            f"{fields['expiring']} still expiring within {days} day{'s' if days != 1 else ''}"
        )

    def check_interval_hours(settings: dict) -> int:
        """The saved interval in hours; settings saved before hours were in days."""
        hours = settings.get("check_interval_hours")
        if type(hours) is int and 1 <= hours <= 8760:
            return hours
        days = settings.get("check_interval_days")
        if type(days) is int and 1 <= days <= 365:
            return days * 24
        return DEFAULT_INTERVAL_HOURS

    def render_settings(settings: dict, error: str | None = None, status: int = 200):
        page = render_template(
            "settings.html",
            key_set=bool(api_key(settings)),
            interval=check_interval_hours(settings),
            zones=TIME_ZONES,
            zone=time_zone(settings),
            excluded=excluded_domains(settings),
            expiration_days=expiration_days(settings),
            csrf_token=app.config["CSRF_TOKEN"],
            error=error,
        )
        return page, status

    @app.get("/settings")
    def settings():
        return render_settings(read_settings() or {})

    @app.post("/settings")
    def save_settings():
        check_csrf()
        current = read_settings() or {}
        try:
            interval = int(request.form.get("check_interval_hours", ""))
        except ValueError:
            interval = None
        if interval is None or not 1 <= interval <= 8760:
            return render_settings(current, INTERVAL_ERROR, 400)
        zone = request.form.get("time_zone")
        if zone is not None and zone not in TIME_ZONES:
            return render_settings(current, TIME_ZONE_ERROR, 400)
        days = request.form.get("expiration_days")
        if days is not None:
            try:
                days = int(days)
            except ValueError:
                return render_settings(current, EXPIRATION_DAYS_ERROR, 400)
            if not 1 <= days <= 15:
                return render_settings(current, EXPIRATION_DAYS_ERROR, 400)
        new = {**current, "check_interval_hours": interval}
        new.pop("check_interval_days", None)
        if zone is not None:
            new["time_zone"] = zone
        names = request.form.get("excluded_domains")
        if names is not None:
            lines = (line.strip().lower() for line in names.splitlines())
            new["excluded_domains"] = list(dict.fromkeys(line for line in lines if line))
        if days is not None:
            new["expiration_days"] = days
        if key := request.form.get("api_key", "").strip():
            new["api_key"] = key
        write_settings(new)
        flash("Settings saved")
        return redirect(url_for("settings"), 303)

    check_lock = threading.Lock()
    state_file = settings_file.with_name("scheduler.json")
    state_lock = threading.Lock()
    # Stop and the scheduler's save of the "on" state; never held during a check.
    switch_lock = threading.Lock()
    key_missing_logged = False
    settings_error_logged = False

    def load_state() -> tuple[bool, datetime | None]:
        """Saved on/off state and last automatic check; anything unreadable means off."""
        try:
            state = json.loads(state_file.read_text(encoding="utf-8"))
            saved = datetime.fromisoformat(state["last_auto"])
        except (OSError, ValueError, TypeError, KeyError):
            return False, None
        if state.get("started") is not True or saved.tzinfo is None:
            return False, None
        return True, saved

    def save_state(on: bool, last: datetime | None) -> None:
        # Replace atomically; a failed save only costs the state after a restart.
        data = {"started": on, "last_auto": last.isoformat() if last else None}
        try:
            with state_lock:
                tmp = state_file.with_name(state_file.name + ".tmp")
                tmp.write_text(json.dumps(data), encoding="utf-8")
                tmp.replace(state_file)
        except OSError:
            print("WARNING: could not save the scheduler state", flush=True)

    started, last_auto = load_state()

    def start(now: datetime) -> None:
        """Turn on automatic checks, timed from the first press only."""
        nonlocal started, last_auto
        if not started:
            # Set the schedule first: the scheduler thread reads started without the lock.
            last_auto = now
            started = True
            save_state(True, now)

    def stop() -> None:
        """Turn off automatic checks; a check already running finishes."""
        nonlocal started
        with switch_lock:
            started = False
            save_state(False, last_auto)

    def scheduler_step(now: datetime) -> None:
        """One wake-up of the scheduler: run an automatic check when it is due."""
        nonlocal last_auto, key_missing_logged, settings_error_logged
        try:
            if not started:
                return
            settings = read_settings()
            if settings is None:
                # Stay due so the check runs at the first wake-up after settings are saved.
                if not settings_error_logged:
                    run_check(None)
                    settings_error_logged = True
                return
            settings_error_logged = False
            if last_auto and now - last_auto < timedelta(hours=check_interval_hours(settings)):
                return
            key = api_key(settings)
            if not key:
                # Stay due so the check runs at the first wake-up after a key is saved.
                if not key_missing_logged:
                    run_check(settings)
                    key_missing_logged = True
                return
            with switch_lock:
                # Stop may have run since the check at the top; it must win.
                if not started:
                    return
                last_auto = now
                save_state(True, now)
            key_missing_logged = False
            with check_lock:
                run_check(settings)
        except Exception as error:  # noqa: BLE001 - nothing may stop the scheduler loop
            log_unexpected(error)

    def log_unexpected(error: Exception) -> None:
        try:
            # Log only the type: an unexpected message could carry account data.
            message = f"Unexpected error: {type(error).__name__}"
            write_log(operation="list_domains", status=None, outcome="error", error=message)
        except Exception:  # noqa: BLE001
            traceback.print_exc()

    def scheduler_loop() -> None:
        wake = threading.Event()
        while True:
            scheduler_step(datetime.now(UTC))
            wake.wait(SCHEDULER_WAKE_SECONDS)

    app.extensions["dcv_check_lock"] = check_lock
    app.extensions["dcv_login_failures"] = login_failures
    app.extensions["dcv_write_log"] = write_log
    app.extensions["dcv_scheduler"] = scheduler_step
    app.extensions["dcv_start"] = start
    app.extensions["dcv_stop"] = stop
    if app.config["DCV_SCHEDULER"]:
        threading.Thread(target=scheduler_loop, name="dcv-scheduler", daemon=True).start()
    return app
