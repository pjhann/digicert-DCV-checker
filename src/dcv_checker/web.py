"""DigiCert domain validation checker."""

import hmac
import json
import os
import secrets
from datetime import UTC, datetime
from pathlib import Path

from flask import Flask, abort, flash, redirect, render_template, request, url_for

from dcv_checker import certcentral

RECENT_ENTRIES = 20


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.update(
        DIGICERT_API_KEY=os.environ.get("DIGICERT_API_KEY") or None,
        DIGICERT_API_URL=os.environ.get("DIGICERT_API_URL") or certcentral.DEFAULT_API_URL,
        DCV_LOG_FILE=os.environ.get("DCV_LOG_FILE") or "logs/api.log",
        SECRET_KEY=secrets.token_hex(),
        CSRF_TOKEN=secrets.token_urlsafe(),
    )
    if test_config:
        app.config.update(test_config)
    log_file = Path(app.config["DCV_LOG_FILE"])
    log_file.parent.mkdir(parents=True, exist_ok=True)

    def write_log(**fields) -> None:
        entry = {"time": datetime.now(UTC).isoformat(timespec="seconds"), **fields}
        with log_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")

    def recent_entries() -> list[dict]:
        if not log_file.exists():
            return []
        entries = []
        for line in log_file.read_text(encoding="utf-8").splitlines()[-RECENT_ENTRIES:]:
            try:
                entries.append(json.loads(line))
            except ValueError:
                continue  # skip a partly written line instead of breaking the page
        return entries[::-1]

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/")
    def index():
        return render_template(
            "index.html",
            api_url=app.config["DIGICERT_API_URL"],
            key_set=bool(app.config["DIGICERT_API_KEY"]),
            csrf_token=app.config["CSRF_TOKEN"],
            entries=recent_entries(),
        )

    @app.post("/check")
    def check():
        token = request.form.get("csrf_token", "").encode()
        if not hmac.compare_digest(token, app.config["CSRF_TOKEN"].encode()):
            abort(403)
        log = {"operation": "list_domains"}
        if not app.config["DIGICERT_API_KEY"]:
            message = "API key is not set"
            write_log(**log, status=None, outcome="error", error=message)
        else:
            try:
                checked, expired, status = certcentral.check_domains(
                    app.config["DIGICERT_API_URL"], app.config["DIGICERT_API_KEY"]
                )
            except certcentral.CheckError as error:
                message = str(error)
                write_log(**log, status=error.status, outcome="error", error=message)
            else:
                message = f"Checked {checked} domains, {expired} expired"
                write_log(**log, status=status, outcome="ok", checked=checked, expired=expired)
        flash(message)
        return redirect(url_for("index"), 303)

    return app
