import io
import json
import re
import threading
from datetime import UTC, datetime, timedelta
from http.client import IncompleteRead
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlparse

import pytest
from flask import request

from dcv_checker import certcentral
from dcv_checker.web import create_app

KEY = "test-secret-key-value"
INITIAL = "initial-password-value"
NEW = "new-password-value"


class FakeResponse(io.BytesIO):
    status = 200


class Calls(list):
    handler = None


@pytest.fixture
def log_file(tmp_path):
    return tmp_path / "logs" / "api.log"


@pytest.fixture
def settings_file(log_file):
    return log_file.parent.parent / "data" / "settings.json"


@pytest.fixture
def calls(monkeypatch):
    """Records urlopen requests; set calls.handler to control the response."""
    recorded = Calls()

    def fake_urlopen(request, timeout):
        recorded.append(request)
        return recorded.handler(request)

    recorded.handler = lambda request: pytest.fail("unexpected API call")
    monkeypatch.setattr(certcentral, "urlopen", fake_urlopen)
    return recorded


def config(log_file, **extra):
    # Keep the settings and auth files under tmp_path so no test writes data/ or logs/ in the repo.
    settings_file = log_file.parent.parent / "data" / "settings.json"
    return {
        "DCV_LOG_FILE": str(log_file),
        "DCV_SETTINGS_FILE": str(settings_file),
        "DCV_AUTH_FILE": str(log_file.with_name("auth.json")),
        "DCV_ATTEMPTS_FILE": str(settings_file.with_name("resubmit_attempts.json")),
        "DCV_ADMIN_PASSWORD": INITIAL,
        "DCV_SCHEDULER": False,
        **extra,
    }


def login(app, client, username="admin", password=INITIAL, **kwargs):
    return client.post(
        "/login",
        data={"csrf_token": app.config["CSRF_TOKEN"], "username": username, "password": password},
        **kwargs,
    )


def change_password(app, client, current=INITIAL, new=NEW, confirm=None):
    return client.post(
        "/password",
        data={
            "csrf_token": app.config["CSRF_TOKEN"],
            "current_password": current,
            "new_password": new,
            "confirm_password": new if confirm is None else confirm,
        },
    )


def new_client(log_file, **extra):
    """Logged-out client with a fresh auth file and the known initial password."""
    app = create_app(config(log_file, **extra))
    return app, app.test_client()


def make_client(log_file, key=KEY, **extra):
    """Logged-in client that has already changed the initial password."""
    app, client = new_client(log_file, DIGICERT_API_KEY=key, **extra)
    login(app, client)
    change_password(app, client)
    return app, client


def post_check(app, client, wait=True):
    """Press Start now; by default wait until the background check releases the lock."""
    response = client.post("/check", data={"csrf_token": app.config["CSRF_TOKEN"]})
    if wait:
        with app.extensions["dcv_check_lock"]:
            pass
    return response


def log_entries(log_file):
    return [json.loads(line) for line in log_file.read_text().splitlines()]


def domain(ov_status="valid", ev_status="valid", name="example.com"):
    return {
        "id": 1,
        "name": name,
        "dcv_expiration": {"ov_status": ov_status, "ev_status": ev_status},
    }


def test_health(log_file):
    response = create_app(config(log_file)).test_client().get("/health")

    assert response.status_code == 200
    assert response.get_json() == {"status": "ok"}


def test_page_renders_without_api_call(log_file, calls):
    _, client = make_client(log_file)

    html = client.get("/").get_data(as_text=True)

    assert calls == []
    assert certcentral.DEFAULT_API_URL in html
    assert "API key: set" in html
    assert KEY not in html
    assert "Start now" in html
    assert "Check now" not in html
    assert "No API calls yet" in html
    assert 'aria-current="page"' in html
    assert '<a href="/" aria-current="page">Dashboard</a>' in html
    assert '<a href="/settings">Settings</a>' in html
    assert "Last check" in html
    assert "No completed check yet" in html


def test_page_has_check_running_indicator(log_file, calls):
    _, client = make_client(log_file)

    html = client.get("/").get_data(as_text=True)

    assert '<p id="check-status" role="status"></p>' in html
    assert "Check running..." in html


def test_page_shows_key_not_set(log_file, calls):
    _, client = make_client(log_file, key=None)

    assert "API key: not set" in client.get("/").get_data(as_text=True)


def test_check_get_not_allowed(log_file):
    _, client = make_client(log_file)

    assert client.get("/check").status_code == 405


@pytest.mark.parametrize("data", [{}, {"csrf_token": "wrong"}, {"csrf_token": "ä"}])
def test_check_rejects_bad_csrf_token(log_file, calls, data):
    _, client = make_client(log_file)

    assert client.post("/check", data=data).status_code == 403
    assert calls == []
    assert not log_file.exists()


def test_check_paginates_and_counts_expired(log_file, calls):
    pages = {
        0: {"domains": [domain(), domain(ov_status="expired")], "page": {"total": 3}},
        2: {"domains": [domain(ev_status="expired")], "page": {"total": 3}},
    }

    def handler(request):
        assert request.get_header("X-dc-devkey") == KEY
        if request.get_method() == "POST":
            return FakeResponse(b"")
        offset = int(parse_qs(urlparse(request.full_url).query)["offset"][0])
        return FakeResponse(json.dumps(pages[offset]).encode())

    calls.handler = handler
    app, client = make_client(log_file)

    response = post_check(app, client)

    assert response.status_code == 303
    assert [c.get_method() for c in calls] == ["GET", "GET", "POST", "POST", "GET", "GET"]
    entry = log_entries(log_file)[0]
    assert entry["operation"] == "list_domains"
    assert entry["status"] == 200
    assert entry["outcome"] == "ok"
    assert (entry["checked"], entry["expired"]) == (3, 2)
    assert entry["expired_domains"] == ["example.com", "example.com"]
    html = client.get("/").get_data(as_text=True)
    assert "3 checked, 2 expired" in html
    assert "No API calls yet" not in html
    assert KEY not in log_file.read_text()


def test_check_missing_key_logs_error_without_call(log_file, calls):
    app, client = make_client(log_file, key=None)

    assert post_check(app, client).status_code == 303
    assert calls == []
    [entry] = log_entries(log_file)
    assert entry["outcome"] == "error"
    assert entry["status"] is None
    assert "API key is not set" in client.get("/").get_data(as_text=True)


def raise_unauthorized(request):
    raise HTTPError(request.full_url, 401, "Unauthorized", {}, io.BytesIO(KEY.encode()))


def raise_server_error(request):
    raise HTTPError(request.full_url, 500, "Server Error", {}, io.BytesIO(b"oops"))


def raise_timeout(request):
    raise TimeoutError(KEY)


def raise_url_error(request):
    raise URLError(KEY)


def bad_json(request):
    return FakeResponse(b"not json")


def wrong_shape(request):
    return FakeResponse(b'{"domains": "nope"}')


def truncated(request):
    raise IncompleteRead(b"")


@pytest.mark.parametrize(
    ("handler", "status", "message"),
    [
        (raise_unauthorized, 401, "CertCentral rejected the API key"),
        (raise_server_error, 500, "CertCentral returned an HTTP error"),
        (raise_timeout, None, "Could not reach CertCentral"),
        (raise_url_error, None, "Could not reach CertCentral"),
        (bad_json, 200, "CertCentral returned an unexpected response"),
        (wrong_shape, 200, "CertCentral returned an unexpected response"),
        (truncated, None, "CertCentral returned an unexpected response"),
    ],
)
def test_check_errors_are_logged(log_file, calls, handler, status, message):
    calls.handler = handler
    app, client = make_client(log_file)

    assert post_check(app, client).status_code == 303
    [entry] = log_entries(log_file)
    assert entry == {
        "time": entry["time"],
        "operation": "list_domains",
        "status": status,
        "outcome": "error",
        "error": message,
    }
    html = client.get("/").get_data(as_text=True)
    assert message in html
    assert KEY not in html
    assert KEY not in log_file.read_text()


@pytest.mark.parametrize(
    ("url", "key"),
    [
        ("www.example.invalid/services/v2", KEY),
        ("http://127.0.0.1:abc", KEY),
        ("http://127.0.0.1:9", KEY + "\r"),
        ("http://127.0.0.1:9", KEY + "€"),
    ],
)
def test_check_invalid_url_or_key_is_logged(log_file, url, key):
    # Real urlopen: these fail in URL or header validation, before any connection.
    app, client = make_client(log_file, key=key, DIGICERT_API_URL=url)

    assert post_check(app, client).status_code == 303
    [entry] = log_entries(log_file)
    assert (entry["status"], entry["outcome"]) == (None, "error")
    assert entry["error"] == "API URL or API key is not valid"
    assert KEY not in client.get("/").get_data(as_text=True)
    assert KEY not in log_file.read_text()


def test_check_logs_and_lists_only_expired_names(log_file, calls):
    domains = [
        domain(ov_status="expired", name="a.example"),
        domain(name="b.example"),
        domain(ev_status="expired", name="c.example"),
    ]
    page = {"domains": domains, "page": {"total": 3}}
    calls.handler = lambda request: FakeResponse(
        b"" if request.get_method() == "POST" else json.dumps(page).encode()
    )
    app, client = make_client(log_file)

    post_check(app, client)

    entry = log_entries(log_file)[0]
    assert entry["expired"] == 2
    assert entry["expired_domains"] == ["a.example", "c.example"]
    assert "b.example" not in log_file.read_text()
    html = client.get("/").get_data(as_text=True)
    assert ": 3 checked, 2 expired, 0 expiring within 4 days</p>" in html
    assert "<li>a.example</li>" in html
    assert "<li>c.example</li>" in html
    assert "b.example" not in html


def test_check_without_expired_shows_none(log_file, calls):
    page = {"domains": [domain()], "page": {"total": 1}}
    calls.handler = lambda request: FakeResponse(json.dumps(page).encode())
    app, client = make_client(log_file)

    post_check(app, client)

    assert log_entries(log_file)[0]["expired_domains"] == []
    assert "No expired or expiring domains" in client.get("/").get_data(as_text=True)


def test_last_check_renders_old_entry_without_names(log_file):
    log_file.parent.mkdir(parents=True)
    old = {"time": "2026-01-01T00:00:00+00:00", "operation": "list_domains", "status": 200}
    log_file.write_text(json.dumps({**old, "outcome": "ok", "checked": 5, "expired": 1}) + "\n")
    _, client = make_client(log_file)

    html = client.get("/").get_data(as_text=True)

    assert "2026-01-01 00:00:00 UTC: 5 checked, 1 expired" in html
    assert "No expired domains" not in html
    assert "No completed check yet" not in html


@pytest.mark.parametrize("with_entry", [False, True])
def test_recent_api_calls_has_refresh_button(log_file, with_entry):
    if with_entry:
        log_file.parent.mkdir(parents=True)
        entry = {"time": "2026-01-01T00:00:00+00:00", "operation": "list_domains", "status": 200}
        log_file.write_text(
            json.dumps({**entry, "outcome": "ok", "checked": 5, "expired": 1}) + "\n"
        )
    _, client = make_client(log_file)

    html = client.get("/").get_data(as_text=True)

    assert ("No API calls yet" in html) is not with_entry
    button = '<button type="button" id="refresh-log">Refresh</button>'
    assert html.index('id="recent-api-calls"') < html.index(button)
    assert 'history.replaceState(null, "", "/#recent-api-calls");' in html
    assert "location.reload();" in html


def test_expired_domain_without_name_is_unexpected(log_file, calls):
    expired = domain(ov_status="expired")
    del expired["name"]
    page = {"domains": [expired], "page": {"total": 1}}
    calls.handler = lambda request: FakeResponse(json.dumps(page).encode())
    app, client = make_client(log_file)

    post_check(app, client)

    [entry] = log_entries(log_file)
    assert entry["outcome"] == "error"
    assert entry["error"] == "CertCentral returned an unexpected response"


def api(pages, submit=None):
    """Handler: GETs return the next page from pages, POSTs call submit(request)."""
    pages = iter(pages)

    def handler(request):
        if request.get_method() == "POST":
            return submit(request) if submit else FakeResponse(b"")
        page = next(pages)
        return page(request) if callable(page) else FakeResponse(json.dumps(page).encode())

    return handler


def listing(*domains):
    return {"domains": list(domains), "page": {"total": len(domains)}}


def expired_pair():
    a = {**domain(ov_status="expired", name="a.example"), "id": 11}
    b = {**domain(ov_status="expired", ev_status="expired", name="b.example"), "id": 22}
    return a, b


def test_check_resubmits_expired_and_rechecks(log_file, calls):
    a, b = expired_pair()
    calls.handler = api([listing(a, domain(name="ok.example"), b), listing(domain(), b)])
    app, client = make_client(log_file)

    post_check(app, client)

    assert [c.get_method() for c in calls] == ["GET", "POST", "POST", "GET"]
    posts = calls[1:3]
    assert [c.full_url for c in posts] == [
        f"{certcentral.DEFAULT_API_URL}/domain/11/validation",
        f"{certcentral.DEFAULT_API_URL}/domain/22/validation",
    ]
    assert [json.loads(c.data) for c in posts] == [
        {"validations": [{"type": "ov"}], "dcv_method": "persistent-txt"},
        {"validations": [{"type": "ov"}, {"type": "ev"}], "dcv_method": "persistent-txt"},
    ]
    for c in posts:
        assert c.get_header("X-dc-devkey") == KEY
        assert c.get_header("Content-type") == "application/json"
    entries = log_entries(log_file)
    assert [(e["operation"], e["outcome"]) for e in entries] == [
        ("list_domains", "ok"),
        ("submit_validation", "ok"),
        ("submit_validation", "ok"),
        ("list_domains", "ok"),
    ]
    assert {k: entries[1][k] for k in ("domain", "domain_id", "status")} == {
        "domain": "a.example",
        "domain_id": 11,
        "status": 200,
    }
    assert entries[2]["domain_id"] == 22
    last = entries[3]
    assert (last["checked"], last["expired"], last["expired_domains"]) == (2, 1, ["b.example"])
    assert (last["resubmitted"], last["resubmit_failed"]) == (2, 0)
    html = client.get("/").get_data(as_text=True)
    assert "ok: resubmitted a.example" in html
    assert "ok: 2 checked, 1 expired, 0 expiring, 2 resubmitted, 0 failed" in html
    # Last check card shows the recheck
    assert ": 2 checked, 1 expired, 0 expiring within 4 days</p>" in html
    assert (
        "Expired domains and domains expiring within 4 days are resubmitted with persistent DCV,"
        " up to 10 times while they stay that way."
    ) in html
    assert KEY not in html
    assert KEY not in log_file.read_text()


def test_check_resubmit_failure_does_not_stop_others(log_file, calls):
    a, b = expired_pair()

    def submit(request):
        if "/11/" in request.full_url:
            raise_server_error(request)
        return FakeResponse(b"")

    calls.handler = api([listing(a, b), listing(a, b)], submit)
    app, client = make_client(log_file)

    post_check(app, client)

    assert [c.get_method() for c in calls] == ["GET", "POST", "POST", "GET"]
    entries = log_entries(log_file)
    assert entries[1] == {
        "time": entries[1]["time"],
        "operation": "submit_validation",
        "domain": "a.example",
        "domain_id": 11,
        "status": 500,
        "outcome": "error",
        "error": "CertCentral returned an HTTP error",
    }
    assert (entries[2]["domain"], entries[2]["outcome"]) == ("b.example", "ok")
    assert (entries[3]["resubmitted"], entries[3]["resubmit_failed"]) == (1, 1)
    html = client.get("/").get_data(as_text=True)
    assert "ok: 2 checked, 2 expired, 0 expiring, 1 resubmitted, 1 failed" in html
    assert "error: CertCentral returned an HTTP error (a.example)" in html
    assert KEY not in html
    assert KEY not in log_file.read_text()


def test_check_without_expired_does_not_resubmit(log_file, calls):
    calls.handler = api([listing(domain())])
    app, client = make_client(log_file)

    post_check(app, client)

    assert [c.get_method() for c in calls] == ["GET"]
    assert len(log_entries(log_file)) == 1
    html = client.get("/").get_data(as_text=True)
    assert ": 1 checked, 0 expired, 0 expiring within 4 days</p>" in html
    assert "failed to resubmit" not in html
    assert KEY not in log_file.read_text()


def test_check_recheck_failure_is_logged(log_file, calls):
    a, _ = expired_pair()
    calls.handler = api([listing(a), raise_unauthorized])
    app, client = make_client(log_file)

    post_check(app, client)

    entries = log_entries(log_file)
    assert [e["operation"] for e in entries] == [
        "list_domains",
        "submit_validation",
        "list_domains",
    ]
    assert entries[2] == {
        "time": entries[2]["time"],
        "operation": "list_domains",
        "status": 401,
        "outcome": "error",
        "error": "CertCentral rejected the API key",
    }
    html = client.get("/").get_data(as_text=True)
    assert ": 1 checked, 1 expired, 0 expiring within 4 days</p>" in html
    assert "error: CertCentral rejected the API key" in html
    assert KEY not in html
    assert KEY not in log_file.read_text()


@pytest.mark.parametrize(
    ("ov", "ev", "types"),
    [
        ("expired", "valid", ["ov"]),
        ("valid", "expired", ["ev"]),
        ("expired", "expired", ["ov", "ev"]),
    ],
)
def test_resubmit_sends_only_expired_types(log_file, calls, ov, ev, types):
    calls.handler = api([listing(domain(ov, ev)), listing(domain())])
    app, client = make_client(log_file)

    post_check(app, client)

    assert json.loads(calls[1].data)["validations"] == [{"type": t} for t in types]


def test_expired_domain_without_int_id_is_unexpected(log_file, calls):
    calls.handler = api([listing({**domain(ov_status="expired"), "id": "1"})])
    app, client = make_client(log_file)

    post_check(app, client)

    assert [c.get_method() for c in calls] == ["GET"]
    [entry] = log_entries(log_file)
    assert entry["error"] == "CertCentral returned an unexpected response"


def post_settings(app, client, **data):
    return client.post("/settings", data={"csrf_token": app.config["CSRF_TOKEN"], **data})


def expiring(days, name="soon.example"):
    """Valid domain whose OV validation expires in days, with no EV date."""
    ov = (datetime.now(UTC) + timedelta(days=days)).isoformat(timespec="seconds")
    found = {**domain(name=name), "id": 33}
    found["dcv_expiration"]["ov"] = ov
    return found


def test_check_resubmits_expiring_domain(log_file, calls):
    calls.handler = api([listing(expiring(2), domain()), listing(domain())])
    app, client = make_client(log_file)

    post_check(app, client)

    query = parse_qs(urlparse(calls[0].full_url).query)
    assert query["include_dcv_expiration_time"] == ["true"]
    assert query["filters[include_validation_reuse_status]"] == ["true"]
    assert [c.get_method() for c in calls] == ["GET", "POST", "GET"]
    assert calls[1].full_url == f"{certcentral.DEFAULT_API_URL}/domain/33/validation"
    assert json.loads(calls[1].data) == {
        "validations": [{"type": "ov"}],
        "dcv_method": "persistent-txt",
    }
    first = log_entries(log_file)[0]
    assert (first["expired"], first["expired_domains"]) == (0, [])
    assert (first["expiring"], first["expiring_domains"]) == (1, ["soon.example"])
    assert first["expiration_days"] == 4
    html = client.get("/").get_data(as_text=True)
    assert "ok: 2 checked, 0 expired, 1 expiring</td>" in html


def test_check_reports_still_expiring_after_recheck(log_file, calls):
    calls.handler = api([listing(expiring(1)), listing(expiring(1))])
    app, client = make_client(log_file)

    post_check(app, client)

    last = log_entries(log_file)[-1]
    assert (last["expiring"], last["expiring_domains"]) == (1, ["soon.example"])
    html = client.get("/").get_data(as_text=True)
    assert ": 1 checked, 0 expired, 1 expiring within 4 days</p>" in html
    assert "<li>soon.example (expiring soon)</li>" in html
    assert "ok: 1 checked, 0 expired, 1 expiring, 1 resubmitted, 0 failed" in html
    assert "No expired or expiring domains" not in html


def test_check_ignores_date_outside_threshold(log_file, calls):
    calls.handler = api([listing(expiring(30))])
    app, client = make_client(log_file)

    post_check(app, client)

    assert [c.get_method() for c in calls] == ["GET"]
    assert log_entries(log_file)[0]["expiring"] == 0


def test_saved_expiration_days_widens_threshold(log_file, calls):
    calls.handler = api([listing(expiring(10)), listing(domain())])
    app, client = make_client(log_file)
    post_settings(app, client, check_interval_hours="48", expiration_days="15")

    post_check(app, client)

    assert [c.get_method() for c in calls] == ["GET", "POST", "GET"]
    assert log_entries(log_file)[0]["expiration_days"] == 15
    assert log_entries(log_file)[0]["expiring"] == 1


def test_one_expiration_day_is_singular(log_file, calls):
    calls.handler = api([listing(domain())])
    app, client = make_client(log_file)
    post_settings(app, client, check_interval_hours="48", expiration_days="1")

    post_check(app, client)

    html = client.get("/").get_data(as_text=True)
    assert ": 1 checked, 0 expired, 0 expiring within 1 day</p>" in html
    assert "domains expiring within 1 day are resubmitted" in html
    assert "1 days" not in html


def test_missing_date_does_not_qualify(log_file, calls):
    no_date = domain()
    no_date["dcv_expiration"].update(ov=None, ev="")
    calls.handler = api([listing(no_date, domain())])
    app, client = make_client(log_file)

    post_check(app, client)

    assert [c.get_method() for c in calls] == ["GET"]
    assert log_entries(log_file)[0]["outcome"] == "ok"


@pytest.mark.parametrize("value", ["not-a-date", 20260101])
def test_unparseable_date_is_unexpected(log_file, calls, value):
    bad = domain()
    bad["dcv_expiration"]["ov"] = value
    calls.handler = api([listing(bad)])
    app, client = make_client(log_file)

    post_check(app, client)

    assert [c.get_method() for c in calls] == ["GET"]
    [entry] = log_entries(log_file)
    assert (entry["outcome"], entry["error"]) == (
        "error",
        "CertCentral returned an unexpected response",
    )
    assert "CertCentral returned an unexpected response" in client.get("/").get_data(as_text=True)


def test_old_log_entry_without_expiring_renders(log_file):
    write_log_entries(log_file, {**listed("2026-01-15T09:00:00+00:00"), "expired_domains": []})
    _, client = make_client(log_file)

    html = client.get("/").get_data(as_text=True)

    assert "2026-01-15 09:00:00 UTC: 5 checked, 0 expired</p>" in html
    assert "ok: 5 checked, 0 expired</td>" in html
    assert "No expired domains" in html


def test_settings_page_defaults(log_file):
    _, client = make_client(log_file, key=None)

    response = client.get("/settings")

    html = response.get_data(as_text=True)
    assert response.status_code == 200
    assert '<input type="password" id="api_key" name="api_key" value=""' in html
    assert "Check interval (hours)" in html
    assert 'type="number" id="check_interval_hours" name="check_interval_hours"' in html
    assert 'min="1" max="8760"' in html
    assert 'value="48"' in html
    assert "The app checks when Start now is pressed and then every 48 hours." in html
    assert "API key: not set" in html
    assert 'type="hidden" name="csrf_token"' in html
    assert '<a href="/settings" aria-current="page">Settings</a>' in html
    assert '<a href="/">Dashboard</a>' in html
    assert (
        '<input type="number" id="expiration_days" name="expiration_days" min="1" max="15" '
        'required value="4" aria-describedby="expiration_days_note">'
    ) in html
    assert '<label for="expiration_days">Expiration days</label>' in html
    assert "expire within this many days are resubmitted with persistent DCV" in html


def test_settings_save_stores_key_without_showing_it(log_file, settings_file):
    app, client = make_client(log_file, key=None)

    response = post_settings(app, client, api_key=" abc123 ", check_interval_hours="7")

    assert response.status_code == 303
    assert response.headers["Location"] == "/settings"
    assert "abc123" not in response.get_data(as_text=True)
    assert json.loads(settings_file.read_text()) == {"api_key": "abc123", "check_interval_hours": 7}
    html = client.get("/settings").get_data(as_text=True)
    assert "Settings saved" in html
    assert "API key: set" in html
    assert 'value="7"' in html
    assert "every 7 hours." in html
    assert "abc123" not in html
    post_settings(app, client, check_interval_hours="1")
    assert json.loads(settings_file.read_text())["check_interval_hours"] == 1
    assert "every 1 hour." in client.get("/settings").get_data(as_text=True)
    post_settings(app, client, check_interval_hours="12")
    assert "every 12 hours." in client.get("/settings").get_data(as_text=True)
    html = client.get("/").get_data(as_text=True)
    assert "API key: set" in html
    assert "abc123" not in html
    assert not log_file.exists()


def test_settings_blank_key_keeps_saved_key(log_file, settings_file):
    app, client = make_client(log_file)
    post_settings(app, client, api_key="abc123", check_interval_hours="7")

    assert post_settings(app, client, api_key="  ", check_interval_hours="3").status_code == 303

    assert json.loads(settings_file.read_text()) == {"api_key": "abc123", "check_interval_hours": 3}


@pytest.mark.parametrize("saved", [False, True])
@pytest.mark.parametrize("interval", ["0", "8761", "abc", ""])
def test_settings_rejects_bad_interval(log_file, settings_file, interval, saved):
    app, client = make_client(log_file)
    if saved:
        post_settings(app, client, api_key="abc123", check_interval_hours="7")
    before = settings_file.read_text() if saved else None

    response = post_settings(app, client, api_key="new-key-value", check_interval_hours=interval)

    html = response.get_data(as_text=True)
    assert response.status_code == 400
    assert "Check interval must be a whole number of hours from 1 to 8760" in html
    assert "new-key-value" not in html
    assert "abc123" not in html
    if saved:
        assert settings_file.read_text() == before
    else:
        assert not settings_file.exists()


@pytest.mark.parametrize("data", [{}, {"csrf_token": "wrong"}])
def test_settings_rejects_bad_csrf_token(log_file, settings_file, data):
    _, client = make_client(log_file)

    response = client.post("/settings", data={**data, "api_key": "k", "check_interval_hours": "5"})

    assert response.status_code == 403
    assert not settings_file.exists()


def test_saved_key_overrides_env_key(log_file, calls):
    seen = []

    def handler(request):
        seen.append(request.get_header("X-dc-devkey"))
        return FakeResponse(json.dumps({"domains": [], "page": {"total": 0}}).encode())

    calls.handler = handler
    app, client = make_client(log_file, key="env-key")
    post_settings(app, client, api_key="other-key", check_interval_hours="2")

    post_check(app, client)

    assert seen == ["other-key"]
    assert "other-key" not in log_file.read_text()
    assert "other-key" not in client.get("/").get_data(as_text=True)


def test_corrupt_settings_file_uses_defaults(log_file, settings_file):
    settings_file.parent.mkdir(parents=True)
    settings_file.write_text("not json")
    _, client = make_client(log_file, key=None)

    response = client.get("/settings")

    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert "API key: not set" in html
    assert 'value="48"' in html


def test_corrupt_settings_file_recovers_on_save(log_file, settings_file):
    settings_file.parent.mkdir(parents=True)
    settings_file.write_text("not json")
    app, client = make_client(log_file)

    post_settings(app, client, check_interval_hours="5")

    assert json.loads(settings_file.read_text())["check_interval_hours"] == 5
    assert "settings file cannot be read" not in client.get("/").get_data(as_text=True)


def test_corrupt_settings_warning_omits_contents(log_file, settings_file, capsys):
    settings_file.parent.mkdir(parents=True)
    settings_file.write_text('{"api_key": "fake-api-key-in-file", ')
    _, client = make_client(log_file)
    capsys.readouterr()

    client.get("/settings")

    out = capsys.readouterr().out
    assert f"WARNING: could not read the settings file {settings_file}: JSONDecodeError" in out
    assert "fake-api-key-in-file" not in out


def test_settings_not_object_warns(log_file, settings_file, capsys):
    settings_file.parent.mkdir(parents=True)
    settings_file.write_text("[1, 2]")
    _, client = make_client(log_file)
    capsys.readouterr()

    client.get("/settings")

    assert "not a JSON object" in capsys.readouterr().out


def temp_files(path):
    return [p.name for p in path.parent.iterdir() if p.name.startswith(path.name + ".")]


def test_failed_settings_write_keeps_old_file(log_file, settings_file, monkeypatch):
    app, client = make_client(log_file)
    post_settings(app, client, check_interval_hours="5")
    before = settings_file.read_bytes()

    def fail(*args):
        raise OSError("disk full")

    monkeypatch.setattr("dcv_checker.web.os.replace", fail)
    assert post_settings(app, client, check_interval_hours="7").status_code == 500

    assert settings_file.read_bytes() == before
    assert temp_files(settings_file) == []


def test_failed_auth_write_keeps_old_file(log_file, monkeypatch):
    app, client = new_client(log_file)
    login(app, client)
    auth_file = log_file.with_name("auth.json")
    before = auth_file.read_bytes()

    def fail(fd):
        raise OSError("disk full")

    monkeypatch.setattr("dcv_checker.web.os.fsync", fail)
    assert change_password(app, client).status_code == 500

    assert auth_file.read_bytes() == before
    assert temp_files(auth_file) == []


def test_legacy_days_setting_shows_hours_and_is_replaced_on_save(log_file, settings_file):
    settings_file.parent.mkdir(parents=True)
    legacy = {"api_key": "k", "check_interval_days": 3, "time_zone": "Europe/Helsinki"}
    settings_file.write_text(json.dumps(legacy))
    app, client = make_client(log_file)

    html = client.get("/settings").get_data(as_text=True)
    assert 'value="72"' in html
    assert "every 72 hours." in html

    assert post_settings(app, client, check_interval_hours="72").status_code == 303
    assert json.loads(settings_file.read_text()) == {
        "api_key": "k",
        "check_interval_hours": 72,
        "time_zone": "Europe/Helsinki",
    }


@pytest.mark.parametrize("hours", [0, "5", 9000])
def test_invalid_saved_hours_use_default(log_file, settings_file, hours):
    settings_file.parent.mkdir(parents=True)
    settings_file.write_text(json.dumps({"check_interval_hours": hours}))
    _, client = make_client(log_file)

    html = client.get("/settings").get_data(as_text=True)

    assert 'value="48"' in html
    assert "every 48 hours." in html


def write_log_entries(log_file, *entries):
    log_file.parent.mkdir(parents=True, exist_ok=True)
    log_file.write_text("".join(json.dumps(entry) + "\n" for entry in entries))


def listed(time):
    return {
        "time": time,
        "operation": "list_domains",
        "status": 200,
        "outcome": "ok",
        "checked": 5,
        "expired": 0,
    }


def test_time_zone_defaults_to_utc(log_file):
    write_log_entries(log_file, listed("2026-01-15T09:00:00+00:00"))
    _, client = make_client(log_file)

    response = client.get("/settings")

    html = response.get_data(as_text=True)
    assert response.status_code == 200
    assert '<select id="time_zone" name="time_zone"' in html
    assert "<option>Europe/Helsinki</option>" in html
    assert "<option selected>UTC</option>" in html
    html = client.get("/").get_data(as_text=True)
    assert "Time (UTC)" in html
    assert "<td>2026-01-15 09:00:00</td>" in html
    assert "2026-01-15 09:00:00 UTC: 5 checked, 0 expired" in html


def test_settings_saves_time_zone(log_file, settings_file):
    app, client = make_client(log_file)

    response = post_settings(app, client, check_interval_hours="2", time_zone="Europe/Helsinki")

    assert response.status_code == 303
    assert json.loads(settings_file.read_text())["time_zone"] == "Europe/Helsinki"
    html = client.get("/settings").get_data(as_text=True)
    assert "<option selected>Europe/Helsinki</option>" in html
    assert "<option selected>UTC</option>" not in html
    post_settings(app, client, check_interval_hours="3")
    assert json.loads(settings_file.read_text())["time_zone"] == "Europe/Helsinki"


@pytest.mark.parametrize("saved", [False, True])
@pytest.mark.parametrize("zone", ["Mars/Base", ""])
def test_settings_rejects_unknown_time_zone(log_file, settings_file, zone, saved):
    app, client = make_client(log_file)
    if saved:
        post_settings(app, client, check_interval_hours="7", time_zone="Europe/Helsinki")
    before = settings_file.read_text() if saved else None

    response = post_settings(app, client, check_interval_hours="2", time_zone=zone)

    assert response.status_code == 400
    assert "Unknown time zone" in response.get_data(as_text=True)
    if saved:
        assert settings_file.read_text() == before
    else:
        assert not settings_file.exists()


@pytest.mark.parametrize("zone", ["Not/AZone", 5])
def test_invalid_stored_time_zone_falls_back_to_utc(log_file, settings_file, zone):
    settings_file.parent.mkdir(parents=True)
    settings_file.write_text(json.dumps({"time_zone": zone}))
    write_log_entries(log_file, listed("2026-01-15T09:00:00+00:00"))
    _, client = make_client(log_file)

    settings_page = client.get("/settings")
    dashboard = client.get("/")

    assert settings_page.status_code == 200
    assert "<option selected>UTC</option>" in settings_page.get_data(as_text=True)
    assert dashboard.status_code == 200
    assert "Time (UTC)" in dashboard.get_data(as_text=True)


def test_settings_saves_expiration_days(log_file, settings_file):
    app, client = make_client(log_file)

    response = post_settings(app, client, check_interval_hours="48", expiration_days="10")

    assert response.status_code == 303
    assert json.loads(settings_file.read_text())["expiration_days"] == 10
    assert 'required value="10"' in client.get("/settings").get_data(as_text=True)
    assert "expiring within 10 days are resubmitted" in client.get("/").get_data(as_text=True)
    post_settings(app, client, check_interval_hours="72")
    assert json.loads(settings_file.read_text())["expiration_days"] == 10


@pytest.mark.parametrize("saved", [False, True])
@pytest.mark.parametrize("days", ["0", "16", "abc", "1.5"])
def test_settings_rejects_bad_expiration_days(log_file, settings_file, days, saved):
    app, client = make_client(log_file)
    if saved:
        post_settings(app, client, check_interval_hours="168", expiration_days="10")
    before = settings_file.read_text() if saved else None

    response = post_settings(app, client, check_interval_hours="48", expiration_days=days)

    assert response.status_code == 400
    assert "Expiration days must be a whole number from 1 to 15" in response.get_data(as_text=True)
    if saved:
        assert settings_file.read_text() == before
    else:
        assert not settings_file.exists()


@pytest.mark.parametrize("days", [0, 16, "10", 2.5, True])
def test_invalid_stored_expiration_days_falls_back_to_4(log_file, settings_file, days):
    settings_file.parent.mkdir(parents=True)
    settings_file.write_text(json.dumps({"expiration_days": days}))
    _, client = make_client(log_file)

    assert 'required value="4"' in client.get("/settings").get_data(as_text=True)
    assert "expiring within 4 days are resubmitted" in client.get("/").get_data(as_text=True)


def test_dashboard_converts_times_with_daylight_saving(log_file, settings_file):
    settings_file.parent.mkdir(parents=True)
    settings_file.write_text(json.dumps({"time_zone": "Europe/Helsinki"}))
    winter = {**listed("2026-01-15T09:00:00+00:00"), "outcome": "error", "error": "x"}
    write_log_entries(log_file, winter, listed("2026-07-01T09:00:00+00:00"))
    _, client = make_client(log_file)

    html = client.get("/").get_data(as_text=True)

    assert "<td>2026-07-01 12:00:00</td>" in html
    assert "<td>2026-01-15 11:00:00</td>" in html
    assert "Time (Europe/Helsinki)" in html
    assert "2026-07-01 12:00:00 Europe/Helsinki:" in html
    assert "Time (UTC)" not in html


def test_dashboard_survives_malformed_log_time(log_file):
    write_log_entries(
        log_file,
        {**listed("garbage"), "outcome": "error", "error": "x"},
        {"operation": "list_domains", "outcome": "error", "error": "x"},
        listed("2026-01-15T09:00:00"),
    )
    _, client = make_client(log_file)

    response = client.get("/")

    html = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "<td>garbage</td>" in html
    assert "2026-01-15 09:00:00 UTC:" in html


def auth_text(log_file):
    return log_file.with_name("auth.json").read_text()


def csrf(app):
    return {"csrf_token": app.config["CSRF_TOKEN"]}


def test_logged_out_redirects_to_login(log_file, settings_file, calls):
    app, client = new_client(log_file, DIGICERT_API_KEY=KEY)

    for response in (
        client.get("/"),
        client.post("/check", data=csrf(app)),
        client.post("/stop", data=csrf(app)),
        client.get("/settings"),
        client.post("/settings", data={**csrf(app), "api_key": "k", "check_interval_hours": "5"}),
    ):
        assert response.status_code in (302, 303)
        assert response.location == "/login"
    assert calls == []
    assert not log_file.exists()
    assert not settings_file.exists()
    html = client.get("/login").get_data(as_text=True)
    assert "Dashboard" not in html
    assert "Log out" not in html


@pytest.mark.parametrize(("username", "password"), [("admin", "wrong"), ("other", INITIAL)])
def test_login_rejects_wrong_credentials(log_file, username, password):
    app, client = new_client(log_file)

    response = login(app, client, username, password)

    assert response.status_code == 401
    html = response.get_data(as_text=True)
    assert "Invalid username or password" in html
    assert password not in html
    assert client.get("/").location == "/login"


def test_initial_login_must_change_password(log_file, calls):
    app, client = new_client(log_file)

    response = login(app, client)

    assert response.status_code == 303
    assert response.location == "/"
    assert client.get("/").location == "/password"
    assert client.post("/check", data=csrf(app)).location == "/password"
    assert client.get("/settings").location == "/password"
    assert calls == []
    assert client.get("/password").status_code == 200
    response = client.post("/logout", data=csrf(app))
    assert response.status_code == 303
    assert response.location == "/login"
    assert client.get("/password").location == "/login"


@pytest.mark.parametrize(
    ("current", "new", "confirm", "message"),
    [
        ("wrong-current-pw", NEW, None, "Current password is wrong"),
        (INITIAL, NEW, NEW + "x", "New passwords do not match"),
        (INITIAL, "short-pw", None, "at least 12 characters"),
        (INITIAL, INITIAL, None, "must differ from the current one"),
    ],
)
def test_change_password_validation(log_file, current, new, confirm, message):
    app, client = new_client(log_file)
    login(app, client)
    before = auth_text(log_file)

    response = change_password(app, client, current, new, confirm)

    assert response.status_code == 400
    assert message in response.get_data(as_text=True)
    assert auth_text(log_file) == before


def test_change_password_success(log_file):
    app, client = new_client(log_file)
    login(app, client)

    response = change_password(app, client)

    assert response.status_code == 303
    assert response.location == "/"
    page = client.get("/")
    html = page.get_data(as_text=True)
    assert page.status_code == 200
    assert "Start now" in html
    assert "Check now" not in html
    assert "Password changed" in html
    assert '<a href="/password">Password</a>' in html
    assert "Log out" in html
    assert json.loads(auth_text(log_file))["must_change"] is False
    assert client.get("/settings").status_code == 200
    client.post("/logout", data=csrf(app))
    assert login(app, client, password=INITIAL).status_code == 401
    assert login(app, client, password=NEW).status_code == 303
    assert client.get("/").status_code == 200


def test_passwords_never_stored_in_plaintext(log_file, calls):
    calls.handler = bad_json
    app, client = make_client(log_file)
    post_check(app, client)

    text = auth_text(log_file)
    assert set(json.loads(text)) == {"hash", "must_change", "session_version"}
    for content in (text, log_file.read_text()):
        assert INITIAL not in content
        assert NEW not in content


def test_default_password_forces_change(log_file):
    app, client = new_client(log_file, DCV_ADMIN_PASSWORD=None)

    assert login(app, client, password="Change-me").status_code == 303
    assert client.get("/").location == "/password"


def test_default_password_warning_hides_password(log_file, capsys):
    new_client(log_file, DCV_ADMIN_PASSWORD=None)
    out = capsys.readouterr().out

    assert "admin" in out
    assert "default password" in out
    assert "Change-me" not in out
    assert "Change-me" not in auth_text(log_file)
    new_client(log_file, DCV_ADMIN_PASSWORD=None)
    assert capsys.readouterr().out == ""


def test_changed_password_survives_restart(log_file, capsys):
    app, client = new_client(log_file, DCV_ADMIN_PASSWORD=None)
    login(app, client, password="Change-me")
    assert change_password(app, client, current="Change-me").status_code == 303
    capsys.readouterr()

    app, client = new_client(log_file, DCV_ADMIN_PASSWORD=None)

    assert capsys.readouterr().out == ""
    assert login(app, client, password="Change-me").status_code == 401
    assert login(app, client, password=NEW).status_code == 303


@pytest.mark.parametrize("path", ["/login", "/password", "/logout"])
@pytest.mark.parametrize("data", [{}, {"csrf_token": "wrong"}])
def test_auth_forms_reject_bad_csrf_token(log_file, path, data):
    app, client = new_client(log_file)
    login(app, client)

    response = client.post(path, data={**data, "username": "admin", "password": INITIAL})

    assert response.status_code == 403


def test_logout_ends_session(log_file):
    app, client = make_client(log_file)

    assert client.post("/logout", data=csrf(app)).status_code == 303
    assert client.get("/").location == "/login"
    assert client.get("/settings").location == "/login"


@pytest.fixture
def clock(monkeypatch):
    """Mocked monotonic clock; advance it by setting clock.now."""
    clock = type("Clock", (), {"now": 1000.0})()
    monkeypatch.setattr("dcv_checker.web.time.monotonic", lambda: clock.now)
    return clock


def fail_logins(app, client, count, **kwargs):
    return [login(app, client, password="wrong", **kwargs).status_code for _ in range(count)]


def from_ip(ip):
    return {"environ_base": {"REMOTE_ADDR": ip}}


def test_tenth_failed_login_locks(log_file, clock):
    app, client = new_client(log_file)

    assert fail_logins(app, client, 9) == [401] * 9
    response = login(app, client, password="wrong")

    assert response.status_code == 429
    assert "Too many failed attempts. Try again in 15 minutes." in response.get_data(as_text=True)


def test_correct_password_during_lock_is_rejected(log_file, clock):
    app, client = new_client(log_file)
    fail_logins(app, client, 10)

    assert login(app, client).status_code == 429
    assert client.get("/").location == "/login"


def test_login_page_shows_minutes_left_during_lock(log_file, clock):
    app, client = new_client(log_file)
    fail_logins(app, client, 10)

    page = client.get("/login")
    assert page.status_code == 200
    assert "Try again in 15 minutes." in page.get_data(as_text=True)
    clock.now += 14 * 60 + 1
    assert "Try again in 1 minute." in client.get("/login").get_data(as_text=True)


def test_login_unlocks_after_lock_expires(log_file, clock):
    app, client = new_client(log_file)
    fail_logins(app, client, 10)
    clock.now += 15 * 60 + 1

    assert "Too many" not in client.get("/login").get_data(as_text=True)
    response = login(app, client)
    assert response.status_code == 303
    assert response.location == "/"


def test_successful_login_resets_failures(log_file, clock):
    app, client = new_client(log_file)

    fail_logins(app, client, 9)
    assert login(app, client).status_code == 303
    assert fail_logins(app, client, 9) == [401] * 9


def test_lock_is_per_client_ip(log_file, clock):
    app, client = new_client(log_file)
    a, b = from_ip("10.0.0.1"), from_ip("10.0.0.2")

    assert fail_logins(app, client, 10, **a) == [401] * 9 + [429]
    assert login(app, client, password="wrong", **b).status_code == 401
    assert "Too many" not in client.get("/login", **b).get_data(as_text=True)
    assert "Too many" in client.get("/login", **a).get_data(as_text=True)
    response = login(app, client, **b)
    assert response.status_code == 303
    assert response.location == "/"
    assert "10.0.0.2" not in app.extensions["dcv_login_failures"]


def test_ended_lock_is_dropped_and_gives_fresh_attempts(log_file, clock):
    app, client = new_client(log_file)
    table = app.extensions["dcv_login_failures"]
    fail_logins(app, client, 10, **from_ip("10.0.0.1"))
    assert "10.0.0.1" in table

    clock.now += 15 * 60 + 1
    assert "Too many" not in client.get("/login", **from_ip("10.0.0.2")).get_data(as_text=True)
    assert "10.0.0.1" not in table
    assert fail_logins(app, client, 10, **from_ip("10.0.0.1")) == [401] * 9 + [429]


def test_tracked_ips_are_bounded_and_unlocked_evicted_first(log_file, clock, monkeypatch):
    monkeypatch.setattr("dcv_checker.web.LOGIN_MAX_TRACKED_IPS", 3)
    app, client = new_client(log_file)
    table = app.extensions["dcv_login_failures"]
    fail_logins(app, client, 10, **from_ip("10.0.0.1"))  # oldest entry, locked

    for i in range(2, 8):
        login(app, client, password="wrong", **from_ip(f"10.0.0.{i}"))
        assert len(table) <= 3

    assert list(table) == ["10.0.0.1", "10.0.0.6", "10.0.0.7"]
    assert login(app, client, **from_ip("10.0.0.1")).status_code == 429


def test_all_locked_evicts_oldest_locked(log_file, clock, monkeypatch):
    monkeypatch.setattr("dcv_checker.web.LOGIN_MAX_TRACKED_IPS", 2)
    app, client = new_client(log_file)
    table = app.extensions["dcv_login_failures"]
    for i in (1, 2):
        fail_logins(app, client, 10, **from_ip(f"10.0.0.{i}"))

    login(app, client, password="wrong", **from_ip("10.0.0.3"))

    assert list(table) == ["10.0.0.2", "10.0.0.3"]
    assert login(app, client, **from_ip("10.0.0.2")).status_code == 429


@pytest.mark.parametrize("trust", [True, False])
def test_lock_uses_forwarded_address_only_behind_trusted_proxy(log_file, clock, trust):
    app, client = new_client(log_file, DCV_TRUST_PROXY=trust)
    other = {"X-Forwarded-For": "203.0.113.10"}

    assert fail_logins(app, client, 10, headers=FORWARDED) == [401] * 9 + [429]
    assert list(app.extensions["dcv_login_failures"]) == ["203.0.113.9" if trust else "127.0.0.1"]
    assert login(app, client, headers=other).status_code == (303 if trust else 429)


def test_wrong_current_password_does_not_lock_login(log_file, clock):
    app, client = make_client(log_file)

    for _ in range(10):
        assert change_password(app, client, current="wrong").status_code == 400

    assert login(app, client, password=NEW).status_code == 303


def test_password_change_ends_other_sessions(log_file):
    app, client = new_client(log_file)
    login(app, client)
    first = json.loads(auth_text(log_file))["session_version"]
    other = app.test_client()
    login(app, other)

    change_password(app, client)

    assert json.loads(auth_text(log_file))["session_version"] != first
    assert other.get("/").location == "/login"
    assert client.get("/").status_code == 200


def test_auth_file_without_session_version_allows_login(log_file):
    auth_file = log_file.with_name("auth.json")
    app, client = make_client(log_file)
    data = json.loads(auth_file.read_text())
    auth_file.write_text(json.dumps({"hash": data["hash"], "must_change": False}))
    app, client = new_client(log_file)

    assert login(app, client, password=NEW).status_code == 303
    assert client.get("/").status_code == 200


START = datetime(2026, 1, 1, tzinfo=UTC)
DUE = START + timedelta(hours=48)


def scheduler(log_file, key=KEY):
    app = create_app(config(log_file, DIGICERT_API_KEY=key))
    app.extensions["dcv_start"](START)
    return app, app.extensions["dcv_scheduler"]


def test_test_apps_start_no_scheduler_thread(log_file):
    app, _ = scheduler(log_file)

    assert app.config["DCV_SCHEDULER"] is False
    assert "dcv-scheduler" not in [thread.name for thread in threading.enumerate()]


def test_scheduler_first_step_runs_same_check_as_check_now(log_file, calls):
    a, b = expired_pair()
    calls.handler = api([listing(a, domain(name="ok.example"), b), listing(domain(), b)])
    _, step = scheduler(log_file)

    step(DUE - timedelta(seconds=1))
    assert calls == []
    step(DUE)

    assert [c.get_method() for c in calls] == ["GET", "POST", "POST", "GET"]
    entries = log_entries(log_file)
    assert [(e["operation"], e["outcome"]) for e in entries] == [
        ("list_domains", "ok"),
        ("submit_validation", "ok"),
        ("submit_validation", "ok"),
        ("list_domains", "ok"),
    ]
    assert (entries[3]["resubmitted"], entries[3]["expired_domains"]) == (2, ["b.example"])


def test_scheduler_uses_saved_expiration_days(log_file, settings_file, calls):
    calls.handler = api([listing(expiring(10)), listing(domain())])
    _, step = scheduler(log_file)
    settings_file.write_text(json.dumps({"expiration_days": 15}))

    step(DUE)

    assert [c.get_method() for c in calls] == ["GET", "POST", "GET"]
    assert log_entries(log_file)[0]["expiration_days"] == 15


def test_scheduler_waits_for_interval(log_file, calls):
    calls.handler = lambda request: FakeResponse(json.dumps(listing(domain())).encode())
    _, step = scheduler(log_file)

    step(START)
    step(DUE - timedelta(seconds=1))
    assert calls == []
    step(DUE)
    assert len(calls) == 1
    step(DUE + timedelta(hours=48) - timedelta(seconds=1))
    assert len(calls) == 1
    step(DUE + timedelta(hours=48))
    assert len(calls) == 2


def test_scheduler_reads_changed_interval(log_file, settings_file, calls):
    calls.handler = lambda request: FakeResponse(json.dumps(listing(domain())).encode())
    _, step = scheduler(log_file)

    settings_file.write_text(json.dumps({"check_interval_hours": 24}))
    step(START + timedelta(hours=24))
    assert len(calls) == 1
    settings_file.write_text(json.dumps({"check_interval_hours": 120}))
    step(START + timedelta(hours=120))
    assert len(calls) == 1
    step(START + timedelta(hours=144))
    assert len(calls) == 2


def test_scheduler_one_hour_interval(log_file, settings_file, calls):
    calls.handler = lambda request: FakeResponse(json.dumps(listing(domain())).encode())
    _, step = scheduler(log_file)
    settings_file.write_text(json.dumps({"check_interval_hours": 1}))

    step(START + timedelta(hours=1))
    assert len(calls) == 1
    step(START + timedelta(hours=2) - timedelta(seconds=1))
    assert len(calls) == 1
    step(START + timedelta(hours=2))
    assert len(calls) == 2


def test_scheduler_reads_legacy_days_as_hours(log_file, settings_file, calls):
    calls.handler = lambda request: FakeResponse(json.dumps(listing(domain())).encode())
    _, step = scheduler(log_file)
    settings_file.write_text(json.dumps({"check_interval_days": 1}))

    step(START + timedelta(hours=24) - timedelta(seconds=1))
    assert calls == []
    step(START + timedelta(hours=24))
    assert len(calls) == 1


@pytest.mark.parametrize("hours", [0, "5", 9000])
def test_scheduler_invalid_saved_hours_use_default(log_file, settings_file, calls, hours):
    calls.handler = lambda request: FakeResponse(json.dumps(listing(domain())).encode())
    _, step = scheduler(log_file)
    settings_file.write_text(json.dumps({"check_interval_hours": hours}))

    step(DUE - timedelta(seconds=1))
    assert calls == []
    step(DUE)
    assert len(calls) == 1


def test_scheduler_without_key_logs_once_then_runs_after_key_saved(log_file, settings_file, calls):
    _, step = scheduler(log_file, key=None)

    for minute in range(3):
        step(DUE + timedelta(minutes=minute))

    assert calls == []
    [entry] = log_entries(log_file)
    assert entry == {
        "time": entry["time"],
        "operation": "list_domains",
        "status": None,
        "outcome": "error",
        "error": "API key is not set",
    }
    calls.handler = lambda request: FakeResponse(json.dumps(listing(domain())).encode())
    settings_file.write_text(json.dumps({"api_key": KEY}))
    step(DUE + timedelta(minutes=3))
    assert len(calls) == 1
    assert log_entries(log_file)[-1]["outcome"] == "ok"


def test_scheduler_api_error_is_logged_and_counts_as_run(log_file, calls):
    calls.handler = raise_unauthorized
    _, step = scheduler(log_file)

    step(DUE)
    step(DUE + timedelta(hours=1))

    assert len(calls) == 1
    [entry] = log_entries(log_file)
    assert (entry["outcome"], entry["status"]) == ("error", 401)
    assert KEY not in log_file.read_text()


def test_scheduler_unexpected_exception_does_not_propagate(log_file, calls, monkeypatch):
    def boom(url, key, days):
        raise RuntimeError(KEY)

    monkeypatch.setattr(certcentral, "check_domains", boom)
    app, step = scheduler(log_file)

    step(DUE)

    [entry] = log_entries(log_file)
    assert entry["error"] == "Unexpected error: RuntimeError"
    assert KEY not in log_file.read_text()
    assert not app.extensions["dcv_check_lock"].locked()


def test_scheduler_idle_until_started(log_file, calls):
    app = create_app(config(log_file, DIGICERT_API_KEY=KEY))
    step = app.extensions["dcv_scheduler"]

    for days in (0, 2, 100):
        step(START + timedelta(days=days))

    assert calls == []
    assert not log_file.exists()


def test_check_now_starts_scheduler(log_file, calls):
    calls.handler = lambda request: FakeResponse(json.dumps(listing(domain())).encode())
    app, client = make_client(log_file)

    post_check(app, client)
    assert len(calls) == 1
    app.extensions["dcv_scheduler"](datetime.now(UTC) + timedelta(days=2))

    assert len(calls) == 2


def test_second_start_keeps_schedule(log_file, calls):
    calls.handler = lambda request: FakeResponse(json.dumps(listing(domain())).encode())
    app, step = scheduler(log_file)

    app.extensions["dcv_start"](START + timedelta(days=1))
    step(DUE)

    assert len(calls) == 1


def test_check_now_refused_while_check_running(log_file, calls):
    app, client = make_client(log_file)

    with app.extensions["dcv_check_lock"]:
        response = post_check(app, client, wait=False)

    assert response.status_code == 303
    assert calls == []
    assert not log_file.exists()
    assert "A check is already running" in client.get("/").get_data(as_text=True)


def test_check_running_in_background(log_file, calls, monkeypatch):
    release = threading.Event()
    checks = []

    def blocked(url, key, days):
        checks.append(key)
        release.wait(10)
        return 1, [], 200

    monkeypatch.setattr(certcentral, "check_domains", blocked)
    app, client = make_client(log_file)
    lock = app.extensions["dcv_check_lock"]

    response = post_check(app, client, wait=False)

    assert response.status_code == 303
    assert response.headers["Location"] == "/"
    assert lock.locked()
    assert client.get("/health").status_code == 200
    html = client.get("/").get_data(as_text=True)
    assert "Check started" in html
    assert '<p id="check-status" role="status">Check running...</p>' in html
    assert '<button type="submit" disabled>Start now</button>' in html
    post_check(app, client, wait=False)
    assert "A check is already running" in client.get("/").get_data(as_text=True)
    assert not log_file.exists()

    release.set()
    with lock:
        pass

    assert len(checks) == 1
    [entry] = log_entries(log_file)
    assert (entry["operation"], entry["outcome"], entry["checked"]) == ("list_domains", "ok", 1)
    html = client.get("/").get_data(as_text=True)
    assert '<p id="check-status" role="status"></p>' in html
    assert '<button type="submit">Start now</button>' in html


def test_check_unexpected_exception_releases_lock(log_file, calls, monkeypatch):
    def boom(url, key, days):
        raise RuntimeError(KEY)

    monkeypatch.setattr(certcentral, "check_domains", boom)
    app, client = make_client(log_file)

    post_check(app, client)

    [entry] = log_entries(log_file)
    assert entry["error"] == "Unexpected error: RuntimeError"
    assert not app.extensions["dcv_check_lock"].locked()
    assert KEY not in log_file.read_text()


STOPPED = '<span class="stopped">Stopped</span>'
RUNNING = '<span class="running">Running</span>'


def ok_listing(request):
    return FakeResponse(json.dumps(listing(domain())).encode())


def test_dashboard_shows_stopped_without_stop_button(log_file, calls):
    _, client = make_client(log_file)

    html = client.get("/").get_data(as_text=True)

    assert STOPPED in html
    assert RUNNING not in html
    assert 'id="stop-form"' not in html
    assert ">Stop</button>" not in html


def test_dashboard_shows_running_with_stop_button_after_start(log_file, calls):
    calls.handler = ok_listing
    app, client = make_client(log_file)

    post_check(app, client)
    html = client.get("/").get_data(as_text=True)

    assert RUNNING in html
    assert STOPPED not in html
    assert '<form id="stop-form" method="post" action="/stop">' in html
    assert '<button type="submit">Stop</button>' in html


def test_stop_turns_scheduler_off(log_file, calls):
    calls.handler = ok_listing
    app, client = make_client(log_file)
    post_check(app, client)

    response = client.post("/stop", data=csrf(app))

    assert response.status_code == 303
    assert response.location == "/"
    html = client.get("/").get_data(as_text=True)
    assert "Automatic checks stopped" in html
    assert STOPPED in html
    assert 'id="stop-form"' not in html
    app.extensions["dcv_scheduler"](datetime.now(UTC) + timedelta(days=100))
    assert len(calls) == 1


def test_stop_while_stopped_is_harmless(log_file, calls):
    app, client = make_client(log_file)

    response = client.post("/stop", data=csrf(app))

    assert response.status_code == 303
    assert "Automatic checks stopped" in client.get("/").get_data(as_text=True)
    assert calls == []


def test_start_after_stop_times_schedule_from_new_press(log_file, calls):
    calls.handler = ok_listing
    app, client = make_client(log_file)
    step = app.extensions["dcv_scheduler"]
    post_check(app, client)
    client.post("/stop", data=csrf(app))

    before = datetime.now(UTC)
    post_check(app, client)
    after = datetime.now(UTC)
    assert len(calls) == 2
    step(before + timedelta(days=2) - timedelta(seconds=1))
    assert len(calls) == 2
    step(after + timedelta(days=2))
    assert len(calls) == 3


@pytest.mark.parametrize("data", [{}, {"csrf_token": "wrong"}])
def test_stop_rejects_bad_csrf_token(log_file, calls, data):
    calls.handler = ok_listing
    app, step = scheduler(log_file)
    client = app.test_client()
    login(app, client)
    change_password(app, client)

    assert client.post("/stop", data=data).status_code == 403
    step(DUE)
    assert len(calls) == 1


def test_stop_get_not_allowed(log_file):
    _, client = make_client(log_file)

    assert client.get("/stop").status_code == 405


def test_stop_does_not_touch_running_check(log_file, calls):
    app, client = make_client(log_file)
    lock = app.extensions["dcv_check_lock"]

    with lock:
        response = client.post("/stop", data=csrf(app))
        assert lock.locked()

    assert response.status_code == 303


def save_excluded(settings_file, value):
    settings_file.parent.mkdir(parents=True, exist_ok=True)
    settings_file.write_text(json.dumps({"excluded_domains": value}))


def excluded_pair():
    gone = {**domain(ov_status="expired", name="example.com"), "id": 1}
    keep = {**domain(ov_status="expired", name="keep.test"), "id": 2}
    return gone, keep


def test_settings_page_shows_excluded_domains_field(log_file):
    _, client = make_client(log_file)

    html = client.get("/settings").get_data(as_text=True)

    assert '<label for="excluded_domains">Excluded domains</label>' in html
    assert '<textarea id="excluded_domains" name="excluded_domains"' in html
    assert 'aria-describedby="excluded_domains_note"' in html
    assert "Enter one domain per line." in html
    assert "subdomains are not covered" in html


def test_settings_saves_normalised_excluded_domains(log_file, settings_file):
    app, client = make_client(log_file)

    response = post_settings(
        app,
        client,
        check_interval_hours="48",
        excluded_domains="  Example.com\n\nexample.com\nother.test \n",
    )

    assert response.status_code == 303
    saved = json.loads(settings_file.read_text())
    assert saved["excluded_domains"] == ["example.com", "other.test"]
    html = client.get("/settings").get_data(as_text=True)
    assert 'aria-describedby="excluded_domains_note">example.com\nother.test</textarea>' in html


def test_settings_clears_or_keeps_excluded_domains(log_file, settings_file):
    app, client = make_client(log_file)
    post_settings(app, client, check_interval_hours="48", excluded_domains="example.com")

    post_settings(app, client, check_interval_hours="48")
    assert json.loads(settings_file.read_text())["excluded_domains"] == ["example.com"]

    post_settings(app, client, check_interval_hours="48", excluded_domains=" \n")
    assert json.loads(settings_file.read_text())["excluded_domains"] == []


def test_settings_bad_interval_does_not_save_excluded_domains(log_file, settings_file):
    app, client = make_client(log_file)

    response = post_settings(app, client, check_interval_hours="0", excluded_domains="a.test")

    assert response.status_code == 400
    assert not settings_file.exists()


@pytest.mark.parametrize("value", ["oops", [1, None]])
def test_corrupt_excluded_domains_are_ignored(log_file, settings_file, calls, value):
    save_excluded(settings_file, value)
    calls.handler = api([listing(domain())])
    app, client = make_client(log_file)

    response = client.get("/settings")
    assert response.status_code == 200
    assert 'aria-describedby="excluded_domains_note"></textarea>' in response.get_data(as_text=True)
    post_check(app, client)

    entry = log_entries(log_file)[0]
    assert (entry["outcome"], entry["checked"], entry["expired"]) == ("ok", 1, 0)


def test_check_skips_excluded_domains(log_file, settings_file, calls):
    save_excluded(settings_file, ["example.com"])
    gone, keep = excluded_pair()
    calls.handler = api([listing(gone, keep), listing(gone, domain(name="keep.test"))])
    app, client = make_client(log_file)

    post_check(app, client)

    posts = [c.full_url for c in calls if c.get_method() == "POST"]
    assert posts == [f"{certcentral.DEFAULT_API_URL}/domain/2/validation"]
    entries = log_entries(log_file)
    first, recheck = entries[0], entries[-1]
    assert (first["checked"], first["expired"], first["expired_domains"]) == (1, 1, ["keep.test"])
    assert (recheck["checked"], recheck["expired"], recheck["expired_domains"]) == (1, 0, [])
    assert "example.com" not in log_file.read_text()


def test_corrupt_settings_at_startup_pauses_checks(log_file, settings_file, calls):
    settings_file.parent.mkdir(parents=True)
    settings_file.write_text("not json")
    app, client = make_client(log_file)

    response = client.post("/check", data=csrf(app), follow_redirects=True)

    assert calls == []
    html = response.get_data(as_text=True)
    assert "The settings file cannot be read" in html
    entry = log_entries(log_file)[-1]
    assert (entry["operation"], entry["outcome"]) == ("list_domains", "error")
    assert "settings file cannot be read" in entry["error"]
    dashboard = client.get("/")
    assert dashboard.status_code == 200
    assert "settings file cannot be read, so checks are paused" in dashboard.get_data(as_text=True)

    step = app.extensions["dcv_scheduler"]
    step(datetime.now(UTC) + timedelta(days=3))
    step(datetime.now(UTC) + timedelta(days=4))

    assert calls == []
    assert len(log_entries(log_file)) == 2


def test_corrupt_settings_after_good_read_keeps_exclusions(log_file, settings_file, calls):
    gone, keep = excluded_pair()
    calls.handler = api([listing(gone, keep), listing(gone, domain(name="keep.test"))])
    app, client = make_client(log_file)
    post_settings(app, client, check_interval_hours="48", excluded_domains="example.com")
    settings_file.write_text("not json")

    post_check(app, client)

    posts = [c.full_url for c in calls if c.get_method() == "POST"]
    assert posts == [f"{certcentral.DEFAULT_API_URL}/domain/2/validation"]
    assert "example.com" not in log_file.read_text()


def test_missing_settings_file_checks_with_empty_settings(log_file, settings_file, calls):
    calls.handler = api([listing(domain())])
    app, client = make_client(log_file)

    post_check(app, client)

    assert not settings_file.exists()
    entry = log_entries(log_file)[0]
    assert (entry["outcome"], entry["checked"], entry["expired"]) == ("ok", 1, 0)
    assert entry["expiration_days"] == 4


def test_check_paginates_past_excluded_domains(log_file, settings_file, calls):
    save_excluded(settings_file, ["example.com"])
    gone, _ = excluded_pair()
    pages = [
        {"domains": [gone], "page": {"total": 2}},
        {"domains": [domain(name="keep.test")], "page": {"total": 2}},
    ]
    calls.handler = api(pages)
    app, client = make_client(log_file)

    post_check(app, client)

    assert [parse_qs(urlparse(c.full_url).query)["offset"] for c in calls] == [["0"], ["1"]]
    assert log_entries(log_file)[0]["checked"] == 1


def test_exclusion_ignores_case_and_not_subdomains(log_file, settings_file, calls):
    save_excluded(settings_file, ["example.com"])
    upper = {**domain(ov_status="expired", name="EXAMPLE.COM"), "id": 1}
    sub = {**domain(ov_status="expired", name="sub.example.com"), "id": 3}
    calls.handler = api([listing(upper, sub), listing(upper)])
    app, client = make_client(log_file)

    post_check(app, client)

    posts = [c.full_url for c in calls if c.get_method() == "POST"]
    assert posts == [f"{certcentral.DEFAULT_API_URL}/domain/3/validation"]
    first = log_entries(log_file)[0]
    assert (first["checked"], first["expired_domains"]) == (1, ["sub.example.com"])


def test_scheduler_skips_excluded_domains(log_file, settings_file, calls):
    save_excluded(settings_file, ["example.com"])
    gone, keep = excluded_pair()
    calls.handler = api([listing(gone, keep), listing(gone)])
    _, step = scheduler(log_file)

    step(DUE)

    posts = [c.full_url for c in calls if c.get_method() == "POST"]
    assert posts == [f"{certcentral.DEFAULT_API_URL}/domain/2/validation"]
    entries = log_entries(log_file)
    assert (entries[0]["checked"], entries[0]["expired_domains"]) == (1, ["keep.test"])
    assert (entries[-1]["checked"], entries[-1]["expired_domains"]) == (0, [])


def state_file(settings_file):
    return settings_file.with_name("scheduler.json")


def restart(log_file):
    """Logged-in client on a new app with the same files, as after a restart."""
    app, client = new_client(log_file, DIGICERT_API_KEY=KEY)
    login(app, client, password=NEW)
    return app, client


def test_started_state_survives_restart(log_file, settings_file, calls):
    calls.handler = ok_listing
    app, _ = make_client(log_file)
    app.extensions["dcv_start"](START)

    app, client = restart(log_file)
    step = app.extensions["dcv_scheduler"]

    assert RUNNING in client.get("/").get_data(as_text=True)
    step(DUE - timedelta(seconds=1))
    assert calls == []
    step(DUE)
    assert len(calls) == 1
    assert KEY not in state_file(settings_file).read_text()


def test_overdue_check_runs_at_first_step_after_restart(log_file, calls):
    calls.handler = ok_listing
    scheduler(log_file)

    app = create_app(config(log_file, DIGICERT_API_KEY=KEY))
    app.extensions["dcv_scheduler"](DUE + timedelta(days=10))

    assert len(calls) == 1


def test_stop_survives_restart(log_file, calls):
    calls.handler = ok_listing
    app, client = make_client(log_file)
    post_check(app, client)
    client.post("/stop", data=csrf(app))

    app, client = restart(log_file)

    assert STOPPED in client.get("/").get_data(as_text=True)
    app.extensions["dcv_scheduler"](datetime.now(UTC) + timedelta(days=100))
    assert len(calls) == 1


@pytest.mark.parametrize(
    "text",
    [
        "{not json",
        "[]",
        '{"started": true, "last_auto": "garbage"}',
        '{"started": true, "last_auto": "2026-01-01T00:00:00"}',
        '{"started": true, "last_auto": 5}',
        '{"started": "yes", "last_auto": "2026-01-01T00:00:00+00:00"}',
    ],
)
def test_corrupt_state_file_means_stopped(log_file, settings_file, calls, text):
    make_client(log_file)
    state_file(settings_file).write_text(text)

    app, client = restart(log_file)

    assert STOPPED in client.get("/").get_data(as_text=True)
    app.extensions["dcv_scheduler"](DUE + timedelta(days=100))
    assert calls == []


def test_automatic_check_saves_last_auto(log_file, settings_file, calls):
    calls.handler = ok_listing
    _, step = scheduler(log_file)

    step(DUE)

    state = json.loads(state_file(settings_file).read_text())
    assert state == {"started": True, "last_auto": DUE.isoformat()}


def test_stop_before_automatic_save_keeps_state_off(log_file, settings_file, monkeypatch, calls):
    app, step = scheduler(log_file)
    real_read_text = type(log_file).read_text

    def stop_first(path, *args, **kwargs):
        # Stop lands after the scheduler's first started check, before its save.
        if path.name == "settings.json":
            app.extensions["dcv_stop"]()
        return real_read_text(path, *args, **kwargs)

    monkeypatch.setattr(type(log_file), "read_text", stop_first)
    step(DUE)
    monkeypatch.setattr(type(log_file), "read_text", real_read_text)

    assert json.loads(state_file(settings_file).read_text())["started"] is False
    assert calls == []
    step(DUE + timedelta(days=10))
    assert calls == []


def test_stop_during_automatic_check_keeps_state_off(log_file, settings_file, calls):
    app, step = scheduler(log_file)

    def stop_mid_check(request):
        app.extensions["dcv_stop"]()
        return ok_listing(request)

    calls.handler = stop_mid_check
    step(DUE)

    assert len(calls) == 1
    assert json.loads(state_file(settings_file).read_text())["started"] is False
    step(DUE + timedelta(days=10))
    assert len(calls) == 1


def test_saving_settings_leaves_state_file_unchanged(log_file, settings_file, calls):
    calls.handler = ok_listing
    app, client = make_client(log_file)
    post_check(app, client)
    before = state_file(settings_file).read_bytes()

    post_settings(app, client, api_key=KEY, check_interval_hours="7", expiration_days="4")

    assert state_file(settings_file).read_bytes() == before
    assert KEY not in before.decode()
    settings = json.loads(settings_file.read_text())
    assert "started" not in settings
    assert "last_auto" not in settings


def test_failed_state_save_does_not_break_checks(log_file, monkeypatch, calls, capsys):
    calls.handler = ok_listing
    app, client = make_client(log_file)
    real_write_text = type(log_file).write_text

    def fail_state(path, *args, **kwargs):
        if path.name == "scheduler.json.tmp":
            raise OSError("disk full")
        return real_write_text(path, *args, **kwargs)

    monkeypatch.setattr(type(log_file), "write_text", fail_state)

    assert post_check(app, client).status_code == 303
    assert len(calls) == 1
    app.extensions["dcv_scheduler"](datetime.now(UTC) + timedelta(days=3))
    assert len(calls) == 2
    assert "could not save the scheduler state" in capsys.readouterr().out


def attempts_file(log_file):
    return log_file.parent.parent / "data" / "resubmit_attempts.json"


def always_expired(submit=None):
    """Handler that lists a.example as expired on every GET."""
    a, _ = expired_pair()
    return api(iter(lambda: listing(a), None), submit)


def check_methods(app, client, calls):
    """Run one manual check and return the HTTP methods it used."""
    calls.clear()
    post_check(app, client)
    return [c.get_method() for c in calls]


def test_eleventh_check_skips_domain_at_resubmit_limit(log_file, calls):
    calls.handler = always_expired()
    app, client = make_client(log_file)

    for _ in range(10):
        assert check_methods(app, client, calls) == ["GET", "POST", "GET"]
        assert calls[1].full_url == f"{certcentral.DEFAULT_API_URL}/domain/11/validation"
    assert check_methods(app, client, calls) == ["GET", "GET"]

    first, skip, recheck = log_entries(log_file)[-3:]
    assert skip == {
        "time": skip["time"],
        "operation": "submit_validation",
        "domain": "a.example",
        "domain_id": 11,
        "status": None,
        "outcome": "skipped",
        "reason": "Resubmit limit of 10 reached",
    }
    assert first["skipped_domains"] == recheck["skipped_domains"] == ["a.example"]
    assert (recheck["resubmitted"], recheck["resubmit_failed"]) == (0, 0)
    assert recheck["resubmit_skipped"] == 1
    assert json.loads(attempts_file(log_file).read_text()) == {"a.example": 10}
    html = client.get("/").get_data(as_text=True)
    assert "skipped: resubmit limit reached (a.example)" in html
    assert "ok: 1 checked, 1 expired, 0 expiring, 0 resubmitted, 0 failed, 1 skipped" in html
    assert "<li>a.example (resubmit limit reached, no longer resubmitted)</li>" in html
    assert (
        "Expired domains and domains expiring within 4 days are resubmitted with persistent DCV,"
        " up to 10 times while they stay that way."
    ) in html
    assert 'class="error">error: None (a.example)' not in html


def test_failed_submissions_count_toward_limit(log_file, calls):
    calls.handler = always_expired(raise_server_error)
    app, client = make_client(log_file)

    for _ in range(10):
        assert check_methods(app, client, calls) == ["GET", "POST", "GET"]
    assert check_methods(app, client, calls) == ["GET", "GET"]
    assert log_entries(log_file)[-2]["outcome"] == "skipped"


def test_resubmit_attempts_survive_restart(log_file, calls):
    calls.handler = always_expired()
    app, client = make_client(log_file)
    for _ in range(10):
        post_check(app, client)

    app = create_app(config(log_file, DIGICERT_API_KEY=KEY))
    client = app.test_client()
    login(app, client, password=NEW)

    assert check_methods(app, client, calls) == ["GET", "GET"]
    text = attempts_file(log_file).read_text()
    assert json.loads(text) == {"a.example": 10}
    assert KEY not in text


@pytest.mark.parametrize("gone_in", ["check", "recheck"])
def test_recovered_domain_count_resets(log_file, calls, gone_in):
    a, _ = expired_pair()
    calls.handler = always_expired()
    app, client = make_client(log_file)
    for _ in range(10):
        post_check(app, client)

    if gone_in == "check":
        calls.handler = api([listing(domain())])
        assert check_methods(app, client, calls) == ["GET"]
    else:
        # The domain is still listed, so it is skipped, but the recheck finds it valid.
        calls.handler = api([listing(a), listing(domain(name="a.example"))])
        assert check_methods(app, client, calls) == ["GET", "GET"]
    assert json.loads(attempts_file(log_file).read_text()) == {}

    calls.handler = always_expired()
    assert check_methods(app, client, calls) == ["GET", "POST", "GET"]
    assert json.loads(attempts_file(log_file).read_text()) == {"a.example": 1}


def test_recheck_failure_keeps_counts(log_file, calls):
    a, _ = expired_pair()
    calls.handler = api([listing(a), raise_unauthorized])
    app, client = make_client(log_file)

    post_check(app, client)

    assert json.loads(attempts_file(log_file).read_text()) == {"a.example": 1}


@pytest.mark.parametrize("text", ["{secret-looking-text", "[1, 2]", '{"a.example": "10"}'])
def test_unreadable_attempts_file_counts_from_zero(log_file, calls, capsys, text):
    path = attempts_file(log_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    calls.handler = always_expired()
    app, client = make_client(log_file)

    assert check_methods(app, client, calls) == ["GET", "POST", "GET"]

    assert json.loads(path.read_text()) == {"a.example": 1}
    out = capsys.readouterr().out
    assert text not in out
    if text.startswith("{secret"):
        assert "could not read the attempts file" in out
        assert "JSONDecodeError" in out


def test_excluded_domain_never_counted_or_skipped(log_file, settings_file, calls):
    save_excluded(settings_file, ["a.example"])
    calls.handler = always_expired()
    app, client = make_client(log_file)

    for _ in range(11):
        assert check_methods(app, client, calls) == ["GET"]

    assert "a.example" not in log_file.read_text()
    assert json.loads(attempts_file(log_file).read_text()) == {}


def log_error(app, text):
    app.extensions["dcv_write_log"](
        operation="list_domains", status=None, outcome="error", error=text
    )


def error_entry(text):
    return {
        "time": "2026-01-15T09:00:00+00:00",
        "operation": "list_domains",
        "status": None,
        "outcome": "error",
        "error": text,
    }


def log_rows(client):
    return re.findall(r'<td class="error">error: (entry \d+)</td>', client.get("/").get_data(True))


def log_files(log_file):
    return sorted(log_file.parent.glob("api.log*"))


def test_log_rotates_at_limit_and_keeps_backups(log_file):
    app = create_app(config(log_file, DCV_LOG_MAX_BYTES=500, DCV_LOG_BACKUPS=2))
    for i in range(50):
        log_error(app, f"entry {i}")

    assert [path.name for path in log_files(log_file)] == ["api.log", "api.log.1", "api.log.2"]
    for path in log_files(log_file):
        assert path.stat().st_size <= 500
        assert all(json.loads(line) for line in path.read_text().splitlines())
    kept = [json.loads(line)["error"] for line in log_file.read_text().splitlines()]
    assert kept[-1] == "entry 49"


def test_log_entry_larger_than_limit_gets_its_own_file(log_file):
    app = create_app(config(log_file, DCV_LOG_MAX_BYTES=50))
    for i in range(3):
        log_error(app, f"entry {i}")

    assert [path.name for path in log_files(log_file)] == ["api.log", "api.log.1", "api.log.2"]
    for i, name in enumerate(["api.log.2", "api.log.1", "api.log"]):
        [entry] = log_entries(log_file.with_name(name))
        assert entry["error"] == f"entry {i}"


@pytest.mark.parametrize(
    ("name", "default"), [("DCV_LOG_MAX_BYTES", 5242880), ("DCV_LOG_BACKUPS", 3)]
)
@pytest.mark.parametrize("value", ["0", "-1", "abc", None])
def test_log_limits_fall_back_to_default(log_file, monkeypatch, name, default, value):
    if value is None:
        monkeypatch.delenv(name, raising=False)
    else:
        monkeypatch.setenv(name, value)
    assert create_app(config(log_file)).config[name] == default
    assert create_app(config(log_file, **{name: value})).config[name] == default


def test_log_limits_from_environment(log_file, monkeypatch):
    monkeypatch.setenv("DCV_LOG_MAX_BYTES", "1234")
    monkeypatch.setenv("DCV_LOG_BACKUPS", "7")
    app = create_app(config(log_file))
    assert (app.config["DCV_LOG_MAX_BYTES"], app.config["DCV_LOG_BACKUPS"]) == (1234, 7)


@pytest.mark.parametrize(
    ("value", "on"),
    [(None, False), ("0", False), ("no", False), ("1", True), ("true", True), (" TRUE ", True)],
)
def test_trust_proxy_from_environment(log_file, monkeypatch, value, on):
    if value is None:
        monkeypatch.delenv("DCV_TRUST_PROXY", raising=False)
    else:
        monkeypatch.setenv("DCV_TRUST_PROXY", value)
    assert create_app(config(log_file)).config["DCV_TRUST_PROXY"] is on


FORWARDED = {"X-Forwarded-Proto": "https", "X-Forwarded-For": "203.0.113.9"}


def proxied_login(log_file, trust, headers=None):
    """Log in through the given headers; returns the client, its Set-Cookie and remote_addr."""
    app, client = new_client(log_file, DCV_TRUST_PROXY=trust)
    seen = []
    app.after_request(lambda response: seen.append(request.remote_addr) or response)
    response = client.post(
        "/login",
        data={"csrf_token": app.config["CSRF_TOKEN"], "username": "admin", "password": INITIAL},
        headers=headers,
    )
    assert response.location == "/"
    (cookie,) = response.headers.getlist("Set-Cookie")
    assert "; HttpOnly" in cookie and "; SameSite=Lax" in cookie
    return client, cookie, seen[0]


def test_proxy_off_ignores_forwarded_headers_and_cookie_not_secure(log_file):
    client, cookie, addr = proxied_login(log_file, False, FORWARDED)
    assert "Secure" not in cookie
    assert addr == "127.0.0.1"
    assert client.get("/").location == "/password"


def test_proxy_on_https_header_makes_cookie_secure(log_file):
    _, cookie, addr = proxied_login(log_file, True, FORWARDED)
    assert "; Secure" in cookie
    assert addr == "203.0.113.9"


def test_proxy_on_plain_http_login_still_works(log_file):
    client, cookie, _ = proxied_login(log_file, True)
    assert "Secure" not in cookie
    assert client.get("/").location == "/password"


def test_log_tail_read_of_large_file(log_file):
    write_log_entries(log_file, *(error_entry(f"entry {i}") for i in range(3000)))
    assert log_file.stat().st_size > 4 * 65536
    _, client = make_client(log_file)

    assert log_rows(client) == [f"entry {i}" for i in range(2999, 2979, -1)]


def test_log_read_right_after_rotation(log_file):
    write_log_entries(log_file, *(error_entry(f"entry {i}") for i in range(40)))
    log_file.replace(log_file.with_name("api.log.1"))
    write_log_entries(log_file.with_name("api.log.2"), error_entry("entry 999"))
    write_log_entries(log_file, error_entry("entry 40"))
    _, client = make_client(log_file)

    assert log_rows(client) == [f"entry {i}" for i in range(40, 20, -1)]


def test_log_read_skips_partly_written_line(log_file):
    write_log_entries(log_file, *(error_entry(f"entry {i}") for i in range(5)))
    with log_file.open("a") as f:
        f.write('{"time": "2026-01-15T09:00:00+00:00", "operation": "list_')
    _, client = make_client(log_file)

    assert log_rows(client) == [f"entry {i}" for i in range(4, -1, -1)]


def test_log_concurrent_writes_keep_whole_entries(log_file):
    app = create_app(config(log_file, DCV_LOG_MAX_BYTES=400, DCV_LOG_BACKUPS=500))

    def write(thread):
        for i in range(25):
            log_error(app, f"entry {thread}-{i}")

    threads = [threading.Thread(target=write, args=(n,)) for n in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    files = log_files(log_file)
    assert len(files) < 500  # nothing was deleted
    errors = [entry["error"] for path in files for entry in log_entries(path)]
    assert sorted(errors) == sorted(f"entry {t}-{i}" for t in range(8) for i in range(25))


def banner_page(log_file, entries=(), attempts=None):
    """Dashboard HTML and its banner text after writing log entries (oldest first) and attempts."""
    log_file.parent.mkdir(parents=True)
    log_file.write_text("".join(json.dumps(entry) + "\n" for entry in entries))
    if attempts is not None:
        attempts_file(log_file).parent.mkdir(parents=True, exist_ok=True)
        attempts_file(log_file).write_text(json.dumps(attempts))
    _, client = make_client(log_file)
    html = client.get("/").get_data(as_text=True)
    match = re.search(r'<p class="error" role="alert">(.*?)</p>', html, re.DOTALL)
    return html, match.group(1) if match else ""


def list_entry(outcome, time="2026-01-01T00:00:00+00:00"):
    entry = {"time": time, "operation": "list_domains", "status": 200, "outcome": outcome}
    if outcome == "ok":
        return {**entry, "checked": 3, "expired": 0}
    return {**entry, "status": 500, "error": "CertCentral said boom"}


def test_no_banner_without_log_or_attempts(log_file, calls):
    html, _ = banner_page(log_file)

    assert "resubmit limit and" not in html
    assert "The last check failed" not in html
    assert 'href="#recent-api-calls"' not in html
    assert 'id="recent-api-calls"' in html


def test_no_banner_after_ok_check_below_limit(log_file, calls):
    html, _ = banner_page(log_file, [list_entry("ok")], {"a.example": 9})

    assert "resubmit limit and" not in html
    assert "The last check failed" not in html
    assert 'href="#recent-api-calls"' not in html


def test_banner_counts_domains_at_resubmit_limit(log_file, calls):
    attempts = {"a.example": 10, "b.example": 12, "c.example": 3}
    html, banner = banner_page(log_file, [list_entry("ok")], attempts)

    assert "2 domains reached the resubmit limit and are being skipped" in banner
    assert 'href="#recent-api-calls"' in banner
    assert "The last check failed" not in html
    assert not any(name in banner for name in attempts)


def test_banner_singular_resubmit_limit(log_file, calls):
    _, banner = banner_page(log_file, attempts={"a.example": 10})

    assert "1 domain reached the resubmit limit and is being skipped" in banner
    assert "a.example" not in banner


def test_banner_shows_failed_last_check(log_file, calls):
    html, banner = banner_page(log_file, [list_entry("error")])

    assert "The last check failed" in banner
    assert 'href="#recent-api-calls"' in banner
    assert "CertCentral said boom" not in banner
    assert KEY not in html
    assert "resubmit limit and" not in html


def test_banner_shows_both_messages(log_file, calls):
    _, banner = banner_page(log_file, [list_entry("error")], {"a.example": 10, "b.example": 11})

    assert "2 domains reached the resubmit limit and are being skipped" in banner
    assert "The last check failed" in banner


def test_banner_clears_after_later_ok_check(log_file, calls):
    entries = [list_entry("error"), list_entry("ok", time="2026-01-02T00:00:00+00:00")]
    html, _ = banner_page(log_file, entries)

    assert "The last check failed" not in html
    assert 'href="#recent-api-calls"' not in html
