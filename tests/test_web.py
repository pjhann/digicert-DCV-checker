import io
import json
from http.client import IncompleteRead
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlparse

import pytest

from dcv_checker import certcentral
from dcv_checker.web import create_app

KEY = "test-secret-key-value"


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
    # Keep the settings file under tmp_path so no test writes data/ in the repo.
    settings_file = log_file.parent.parent / "data" / "settings.json"
    return {"DCV_LOG_FILE": str(log_file), "DCV_SETTINGS_FILE": str(settings_file), **extra}


def make_client(log_file, key=KEY):
    app = create_app(config(log_file, DIGICERT_API_KEY=key))
    return app, app.test_client()


def post_check(app, client):
    return client.post("/check", data={"csrf_token": app.config["CSRF_TOKEN"]})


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
    assert "Check now" in html
    assert "No API calls yet" in html
    assert 'aria-current="page"' in html
    assert '<a href="/" aria-current="page">Dashboard</a>' in html
    assert '<a href="/settings">Settings</a>' in html
    assert "Last check" in html
    assert "No completed check yet" in html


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
        offset = int(parse_qs(urlparse(request.full_url).query)["offset"][0])
        return FakeResponse(json.dumps(pages[offset]).encode())

    calls.handler = handler
    app, client = make_client(log_file)

    response = post_check(app, client)

    assert response.status_code == 303
    assert len(calls) == 2
    [entry] = log_entries(log_file)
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
    app = create_app(config(log_file, DIGICERT_API_KEY=key, DIGICERT_API_URL=url))
    client = app.test_client()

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
    calls.handler = lambda request: FakeResponse(json.dumps(page).encode())
    app, client = make_client(log_file)

    post_check(app, client)

    [entry] = log_entries(log_file)
    assert entry["expired"] == 2
    assert entry["expired_domains"] == ["a.example", "c.example"]
    assert "b.example" not in log_file.read_text()
    html = client.get("/").get_data(as_text=True)
    assert "Checked 3 domains, 2 expired" in html
    assert "<li>a.example</li>" in html
    assert "<li>c.example</li>" in html
    assert "b.example" not in html


def test_check_without_expired_shows_none(log_file, calls):
    page = {"domains": [domain()], "page": {"total": 1}}
    calls.handler = lambda request: FakeResponse(json.dumps(page).encode())
    app, client = make_client(log_file)

    post_check(app, client)

    assert log_entries(log_file)[0]["expired_domains"] == []
    assert "No expired domains" in client.get("/").get_data(as_text=True)


def test_last_check_renders_old_entry_without_names(log_file):
    log_file.parent.mkdir(parents=True)
    old = {"time": "2026-01-01T00:00:00+00:00", "operation": "list_domains", "status": 200}
    log_file.write_text(json.dumps({**old, "outcome": "ok", "checked": 5, "expired": 1}) + "\n")
    _, client = make_client(log_file)

    html = client.get("/").get_data(as_text=True)

    assert "2026-01-01 00:00:00 UTC: 5 checked, 1 expired" in html
    assert "No expired domains" not in html
    assert "No completed check yet" not in html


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


def post_settings(app, client, **data):
    return client.post("/settings", data={"csrf_token": app.config["CSRF_TOKEN"], **data})


def test_settings_page_defaults(log_file):
    _, client = make_client(log_file, key=None)

    response = client.get("/settings")

    html = response.get_data(as_text=True)
    assert response.status_code == 200
    assert '<input type="password" id="api_key" name="api_key" value=""' in html
    assert 'type="number" id="check_interval_days" name="check_interval_days"' in html
    assert 'value="2"' in html
    assert "API key: not set" in html
    assert 'type="hidden" name="csrf_token"' in html
    assert '<a href="/settings" aria-current="page">Settings</a>' in html
    assert '<a href="/">Dashboard</a>' in html


def test_settings_save_stores_key_without_showing_it(log_file, settings_file):
    app, client = make_client(log_file, key=None)

    response = post_settings(app, client, api_key=" abc123 ", check_interval_days="7")

    assert response.status_code == 303
    assert response.headers["Location"] == "/settings"
    assert "abc123" not in response.get_data(as_text=True)
    assert json.loads(settings_file.read_text()) == {"api_key": "abc123", "check_interval_days": 7}
    html = client.get("/settings").get_data(as_text=True)
    assert "Settings saved" in html
    assert "API key: set" in html
    assert 'value="7"' in html
    assert "abc123" not in html
    html = client.get("/").get_data(as_text=True)
    assert "API key: set" in html
    assert "abc123" not in html
    assert not log_file.exists()


def test_settings_blank_key_keeps_saved_key(log_file, settings_file):
    app, client = make_client(log_file)
    post_settings(app, client, api_key="abc123", check_interval_days="7")

    assert post_settings(app, client, api_key="  ", check_interval_days="3").status_code == 303

    assert json.loads(settings_file.read_text()) == {"api_key": "abc123", "check_interval_days": 3}


@pytest.mark.parametrize("saved", [False, True])
@pytest.mark.parametrize("interval", ["0", "366", "abc", ""])
def test_settings_rejects_bad_interval(log_file, settings_file, interval, saved):
    app, client = make_client(log_file)
    if saved:
        post_settings(app, client, api_key="abc123", check_interval_days="7")
    before = settings_file.read_text() if saved else None

    response = post_settings(app, client, api_key="new-key-value", check_interval_days=interval)

    html = response.get_data(as_text=True)
    assert response.status_code == 400
    assert "Check interval must be a whole number from 1 to 365" in html
    assert "new-key-value" not in html
    assert "abc123" not in html
    if saved:
        assert settings_file.read_text() == before
    else:
        assert not settings_file.exists()


@pytest.mark.parametrize("data", [{}, {"csrf_token": "wrong"}])
def test_settings_rejects_bad_csrf_token(log_file, settings_file, data):
    _, client = make_client(log_file)

    response = client.post("/settings", data={**data, "api_key": "k", "check_interval_days": "5"})

    assert response.status_code == 403
    assert not settings_file.exists()


def test_saved_key_overrides_env_key(log_file, calls):
    seen = []

    def handler(request):
        seen.append(request.get_header("X-dc-devkey"))
        return FakeResponse(json.dumps({"domains": [], "page": {"total": 0}}).encode())

    calls.handler = handler
    app, client = make_client(log_file, key="env-key")
    post_settings(app, client, api_key="other-key", check_interval_days="2")

    post_check(app, client)

    assert seen == ["other-key"]
    assert "other-key" not in log_file.read_text()
    assert "other-key" not in client.get("/").get_data(as_text=True)


def test_corrupt_settings_file_uses_defaults(log_file, settings_file):
    settings_file.parent.mkdir(parents=True)
    settings_file.write_text("not json")
    _, client = make_client(log_file, key=None)

    html = client.get("/settings").get_data(as_text=True)

    assert "API key: not set" in html
    assert 'value="2"' in html
