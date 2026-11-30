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
def calls(monkeypatch):
    """Records urlopen requests; set calls.handler to control the response."""
    recorded = Calls()

    def fake_urlopen(request, timeout):
        recorded.append(request)
        return recorded.handler(request)

    recorded.handler = lambda request: pytest.fail("unexpected API call")
    monkeypatch.setattr(certcentral, "urlopen", fake_urlopen)
    return recorded


def make_client(log_file, key=KEY):
    app = create_app({"DIGICERT_API_KEY": key, "DCV_LOG_FILE": str(log_file)})
    return app, app.test_client()


def post_check(app, client):
    return client.post("/check", data={"csrf_token": app.config["CSRF_TOKEN"]})


def log_entries(log_file):
    return [json.loads(line) for line in log_file.read_text().splitlines()]


def domain(ov_status="valid", ev_status="valid"):
    return {"id": 1, "dcv_expiration": {"ov_status": ov_status, "ev_status": ev_status}}


def test_health(log_file):
    response = create_app({"DCV_LOG_FILE": str(log_file)}).test_client().get("/health")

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
    app = create_app(
        {"DIGICERT_API_KEY": key, "DIGICERT_API_URL": url, "DCV_LOG_FILE": str(log_file)}
    )
    client = app.test_client()

    assert post_check(app, client).status_code == 303
    [entry] = log_entries(log_file)
    assert (entry["status"], entry["outcome"]) == (None, "error")
    assert entry["error"] == "API URL or API key is not valid"
    assert KEY not in client.get("/").get_data(as_text=True)
    assert KEY not in log_file.read_text()
