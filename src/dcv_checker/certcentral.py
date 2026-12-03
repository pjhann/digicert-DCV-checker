"""CertCentral client: lists domains with expired or expiring validations and submits them for validation."""

import json
from collections.abc import Collection
from datetime import UTC, datetime, timedelta
from http.client import HTTPException, InvalidURL
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

DEFAULT_API_URL = "https://www.digicert.com/services/v2"
PAGE_LIMIT = 1000
TIMEOUT = 15


class CheckError(Exception):
    """A failed check. The message is a fixed string safe to log and show."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


def _send(url: str, api_key: str, read, body: dict | None = None):
    """Send one request and return (read(response), status). Failures raise CheckError."""
    status = None
    try:
        data = None if body is None else json.dumps(body).encode()
        request = Request(url, data=data)  # urllib sends a POST when data is set
        if data is not None:
            request.add_header("Content-Type", "application/json")
        # Unredirected: a redirect to another host must not receive the key.
        request.add_unredirected_header("X-DC-DEVKEY", api_key)
        with urlopen(request, timeout=TIMEOUT) as response:
            status = response.status
            result = read(response)
    except HTTPError as error:
        if error.code in (401, 403):
            raise CheckError("CertCentral rejected the API key", error.code) from None
        raise CheckError("CertCentral returned an HTTP error", error.code) from None
    except (ValueError, InvalidURL):
        # Before a response: bad URL or a key that is not a valid header value.
        if status is None:
            raise CheckError("API URL or API key is not valid") from None
        raise CheckError("CertCentral returned an unexpected response", status) from None
    except HTTPException:
        raise CheckError("CertCentral returned an unexpected response", status) from None
    except (URLError, TimeoutError, OSError):
        raise CheckError("Could not reach CertCentral") from None
    return result, status


def _get_page(base_url: str, api_key: str, offset: int) -> tuple[dict, int]:
    query = urlencode(
        {
            "filters[include_validation_reuse_status]": "true",
            "include_dcv_expiration_time": "true",
            "limit": PAGE_LIMIT,
            "offset": offset,
        }
    )
    return _send(f"{base_url.rstrip('/')}/domain?{query}", api_key, json.load)


def submit_validation(base_url: str, api_key: str, domain_id: int, types: list[str]) -> int:
    """Submit a domain for validation with persistent DCV. Returns the HTTP status."""
    # Submit for validation: https://dev.digicert.com/en/certcentral-apis/services-api/domains/submit-for-validation.html
    body = {"validations": [{"type": t} for t in types], "dcv_method": "persistent-txt"}
    url = f"{base_url.rstrip('/')}/domain/{domain_id}/validation"
    # The response body (it may hold a DCV token) is neither read nor logged.
    _, status = _send(url, api_key, lambda response: None, body)
    return status


def _expires_by(value, limit: datetime) -> bool:
    if value is None or value == "":
        return False  # no date, for example no EV validation: only the status counts
    if not isinstance(value, str):
        raise TypeError
    moment = datetime.fromisoformat(value)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment <= limit


def _qualifying_types(domain: dict, limit: datetime) -> tuple[list[str], bool]:
    """Return (OV/EV types that are expired or expire by limit, whether any status is expired)."""
    # List domains: https://dev.digicert.com/en/certcentral-apis/services-api/domains/list-domains.html
    # dcv_expiration.ov_status / ev_status is "expired" when that validation has expired;
    # dcv_expiration.ov / ev is its expiration time in UTC with include_dcv_expiration_time=true.
    dcv = domain.get("dcv_expiration") or {}
    if not isinstance(dcv, dict):
        raise TypeError
    expired = {t for t in ("ov", "ev") if dcv.get(f"{t}_status") == "expired"}
    due = {t for t in ("ov", "ev") if _expires_by(dcv.get(t), limit)}
    return [t for t in ("ov", "ev") if t in expired | due], bool(expired)


def check_domains(
    base_url: str, api_key: str, expiration_days: int, excluded: Collection[str] = ()
) -> tuple[int, list[dict], int]:
    """List every domain page by page, skipping names in excluded (lowercase).

    Returns (checked, domains that are expired or expire within expiration_days, in API order
    as {"id", "name", "types", "expired"}, last HTTP status).
    """
    limit = datetime.now(UTC) + timedelta(days=expiration_days)
    checked = offset = 0
    found = []
    while True:
        data, status = _get_page(base_url, api_key, offset)
        try:
            domains = data["domains"]
            total = data["page"]["total"]
            if not isinstance(domains, list) or not isinstance(total, int):
                raise TypeError
            for domain in domains:
                name = domain.get("name")
                if isinstance(name, str) and name.lower() in excluded:
                    continue
                checked += 1
                types, expired = _qualifying_types(domain, limit)
                if types:
                    name, domain_id = domain.get("name"), domain.get("id")
                    if not isinstance(name, str) or not isinstance(domain_id, int):
                        raise TypeError
                    found.append(
                        {"id": domain_id, "name": name, "types": types, "expired": expired}
                    )
        except (KeyError, TypeError, AttributeError, ValueError):
            raise CheckError("CertCentral returned an unexpected response", status) from None
        offset += len(domains)
        if not domains or offset >= total:
            return checked, found, status
