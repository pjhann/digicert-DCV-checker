"""Read-only CertCentral client: counts domains and lists expired validations."""

import json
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


def _get_page(base_url: str, api_key: str, offset: int) -> tuple[dict, int]:
    query = urlencode(
        {"filters[include_validation_reuse_status]": "true", "limit": PAGE_LIMIT, "offset": offset}
    )
    status = None
    try:
        request = Request(f"{base_url.rstrip('/')}/domain?{query}")
        # Unredirected: a redirect to another host must not receive the key.
        request.add_unredirected_header("X-DC-DEVKEY", api_key)
        with urlopen(request, timeout=TIMEOUT) as response:
            status = response.status
            data = json.load(response)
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
    return data, status


def _is_expired(domain: dict) -> bool:
    # List domains: https://dev.digicert.com/en/certcentral-apis/services-api/domains/list-domains.html
    # dcv_expiration.ov_status / ev_status is "expired" when that validation has expired.
    dcv = domain.get("dcv_expiration") or {}
    if not isinstance(dcv, dict):
        raise TypeError
    return "expired" in (dcv.get("ov_status"), dcv.get("ev_status"))


def check_domains(base_url: str, api_key: str) -> tuple[int, list[str], int]:
    """List every domain page by page.

    Returns (checked, names of expired domains in API order, last HTTP status).
    """
    checked = offset = 0
    expired = []
    while True:
        data, status = _get_page(base_url, api_key, offset)
        try:
            domains = data["domains"]
            total = data["page"]["total"]
            if not isinstance(domains, list) or not isinstance(total, int):
                raise TypeError
            for domain in domains:
                if _is_expired(domain):
                    if not isinstance(domain.get("name"), str):
                        raise TypeError
                    expired.append(domain["name"])
        except (KeyError, TypeError, AttributeError):
            raise CheckError("CertCentral returned an unexpected response", status) from None
        checked += len(domains)
        offset += len(domains)
        if not domains or offset >= total:
            return checked, expired, status
