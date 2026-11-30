# DigiCert DCV checker

A small Python web app that runs in Docker. Every two days it checks domain
validation through DigiCert's CertCentral API and resubmits expired domains
with the persistent DCV method.

**Status:** the page at `/` runs a read-only domain validation check on demand
("Check now") and shows recent API calls from the log (`logs/api.log`).
Resubmission and the two-day schedule are not implemented yet.

API documentation: <https://dev.digicert.com/certcentral-apis/>

## Run

```bash
docker build -t dcv-checker .
docker run --rm -p 127.0.0.1:8000:8000 dcv-checker
```

Development setup and checks are in [AGENTS.md](AGENTS.md).
