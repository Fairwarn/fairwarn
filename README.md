<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/banner-light.png">
  <img alt="Fairwarn — Passive external exposure reports for web domains" src="docs/assets/banner-dark.png" width="100%">
</picture>

<p align="center">
  <a href="https://pypi.org/project/fairwarn/"><img alt="PyPI" src="https://img.shields.io/pypi/v/fairwarn?style=flat-square&color=0f172a"></a>
  <a href="https://pypi.org/project/fairwarn/"><img alt="Python 3.11+" src="https://img.shields.io/pypi/pyversions/fairwarn?style=flat-square&color=0f172a"></a>
  <a href="LICENSE"><img alt="AGPL-3.0-or-later" src="https://img.shields.io/badge/license-AGPL--3.0--or--later-0f172a?style=flat-square"></a>
</p>

**Fairwarn** checks a domain's public external footprint and generates a client-ready HTML, PDF, or JSON report — with OWASP, RFC, and CWE citations and optional remediation quotes.

Every check is strictly passive. Fairwarn only reads what a site already exposes in normal public responses and DNS records.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/how-it-works-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/how-it-works-light.svg">
  <img alt="Fairwarn passive pipeline: 1 domain or list to DNS/TLS/homepage GET to 27 cited checks to HTML, PDF, and JSON client reports" src="docs/assets/how-it-works-dark.svg" width="100%">
</picture>

## Quickstart

Requires Python 3.11+. Run without installing using [`uv`](https://docs.astral.sh/uv/), or install from PyPI:

```sh
# One-off scan (writes fairwarn-report.html)
uvx fairwarn scan https://example.com

# Install and scan with a studio quote card
pip install fairwarn
fairwarn scan https://example.com --output report.html --prices prices.yaml
```

Common workflows:

```sh
# Save structured JSON for CI or later diffs
fairwarn scan https://example.com --format json --output before.json --fail-on high

# Compare before and after remediation (offline, no network calls)
fairwarn diff before.json after.json --output changed.html

# Scan a list of client domains into one report folder + index.html
fairwarn batch clients.txt --out-dir reports/ --brand studio.yaml --prices prices.yaml
```

## Passive-only guarantee

| Fairwarn reads | Fairwarn never does |
| :--- | :--- |
| Public DNS records (`A`, `AAAA`, `CAA`, `DNSKEY`, `TXT`) | Guess paths, walk wordlists, or crawl links |
| One `GET` to the homepage (plus `http://` redirect probe) | Fetch subresources or execute JavaScript |
| TLS certificate and negotiated protocol version | Brute-force logins, ports, or endpoints |
| Public response headers, cookie flags, and homepage HTML | Send exploit payloads or touch internal hosts |

Private, loopback, link-local, and reserved IPs are blocked at connection time with pinned DNS resolution.

## What it checks

Fairwarn runs 27 deterministic checks across four areas. Every report also records per-check coverage so skipped or truncated checks are shown explicitly instead of silently passing.

| Category | Checks |
| :--- | :--- |
| **TLS & HTTPS** | HTTPS availability, HTTP-to-HTTPS redirect, weak TLS versions, expired/expiring/mismatched/untrusted certificates |
| **Headers & Cookies** | HSTS presence & `max-age`, CSP, framing protection (`frame-ancestors` / `X-Frame-Options`), `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, insecure cookie flags (`Secure` / `HttpOnly`), server header version leaks |
| **DNS & Email Auth** | SPF presence & validity, DMARC presence & policy strength, host-scoped `CAA`, registrable-domain `DNSKEY` (DNSSEC) |
| **Homepage & Assets** | Mixed static content, third-party scripts/stylesheets missing Subresource Integrity (SRI), insecure `http://` form actions on HTTPS pages, CMS version exposure, offline outdated/EOL CMS check |

## Client deliverables

### Branded zero-JS HTML reports

Reports load fully offline with zero JavaScript, strict Content Security Policy, and Light/Dark support. Pass `--brand studio.yaml` to add your studio name, verified PNG/JPEG logo (metadata-stripped and re-encoded), contact CTA, and footer:

```yaml
name: Studio Nome
contact_url: https://studio.example/contact
cta_label: Talk to us
logo_path: logo.png
footer_text: Studio Nome · Porto
```

`contact_url` accepts only `https://` public hosts or `mailto:` addresses. Logos are capped at 100 KiB and 1024 px per axis (no SVG or animated images).

### Optional remediation quotes

Pass `--prices prices.yaml` to attach a scoped quote table mapped to Fairwarn's fix packages (`tls-hardening`, `security-headers`, `email-auth`, `dns-hardening`, `server-hardening`, `cms-hardening`):

```yaml
currency: USD
packages:
  tls-hardening:
    name: HTTPS and TLS hardening
    summary: Fix certificates and redirects.
    price: "250.00"
```

### Offline PDF export

PDF rendering is an optional extra so core installs stay lightweight with zero native dependencies:

```sh
pip install 'fairwarn[pdf]'
fairwarn scan https://example.com --format pdf --brand studio.yaml --prices prices.yaml
fairwarn diff before.json after.json --format pdf --output changed.pdf
```

See the [WeasyPrint native library guide](https://doc.courtbouillon.org/weasyprint/stable/first_steps.html#installation) for OS packages. Fairwarn renders PDFs offline with external URL fetching disabled.

### Batch scanning

`fairwarn batch clients.txt --out-dir reports/` scans up to 100 targets (one URL per line, `#` comments ignored) with bounded concurrency (4 workers), per-host/per-IP spacing (1s), a 3-failure circuit breaker, and an exclusive `index.html` summary. Output directories must already exist and never overwrite existing files.

### Before / after diffs

`fairwarn scan https://example.com --baseline before.json` or offline `fairwarn diff before.json after.json` classifies each finding as `Fixed`, `Remaining`, `New`, or `Could not verify`. A finding is only marked `Fixed` when the newer scan proves that check actually ran and found nothing.

### Optional BYO AI context & outreach

AI is **off by default** and never alters findings, scores, or JSON evidence. Opt in with `--ai` using any OpenAI-compatible HTTPS API or local `127.0.0.1` Ollama / LM Studio endpoint:

```sh
export FAIRWARN_AI_BASE_URL="http://127.0.0.1:11434/v1"
export FAIRWARN_AI_MODEL="llama3.2"

fairwarn scan https://example.com --ai --business-type "Dental clinic" --outreach-output pitch.txt
```

For HTTPS providers, also set `FAIRWARN_AI_API_KEY`. Provider errors warn on stderr without discarding the deterministic report.

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | Scan or diff completed cleanly (no `--fail-on` threshold breached) |
| `1` | One or more findings met or exceeded `--fail-on low\|medium\|high` |
| `2` | Invalid arguments, missing PDF extra, collection/batch failure, or target mismatch |

## Development

Requires Python 3.11 or newer.

```sh
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
./scripts/check
```

`./scripts/check` runs `pytest`, `ruff check`, `ruff format --check`, `mypy`, and a wheel/sdist build.

## License

Licensed under [AGPL-3.0-or-later](LICENSE).
