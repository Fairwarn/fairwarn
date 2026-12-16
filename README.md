# Fairwarn

Fairwarn checks a domain's public external footprint without touching internal paths or running active probes.

## Passive-only guarantee

Fairwarn only reads what a site already exposes in normal public responses and DNS records. It never guesses URLs, walks wordlists, brute-forces endpoints, or sends exploit payloads.

## Development

Requires Python 3.11 or newer.

```sh
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
./scripts/check
```

`./scripts/check` runs `pytest`, `ruff check`, `ruff format --check`, and a package build.

## License

Licensed under [AGPL-3.0-or-later](LICENSE).

## Scan a site

```sh
fairwarn scan https://example.com
fairwarn scan https://example.com --format json --output report.json --fail-on high
fairwarn scan https://example.com --output report.html --prices prices.yaml
fairwarn scan https://example.com --format html --output -
```

HTML defaults to `fairwarn-report.html`; JSON defaults to standard output. The optional
price card maps fix packages to one currency:

```yaml
currency: USD
packages:
  tls-hardening:
    name: HTTPS and TLS hardening
    summary: Fix certificates and redirects.
    price: "250.00"
```

`--fail-on low`, `medium`, or `high` returns exit code 1 when a finding meets the
threshold. Errors return 2. The scan is passive and does not fetch subresources or
execute JavaScript.
