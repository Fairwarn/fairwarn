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

## Saved reports

`--format json` writes a saved report with the scan fields plus `schema_version`,
`check_coverage`, and, when a comparison ran, `comparison`. `check_coverage` records one
assessment per check: the check revision, whether the predicate ran (`assessed`,
`skipped`, or `error`), and a fixed reason code when it did not. Keep saved reports;
they are the input for comparisons.

## Compare a follow-up scan

```sh
fairwarn scan https://example.com --baseline before.json --format json --output after.json
fairwarn diff before.json after.json --output changed.html
fairwarn diff before.json after.json --format json --fail-on medium
```

`scan --baseline` collects a fresh scan and compares it against a saved report in one
step. `diff` compares two saved reports offline; it makes no network requests. Both
commands need the same requested target. Mismatched landing URLs exit 2.

A finding is `Fixed` only when the later report proves the check ran and found nothing.
Otherwise the entry is `Could not verify` with the reason: for two v0.1 reports (which
have no per-check coverage), a missing finding is never claimed as fixed. `Remaining`
means both reports have the finding; `New` needs proof the earlier scan assessed the
check cleanly. `--fail-on` still looks only at the current findings, including ones
whose comparison state is uncertain.

Reports before 0.2 load as before: same fields, no schema or coverage keys. A diff of
two such reports adds only the `comparison` block to the later report's JSON.
