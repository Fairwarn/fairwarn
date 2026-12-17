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

## Scan a client list

```sh
fairwarn batch clients.txt --out-dir reports/
fairwarn batch clients.txt --out-dir reports/ --brand studio.yaml --prices prices.yaml --fail-on medium
```

`batch` scans every URL in a UTF-8 text file, one per line, and writes each target's
HTML report plus a summary `index.html` into an existing output directory. Blank
lines and lines starting with `#` are ignored; a leading byte-order mark is
tolerated. Duplicate targets after normalization run once, and their rows link to
the first report. A line whose URL carries credentials (`https://user:pass@example.com`)
is rejected during preflight, before any connection is made.

The output directory must already exist. Fairwarn creates `index.html` and each
`<slug>-<sha256>.html` report exclusively and refuses to replace anything already
there, including the list, brand, logo, and price inputs. Reuse needs a fresh
directory, because an interrupted run can leave the index reservation behind.

Lists are bounded at 100 targets of 2048 bytes each in a 256 KiB file. Up to 4
targets run concurrently, each still bounded by the usual 30-second scan budget,
with the whole run capped at 15 minutes. Connections to the same hostname or IP
address are spaced at least one second apart, including across redirects, and both
handshake attempts of a certificate fallback hold their own spacing. After three
identical consecutive network failures the run stops scheduling new targets and
marks the rest not run. One Ctrl-C stops admission, lets started scans settle, and
still publishes the index.

Exit codes follow a fixed order: 2 when any target failed or did not run, the run
was interrupted, or the index could not be published; otherwise 1 when any written
report breaches `--fail-on`; otherwise 0. A scan that wrote a report with
incomplete check coverage or collection warnings still counts as completed.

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

## Add AI context or draft outreach

AI is off by default. Opt in with `scan --ai` to send the target host, deterministic
finding summary, collection warning codes, and optional `--business-type` to your
OpenAI-compatible provider. Review the generated text before sharing it.

Set `FAIRWARN_AI_BASE_URL` (for example, `https://api.openai.com/v1`) and
`FAIRWARN_AI_MODEL`. `--ai-base-url` and `--ai-model` override those two settings.
For HTTPS providers, set `FAIRWARN_AI_API_KEY` in the environment. Local Ollama or
LM Studio must listen on IPv4 `127.0.0.1`. Use an HTTP base URL with an explicit
port, for example `http://127.0.0.1:11434/v1` for Ollama. Local HTTP omits the key.

```sh
fairwarn scan https://example.com --ai --business-type "Bakery"
fairwarn scan https://example.com --ai --outreach-output pitch.txt
fairwarn scan https://example.com --format json --ai --outreach-output pitch.txt
```

HTML labels the generated business context. JSON stays deterministic and requires
an outreach path when AI is enabled. The optional draft goes into a separate new
file after the report is written. Use an unused path because Fairwarn refuses to
replace an existing draft. Provider and draft failures warn on stderr and leave
the report and its scan exit status available.

## Export a PDF

Install the optional extra with `pip install 'fairwarn[pdf]'` and follow the
[WeasyPrint native library instructions](https://doc.courtbouillon.org/weasyprint/stable/first_steps.html#installation)
for your platform.

```bash
fairwarn scan example.com --format pdf --brand studio.yaml --prices prices.yaml
fairwarn diff before.json after.json --format pdf --output changed.pdf
```

Both commands default to `fairwarn-report.pdf`. Use `--output PATH` to choose a
file or `--output -` to write PDF bytes to stdout. PDF rendering uses local fonts
and the embedded brand logo. Contact and citation links remain clickable.
If the extra or native libraries are missing, Fairwarn exits 2 with an install
hint before reading inputs, collecting scan data, or creating an output file.

## Brand an HTML or PDF report

```sh
fairwarn scan https://example.com --brand studio.yaml
fairwarn diff before.json after.json --brand studio.yaml --output changed.html
```

`--brand` works with HTML and PDF output. Using `--format json --brand` exits 2 before any
scan or file is read. The brand file is a flat UTF-8 YAML mapping:

```yaml
name: Studio Nome
contact_url: https://studio.example/contact
cta_label: Talk to us
logo_path: logo.png
footer_text: Studio Nome · Porto
```

`name` is required (100 characters at most). `contact_url` accepts only absolute
`https://` links to a public host or `mailto:` addresses; `javascript:`, `data:`,
and `http:` links are rejected. `cta_label` (60 characters) needs a contact URL
and defaults to "Contact agency". `logo_path` is a relative path inside the brand
file's directory; the logo must be a real PNG or JPEG up to 100 KiB and 1024
pixels per axis — Fairwarn checks magic bytes and full decodes, strips metadata,
re-encodes the pixels, and embeds them as a data URL. SVG files, animations, and
oversized images are rejected. `footer_text` is one line of up to 240 characters.
A brand with an embedded logo widens the report CSP to `img-src data:`; without
one the CSP stays `img-src 'none'`. Agency text is escaped and never appears in
JSON output or AI requests. The contact link carries `rel="noopener noreferrer"`
and the report still loads fully offline with no JavaScript.
