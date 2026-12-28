<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/banner-light.png">
  <img alt="Fairwarn — Passive external exposure reports for web domains" src="docs/assets/banner-dark.png" width="100%">
</picture>

<p>
  <a href="https://pypi.org/project/fairwarn/"><img alt="PyPI" src="https://img.shields.io/pypi/v/fairwarn?style=flat-square&color=f59e0b&labelColor=0f172a"></a>
  <a href="https://pypi.org/project/fairwarn/"><img alt="Python 3.11+" src="https://img.shields.io/pypi/pyversions/fairwarn?style=flat-square&color=1e293b&labelColor=0f172a"></a>
  <a href="LICENSE"><img alt="AGPL-3.0-or-later" src="https://img.shields.io/badge/license-AGPL--3.0--or--later-1e293b?style=flat-square&labelColor=0f172a"></a>
</p>

<p>
  <strong>Strictly passive website security reports for developers, freelancers, and agencies.</strong><br>
  27 deterministic checks · OWASP, RFC &amp; CWE citations · Zero-JS HTML, PDF &amp; JSON · Before/after diffs
</p>

<p>
  <a href="https://fairwarn.org">Docs</a> ·
  <a href="ROADMAP.md">Roadmap</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#passive-only-guarantee">Passive Guarantee</a> ·
  <a href="#what-it-checks">27 Checks</a> ·
  <a href="#client-deliverables">Deliverables</a> ·
  <a href="#exit-codes">Exit Codes</a>
</p>

</div>

> **Part of the [Fairwarn](https://github.com/Fairwarn) suite:** `fairwarn` is stable at `v0.4.0`. For zero-public-port, Tailscale-only VPS hardening, see the flagship CLI [**Fairtail**](https://github.com/Fairwarn/fairtail) (MIT).

---

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/report-preview-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/report-preview-light.png">
  <img alt="Fairwarn zero-JS HTML report preview showing severity summary, executive takeaway, and plain-English finding card" src="docs/assets/report-preview-dark.png" width="100%">
</picture>

<p align="center">
  <em>Actual Fairwarn zero-JS HTML report rendered offline — automatic Light/Dark mode, optional studio branding, remediation quote table, and OWASP/RFC/CWE citations.</em>
</p>

## Quickstart

Requires **Python 3.11+**. Run directly with [`uv`](https://docs.astral.sh/uv/) or install from PyPI:

```sh
# Scan one site (writes fairwarn-report.html)
uvx fairwarn scan https://example.com

# Or install and attach a studio brand + price card
pip install fairwarn
fairwarn scan https://example.com --brand studio.yaml --prices prices.yaml --output report.html
```

Common workflows:

```sh
# Structured JSON for CI gates or baseline diffs
fairwarn scan https://example.com --format json --output before.json --fail-on high

# Offline before/after diff (proves which findings are actually fixed)
fairwarn diff before.json after.json --output changed.html

# Batch scan a client list into one folder + summary index.html
fairwarn batch clients.txt --out-dir reports/ --brand studio.yaml --prices prices.yaml
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/how-it-works-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/how-it-works-light.svg">
  <img alt="Fairwarn passive pipeline: 1 domain or list to DNS/TLS/homepage GET to 27 cited checks to HTML, PDF, and JSON client reports" src="docs/assets/how-it-works-dark.svg" width="100%">
</picture>

## Docker

Use a versioned tag for Linux on amd64 or arm64. The core image runs HTML
and JSON reports. Choose the `-pdf` tag for PDF output. There's no `latest`
tag. To save a report under your own user ID, create the output directory
before mounting it.

```sh
mkdir -p out
docker run --rm --read-only --tmpfs /tmp:noexec,nosuid,size=64m \
  --cap-drop=ALL --security-opt=no-new-privileges:true \
  -u "$(id -u):$(id -g)" -v "$PWD/out:/work:rw" \
  ghcr.io/fairwarn/fairwarn:0.4.0-pdf scan https://example.com --format pdf --output report.pdf
```

For a batch, put one URL per line in `in/clients.txt`. Mount the input
directory read-only and create a separate directory for the reports.

```sh
mkdir -p out/reports
docker run --rm --read-only --tmpfs /tmp:noexec,nosuid,size=64m \
  --cap-drop=ALL --security-opt=no-new-privileges:true \
  -u "$(id -u):$(id -g)" -v "$PWD/in:/in:ro" -v "$PWD/out:/work:rw" \
  ghcr.io/fairwarn/fairwarn:0.4.0 batch /in/clients.txt --out-dir /work/reports
```

Verify the image's build provenance with GitHub CLI. Replace `X.Y.Z` with
the exact tag you use, including the suffix for PDF.

```sh
gh attestation verify oci://ghcr.io/fairwarn/fairwarn:X.Y.Z --owner Fairwarn
```

## Passive-only guarantee

Fairwarn only reads what a site already exposes in normal public responses and DNS records. Private, loopback, link-local, and reserved IPs are blocked at connection time with pinned DNS resolution.

| Fairwarn reads | Fairwarn never does |
| :--- | :--- |
| Public DNS records (`A`, `AAAA`, `CAA`, `DNSKEY`, `TXT`) | Guess paths, walk wordlists, or crawl links |
| One `GET` to the homepage (plus `http://` redirect probe) | Fetch subresources or execute JavaScript |
| TLS certificate and negotiated protocol version | Brute-force logins, ports, or endpoints |
| Public response headers, cookie flags, and homepage HTML | Send exploit payloads or touch internal hosts |

## What it checks

Fairwarn runs **27 deterministic checks** across four areas. Every report tracks per-check coverage (`assessed`, `skipped`, `error`), so truncated pages or missing DNS answers are reported explicitly instead of silently passing.

| Category | Checks covered |
| :--- | :--- |
| **TLS & HTTPS** | HTTPS availability, HTTP-to-HTTPS redirect, weak TLS versions, expired / expiring / mismatched / untrusted certificates |
| **Headers & Cookies** | HSTS presence & `max-age`, CSP, framing protection (`frame-ancestors` / `X-Frame-Options`), `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, insecure cookie flags (`Secure` / `HttpOnly`), server version header leaks |
| **DNS & Email Auth** | SPF presence & validity, DMARC presence & policy strength, `CAA` from host through registrable domain, registrable-domain `DNSKEY` (DNSSEC) |
| **Homepage & Assets** | Mixed static content, third-party scripts/stylesheets missing Subresource Integrity (SRI), insecure `http://` form actions on HTTPS pages, CMS version exposure, offline outdated/EOL CMS check |

CAA lookups stop at the first answer or error. Each empty response adds one
parent query at most, up to and including the registrable domain, within the
same DNS timeout. The CMS check accepts stock Drupal and Joomla generator
suffixes and still requires an exact version in the bundled table.

## Custom check packs

Agencies can attach their own house rules to any scan without forking the check catalog. Pass one to four declarative YAML files with `--pack` on `scan` or `batch`; every pack check reads only the data the collector already gathered, requests nothing new, and reports its own coverage row so a missing observation never reads as a pass.

```sh
fairwarn scan https://client.example --pack acme.yaml
```

Pack checks use a closed matcher vocabulary (no regex, no globs, no code), appear in HTML, PDF and JSON as **Custom check (namespace)**, round-trip through saved reports and `fairwarn diff` by revision, and can be priced like built-in fix packages. A broken pack is rejected with exit 2 before any network activity. See [docs/packs.md](docs/packs.md) for the format and [`examples/packs/agency-baseline.yaml`](examples/packs/agency-baseline.yaml) for a working three-check pack.

## Client deliverables

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>Branded zero-JS HTML</h3>
      Loads 100% offline with zero JavaScript, strict Content Security Policy, and Light/Dark support. Pass <code>--brand studio.yaml</code> for your studio name, metadata-stripped PNG/JPEG logo, contact CTA, and footer.
    </td>
    <td width="50%" valign="top">
      <h3>Scoped remediation quotes</h3>
      Pass <code>--prices prices.yaml</code> to map findings to your studio's six fix packages (<code>tls-hardening</code>, <code>security-headers</code>, <code>email-auth</code>, <code>dns-hardening</code>, <code>server-hardening</code>, <code>cms-hardening</code>).
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>Batch scanning</h3>
      <code>fairwarn batch clients.txt --out-dir reports/</code> scans up to 100 targets with bounded concurrency (4), per-host/IP pacing (1s), a 3-failure circuit breaker, and an exclusive <code>index.html</code> summary.
    </td>
    <td width="50%" valign="top">
      <h3>Offline PDF export</h3>
      Optional <code>pip install 'fairwarn[pdf]'</code> extra renders branded reports and diffs to PDF offline with external URL fetching disabled. Core installs stay lightweight with zero native deps.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>Before / after diffs</h3>
      <code>fairwarn diff before.json after.json</code> (or <code>scan --baseline</code>) classifies each finding as <code>Fixed</code>, <code>Remaining</code>, <code>New</code>, or <code>Could not verify</code> — never claiming a fix unless the newer scan proves the check ran cleanly.
    </td>
    <td width="50%" valign="top">
      <h3>Optional BYO AI (off by default)</h3>
      Opt in with <code>--ai</code> using any OpenAI-compatible HTTPS API or local <code>127.0.0.1</code> Ollama / LM Studio endpoint to add plain-English business context or an outreach draft. Never alters findings or JSON evidence.
    </td>
  </tr>
</table>

<details>
<summary><strong>Example configs &amp; commands (<code>studio.yaml</code>, <code>prices.yaml</code>, PDF, BYO AI)</strong></summary>

#### `studio.yaml` (`--brand`)
```yaml
name: Studio Nome
contact_url: https://studio.example/contact
cta_label: Book remediation
logo_path: logo.png
footer_text: Studio Nome · Web Security & Maintenance
```
`contact_url` accepts only `https://` public hosts or `mailto:` addresses. Logos must be real PNG or JPEG files up to 100 KiB and 1024 px per axis (metadata-stripped and re-encoded; no SVG or animated images).

#### `prices.yaml` (`--prices`)
```yaml
currency: USD
packages:
  tls-hardening:
    name: HTTPS and TLS hardening
    summary: Fix certificates and redirects.
    price: "250.00"
  security-headers:
    name: Security headers and cookies
    summary: Configure HSTS, CSP, framing, and cookie flags.
    price: "350.00"
```

#### Offline PDF export
```sh
pip install 'fairwarn[pdf]'
fairwarn scan https://example.com --format pdf --brand studio.yaml --prices prices.yaml
fairwarn diff before.json after.json --format pdf --output changed.pdf
```
See the [WeasyPrint native library guide](https://doc.courtbouillon.org/weasyprint/stable/first_steps.html#installation) for OS packages.

#### Optional BYO AI context & outreach
```sh
export FAIRWARN_AI_BASE_URL="http://127.0.0.1:11434/v1"
export FAIRWARN_AI_MODEL="llama3.2"

fairwarn scan https://example.com --ai --business-type "Dental clinic" --outreach-output pitch.txt
```
For HTTPS providers, also set `FAIRWARN_AI_API_KEY`. Provider errors warn on stderr without discarding the deterministic report.

</details>

## Exit codes

| Code | Meaning |
| :---: | :--- |
| `0` | Scan or diff completed cleanly (no `--fail-on` threshold breached) |
| `1` | One or more findings met or exceeded `--fail-on low\|medium\|high` |
| `2` | Invalid arguments, missing PDF extra, collection/batch failure, or target mismatch |

## Development

```sh
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
./scripts/check
```

`./scripts/check` runs `pytest`, `ruff check`, `ruff format --check`, `mypy`, and a wheel/sdist build.

## Contributing and security

See [Contributing](CONTRIBUTING.md) to propose a check or report a false result. Follow the [security policy](SECURITY.md) to report a vulnerability privately.

## License

Licensed under [AGPL-3.0-or-later](LICENSE).
