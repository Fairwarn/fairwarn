# Changelog

All notable changes to Fairwarn are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and version numbers
follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.0] - 2026-12-19

### Added

- A [public roadmap](ROADMAP.md) for upcoming work.

- Versioned core and PDF container images on GHCR for Linux on amd64 and arm64.

- Contribution guidelines, issue forms and a pull request checklist.

- Custom passive check packs: `fairwarn scan` and `fairwarn batch` accept up to four `--pack` YAML files of declarative house rules. Pack checks read only already-collected data with a closed matcher vocabulary, emit `custom-` findings and coverage rows at their own revision, appear as "Custom check (namespace)" in HTML, PDF and JSON, round-trip through `fairwarn diff` by revision, and can be priced like built-in fix packages. A strict loader rejects malformed or oversized packs with exit 2 before any network activity. See `docs/packs.md` and `examples/packs/agency-baseline.yaml`.

### Changed

- When comparing an older report with a new scan, `fairwarn diff` marks a `missing-caa` or `outdated-cms` finding that disappeared as "Could not verify" instead of "Fixed". If both reports have the finding, it stays "Remaining". Both cases give `revision_mismatch` as the reason.
- GitHub Actions now use pinned commit SHAs and per-job permissions. CI checks each pull request commit for a DCO sign-off.
- The core and PDF images now run Python 3.15.

### Fixed

- Recognize stock Drupal and Joomla generator suffixes and check parent CAA records through the registrable domain. Both checks move to revision 2.
- If the HTTPS request times out after a successful TLS handshake, homepage checks now report the read error even if the HTTP probe gets a 403.
- An HTTPS read timeout after a successful TLS handshake now leaves homepage checks incomplete instead of reporting HTTPS as unavailable and falling back to HTTP.
- HTML and PDF reports show the pack's check name for incomplete checks. Saved-report diffs show the check ID once.

## [0.3.1] - 2026-12-18

### Fixed

- `fairwarn batch` no longer marks clean scans `incomplete` on routine conditional skips (`cms_version_unassessed`, `header_absent`), and now fills the batch `index.html` Reason column on genuinely incomplete rows. (#16)
- HTML reports now display neutral check names under "Checks that could not be assessed" instead of positive failure titles. (#16)
- `missing-sri` deduplicates query-stripped resource URLs before capping at 3 evidence lines and appends an overflow count when additional third-party resources lack integrity attributes. (#16)
- Truncated-body page checks now mark truncated protocol-relative `//` URLs unclassifiable, note partial-body sampling on truncated findings, and clarify `truncated_body` skip explanations. (#16)
- `missing-dnssec` copy now states that the registrable domain is derived using the Public Suffix List, and `Referrer-Policy` evaluates the last recognized policy token across comma-separated and repeated headers. (#16)

## [0.3.0] - 2026-12-17

### Added

- Six passive checks: CAA records at the queried host, DNSKEY presence on the
  registrable name, missing Permissions-Policy headers, third-party scripts and
  stylesheets without integrity metadata, HTTP form actions on HTTPS pages, and
  an offline CMS version table that flags outdated or end-of-life generator
  declarations. Reports now show which checks could not complete instead of
  staying silent. (#6)
- `fairwarn batch` scans a local list of sites into one output directory with a
  report per target, a summary index, bounded concurrency and per-destination
  pacing. (#7)
- `--format pdf` for scan and diff behind the optional `fairwarn[pdf]` extra,
  rendered offline with the same branding and quotes as the HTML report. Core
  installs carry no native PDF dependencies and exit 2 with an install hint when
  PDF is requested without the extra. (#8)
- Property tests over the saved-report, brand, cookie, header and homepage
  parsers.
- Dependabot updates for pip and GitHub Actions, plus a weekly `pip-audit` run
  that covers the dev and PDF extras.

## [0.2.1] - 2026-12-17

### Added

- mypy static type checking to `./scripts/check`.

### Fixed

- Findings from the code audit: tighter bounds on collector responses, brand
  files and price cards, stricter URL and header validation, and safer evidence
  handling in the renderers.

## [0.2.0] - 2026-12-17

### Added

- Per-check coverage and report comparison, so a saved scan can be diffed
  against a baseline and checks that could not run are visible in the report. (#2)
- Opt-in AI context and outreach drafts. Off by default, never changes findings. (#3)
- Agency branding with validated logo embedding, a contact link and a report
  footer. (#4)

## [0.1.1] - 2026-12-16

### Fixed

- Homepage assessment and evidence gaps from the site audit: header name
  matching, cookie flag evidence, mixed-content detection and certificate
  expiry reporting.

## [0.1.0] - 2026-12-16

### Added

- First release. Passive external exposure scan of a domain: TLS certificate
  checks, security headers, cookie flags, static mixed content, CMS generator
  exposure, and SPF and DMARC records. HTML and JSON reports with an optional
  price card. Passive only, fully offline quality gate in `./scripts/check`.

[0.4.0]: https://github.com/Fairwarn/fairwarn/compare/v0.3.1...v0.4.0
[0.3.0]: https://github.com/Fairwarn/fairwarn/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/Fairwarn/fairwarn/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/Fairwarn/fairwarn/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/Fairwarn/fairwarn/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/Fairwarn/fairwarn/releases/tag/v0.1.0
