# Roadmap

Where Fairwarn is headed. This is a direction, not a promise: plans change as people use the tool and tell me what they need. Every 0.x release is a pre-release on GitHub; 1.0.0 is the first stable one.

Fairwarn stays passive at every step. It reads what a site already serves to any visitor and never guesses paths or probes for weaknesses.

## Shipped

- **0.1:** The CLI. Fourteen passive checks across DNS, TLS and HTTP, a plain-English HTML report with a quote table, JSON output, and `--fail-on` for CI.
- **0.2:** Re-scan diffs that show what a client fixed and what remains. Agency branding on reports. Optional bring-your-own AI that adds plain-English context without changing any finding.
- **0.3:** More checks (CAA, DNSSEC, Permissions-Policy, subresource integrity, insecure forms, outdated CMS versions). Batch scans for many sites at once. Optional PDF export.
- **0.4:** Public source under AGPL-3.0-or-later. Custom check packs. A multi-arch Docker image. Docs at [fairwarn.org](https://fairwarn.org).

## Next

- Fixes from real scans: clearer wording when a firewall blocks the scan, better handling of expired certificates and redirect edge cases.
- Feedback from people using it on real client sites. If something in a report confused you or a client, [open an issue](https://github.com/Fairwarn/fairwarn/issues/new/choose).

## 1.0

- A stable JSON schema, CLI flags and exit codes that follow semantic versioning, so scripts and CI jobs don't break between releases.
- A final security review before the release.

## After 1.0

- A self-hostable web app, also under AGPL-3.0-or-later: shareable report links for clients, scan history and before-and-after views.
- Scheduled passive re-scans that warn you when a client's site drifts, with a short monthly summary you can send them.

## How to help

Check ideas are welcome through the [check proposal](https://github.com/Fairwarn/fairwarn/issues/new?template=check_proposal.yml) template, and false results through [false result](https://github.com/Fairwarn/fairwarn/issues/new?template=false_result.yml). Every new check has to stay passive and cite its source.
