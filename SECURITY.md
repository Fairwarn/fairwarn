# Security Policy

## Supported versions

Only the latest 0.x minor release line receives security fixes.

## Reporting a vulnerability

[Report a vulnerability privately](https://github.com/Fairwarn/fairwarn/security/advisories/new) through GitHub Private Vulnerability Reporting. I acknowledge reports in the advisory thread within 7 days.

If you can't use GitHub, email [security@fairwarn.org](mailto:security@fairwarn.org) for first contact. I still coordinate fixes in a private GitHub advisory.

Examples include passive boundary violations, cross-site scripting in reports, server-side request forgery through redirects and pack loader escapes.

Include a short description of the issue, steps to reproduce it, and the impact you see. Do not open a public issue for an unpatched vulnerability.

## Passive-only scope

Fairwarn is designed for passive external checks only. It inspects publicly served DNS, TLS, and HTTP responses without path guessing, wordlists, or active exploitation.

Any code path that adds active probing, brute-forcing, or unauthorized path enumeration is treated as a bug against the project's scope.

See [the threat model](docs/THREAT_MODEL.md) for network, resource, and report risks.
