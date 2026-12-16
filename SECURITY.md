# Security Policy

## Reporting a vulnerability

If you find a security issue in Fairwarn, please report it privately through GitHub's security advisory flow on the `Fairwarn/fairwarn` repository.

Include a short description of the issue, steps to reproduce it, and the impact you see. Do not open a public issue for an unpatched vulnerability.

## Passive-only scope

Fairwarn is designed for passive external checks only. It inspects publicly served DNS, TLS, and HTTP responses without path guessing, wordlists, or active exploitation.

Any code path that adds active probing, brute-forcing, or unauthorized path enumeration is treated as a bug against the project's scope.

See [the threat model](docs/THREAT_MODEL.md) for network, resource, and report risks.
