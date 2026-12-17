# Threat model

Fairwarn runs on an operator's machine and contacts public targets. VPN and Tailscale
networks, private services, and cloud metadata endpoints can be reachable from that
machine. The collector rejects non-public addresses, pins connections to validated IPs,
disables proxy environment settings with `trust_env=False`, and restricts ports to 80
and 443. Redirects receive the same validation.

A hostile server can hold connections open or send excessive data. The scan has a
30-second total deadline and caps response bodies at 2 MiB. Requests send
`Accept-Encoding: identity` to avoid decompression expansion. Partial collection is
reported as warnings.

A price card is untrusted local input. YAML is loaded with safe loading and its fields
are validated. Site responses and price-card text can contain HTML or bidirectional
controls. The report escapes text, strips bidi controls from evidence, and uses a meta
Content Security Policy to restrict scripts and network loads. Only HTTPS citations are
linked; target URLs and evidence are displayed as text.

The passive boundary permits DNS, TLS handshakes and the requested homepage and its
redirects. It excludes guessed paths, exploitation, login tests, JavaScript execution and
subresource fetching. An authorized active test is needed to assess those areas.

A future hosted service would need separate infrastructure and security review, including
tenant isolation, egress controls, rate limits, abuse handling and storage protections.

## Optional AI provider

Only an opt-in scan can make a separate POST to an operator-configured provider.
The request contains the normalized target host, a bounded list of catalog finding
titles, IDs and severities, fixed collection reason codes, and an optional
business type. Homepage HTML, raw warnings and evidence stay in the deterministic
scan. The prompt treats the JSON summary as data and requests plain text for
operator review. The response cannot change findings, evidence, prices or status.

HTTPS providers use port 443 and a pinned public address with certificate
verification for the configured host. Mixed public and private DNS answers are
rejected. Local HTTP uses only literal IPv4 loopback, requires an explicit port,
and carries no authorization. The client ignores environment proxies and CA
overrides, declines redirects and retries, and limits the request, response and
elapsed time. Public provider keys come from the environment. Provider failures
use a fixed diagnostic.

Generated context is escaped in its own HTML section. An outreach draft is plain
text and is published separately after the required report. Fairwarn uses an
exclusive, no-follow temporary file with mode `0600` and an atomic hard link that
fails if the destination already exists. A draft publication failure preserves
the deterministic report and its exit status.
