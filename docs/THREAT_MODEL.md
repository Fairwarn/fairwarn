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
