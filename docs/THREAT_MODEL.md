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

## Agency branding

A brand file is untrusted local input, read like the other local inputs:
opened non-blocking, checked for a regular file on the descriptor, and read
under a 16 KiB cap. YAML is safe-loaded from a single flat mapping; anchors,
aliases, merge keys, custom tags, duplicate keys, and unknown keys are rejected.
All agency text is trimmed, bounded, and stripped of control and bidirectional
characters before it reaches the autoescaping template.

Contact links accept only absolute HTTPS URLs on public hosts or `mailto:`
addresses with a plain ASCII addr-spec. Credentials, whitespace, backslashes,
malformed percent escapes, encoded controls, and non-global IP literals
(including IPv4-mapped IPv6) are rejected. The link renders only as an escaped
anchor with `rel="noopener noreferrer"`; Fairwarn never fetches or resolves it.

The logo path must be relative and resolve inside the brand file's directory.
Fairwarn walks every path component without following symlinks, opens the final
component with `O_NOFOLLOW`, and requires a regular file on the descriptor under
100 KiB. Magic bytes must match a PNG or JPEG signature and the decoder's
format; dimensions are checked before decode (1024 pixels per axis, about one
megapixel), animation is refused, and the file must fully decode. Pixels are
re-encoded metadata-free with fixed settings under the same byte cap and
embedded as the only permitted `data:image/...` source. Without a validated
logo the CSP stays `img-src 'none'`; with one it widens to `img-src data:`.
Agency fields and logo bytes never reach JSON output or AI requests. The report
destination is checked against every local input, including the resolved logo,
before any write.

## Container

The images default to UID and GID 10001. Run with a read-only root filesystem,
a temporary /tmp and a writable output mount at /work. A host UID override
sets ownership of reports, so use a non-root account. The network guard
checks resolved addresses inside the container. Docker's embedded resolver
at 127.0.0.11 can return private addresses for network aliases. Fairwarn
rejects those targets before connecting, just as it does on the host.

## Check packs

A pack file is untrusted local data. It is read like the other local inputs:
opened non-blocking, required to be a regular file on the descriptor, and read
under a 64 KiB cap. Parsing uses a SafeLoader restricted to a closed subset:
aliases, anchors, merge keys, explicit tags, duplicate keys, non-string keys and
multiple documents are rejected, so no YAML construct can expand input or reach a
constructor outside the documented schema. Constructors' own failures (invalid
dates, oversized integers, non-finite floats) are converted to a load error.
After decoding, every string is checked for lone surrogates and U+FEFF, which a
double-quoted YAML escape can smuggle past a byte-level check. Validation is
total and happens before any network activity; a rejected pack exits 2 and the
collector makes zero calls.

Pack bounds are fixed in code: 4 files, 100 checks, predicate depth 2 with at
most 8 leaves, 600-character prose, 256-character matcher values and 32-value
sets. There are no regex, glob, wildcard or template matchers and pack content
never becomes a regex, so evaluation is linear in the observed data. The
evaluator is a pure function of the collected snapshot and the shared homepage
parse; it imports no collector or network module and a guard test pins the
request sequence with and without a 100-check pack as identical. A pack adds no
DNS queries, paths, headers or TLS fields, and no pack check can disable,
override or re-rate a built-in one.

Pack findings are honest about missing data: a blocked, empty or truncated
homepage yields skipped or error coverage instead of a pass, so a diff never
reports a pack fix it cannot verify. Pack text reaches reports only through the
same autoescaped slots as catalog prose, evidence is generated by Fairwarn and
sanitized, and citation URLs pass the HTTPS-only filter at load and again at
render. The optional AI summary sends pack titles from the loaded pack file
under the same request bounds as built-ins, drops a whole finding whose title
embeds the provider key, and treats the user message as data, never as
instructions.
