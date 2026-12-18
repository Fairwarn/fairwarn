# Custom check packs

Check packs let an operator add house rules to a Fairwarn scan without touching the
built-in catalog. A pack is a declarative YAML file of checks that read only the data
the collector already gathered. `--pack` works on `scan` and `batch`:

```sh
fairwarn scan https://client.example --pack acme.yaml
fairwarn batch clients.txt --out-dir out --pack acme.yaml
```

A pack requests nothing new. It adds no DNS lookups, no new record types, no extra
paths, no request headers and no TLS fields. It is a lens over the same
`PassiveSnapshot` the built-in checks read, and the collector runs exactly as it does
without packs.

## The file

```yaml
fairwarn_pack: 1
namespace: acme
version: "1.2.0"
checks:
  - id: require-xfo-deny
    revision: 1
    check_name: X-Frame-Options value
    title: X-Frame-Options is not DENY
    category: Headers
    severity: low
    confidence: confirmed
    whats_wrong: The homepage sends X-Frame-Options with a value other than DENY.
    what_could_happen: The agency baseline expects pages to refuse all framing.
    fix_effort: Set X-Frame-Options to DENY on the web server. Under an hour.
    fix_package: acme-headers
    citations:
      - label: MDN X-Frame-Options
        url: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Frame-Options
    when:
      all:
        - subject: header
          name: x-frame-options
          matcher: present
        - subject: header
          name: x-frame-options
          matcher: not_equals
          value: DENY
          ignore_case: true
```

A runnable example with three checks lives at `examples/packs/agency-baseline.yaml`.

### Top level

| Key | Rule |
|---|---|
| `fairwarn_pack` | Exactly `1`. |
| `namespace` | 2–24 characters of `[a-z0-9]` starting with a letter, no hyphen, and never `fairwarn`. It must be unique across every `--pack` file in one run. |
| `version` | Up to 32 characters of `[0-9A-Za-z.+-]`, starting with one of `[0-9A-Za-z]`. It is informational and echoed in the report. Quote it: YAML reads `1.2` as a float, which is rejected. |
| `checks` | A list of 1–32 checks. |

The file must hold exactly these keys. Loading uses a strict YAML subset: no aliases,
no anchors, no merge keys (`<<:`), no explicit tags, no duplicate keys and no
non-string keys. One file may be at most 64 KiB, and one run may carry at most 4
`--pack` files and 100 pack checks.

### Check fields

Required: `id`, `revision`, `check_name`, `title`, `category`, `severity`,
`confidence`, `whats_wrong`, `what_could_happen`, `fix_effort`, `fix_package`, `when`.
Optional: `citations`. No other keys.

| Field | Rule |
|---|---|
| `id` | 1–64 characters of `[a-z0-9-]`, starting and ending with `[a-z0-9]`. The full finding ID is `custom-<namespace>-<id>`, at most 96 characters. Duplicate full IDs are a load error. |
| `revision` | An integer from 1 to 10000. Bump it whenever the predicate changes meaning; diff relies on it the same way it relies on built-in revisions. |
| `check_name` | Single line, 1–80 characters. |
| `title` | Single line, 1–120 characters. |
| `category` | Single line, 1–40 characters. |
| `severity` | `low`, `medium` or `high`. |
| `confidence` | `confirmed` or `likely`. |
| `whats_wrong`, `what_could_happen`, `fix_effort` | Up to 600 characters each. Newlines and tabs are allowed. |
| `fix_package` | 1–64 characters of `[a-z0-9-]`, starting with `[a-z0-9]`. Reuse a built-in package ID or mint your own for the quote. |
| `citations` | 0–4 `{label, url}` pairs. Labels are single line, up to 120 characters. URLs are HTTPS with a hostname, no credentials, no whitespace and at most 512 characters. |

Single-line fields reject control characters and bidirectional marks. Pack text never
becomes a regex and is always HTML-escaped in reports.

### Predicates

`when` is a leaf, or a group of leaves. A group holds exactly one key, `all` or `any`,
with a list of 1–8 nodes. Groups nest at most 2 deep, and one predicate may use at
most 8 leaves. There is no `not` group; negation lives in the `not_*` matchers.

Every leaf reads one subject. The `name` column says whether the leaf carries a name
key:

| `subject` | `name` | Values read |
|---|---|---|
| `header` | required, casefolded, 1–64 header-token characters | Each `homepage` response header with that name, edge spaces stripped |
| `cookie_name` | forbidden | The name of each `Set-Cookie` cookie the homepage sent |
| `final_scheme` | forbidden | The scheme of the homepage's final URL (`https` after redirects) |
| `dns` | required: `a`, `aaaa`, `mx`, `txt`, `apex_txt`, `dmarc_txt` or `caa` | That DNS record set from the scan |
| `html_meta` | required, casefolded, no whitespace, 1–64 characters | The `content` of each `<meta name=...>` tag |
| `html_link_rel` | required, casefolded, no whitespace, 1–64 characters | The `href` of each `<link rel~=...>` tag |
| `html_script_src` | forbidden | The `src` of each `<script src=...>` tag |

A leaf also carries a `matcher` and, where required, a `value`:

| `matcher` | `value` | True when | Direction |
|---|---|---|---|
| `present` / `absent` | none | at least one value / none | up / down |
| `equals` / `not_equals` | text, 1–256 chars | a value equals it / none does | up / down |
| `contains` / `not_contains` | text, 1–256 chars | a value contains it / none does | up / down |
| `prefix` / `not_prefix` | text, 1–256 chars | a value starts with it / none does | up / down |
| `suffix` / `not_suffix` | text, 1–256 chars | a value ends with it / none does | up / down |
| `one_of` / `not_one_of` | 1–32 unique strings | a value is in the set / none is | up / down |
| `count_gte` / `count_lte` | integer 0–1000 | the value count compares as asked | up / down |

`ignore_case: true` compares both sides casefolded. It is allowed on the string and
`one_of` matchers only; `present`, `absent`, `count_gte` and `count_lte` reject it even
as `false`.

**Direction** says how a result can move if more of the page were observed. An **up**
matcher can only go from false to true; a **down** matcher can only go from true to
false. Truncated homepages use this: a true up-match stands and a false down-match
stands, and anything else becomes a truncation skip rather than a verdict.

## Coverage and truncation

A pack check reports coverage at its own revision, exactly like a built-in check:

- The predicate holds: one finding, coverage `assessed`.
- The predicate does not hold: coverage `assessed`, no finding. If the homepage
  observation was incomplete (a null landing URL or a fallback probe), an unmatched
  predicate that reads the homepage is demoted to `skipped/missing_observation`
  instead of claiming a pass.
- Data was missing: coverage `skipped` or `error` with the reason —
  `homepage_blocked`, `http_error`, `empty_body`, `truncated_body`, `parse_error`,
  `dns_error`, `no_apex` or `missing_observation`. No finding is emitted.

A missing observation never reads as a pass. A homepage that was blocked or truncated
before the predicate's tags appeared leaves the check unverified, and `fairwarn diff`
then shows *Could not verify* for it, never *Fixed*.

## Reports, diff and pricing

JSON reports list every pack under `packs` with its namespace, version and file
sha256, and mark pack findings with `source: "pack"`. HTML and PDF label them
*Custom check (namespace)* next to the severity pill, on comparison rows and on
incomplete-coverage rows.

`fairwarn diff` compares pack checks by revision, with no `--pack` flag. Two reports
that carry the same check at the same revision compare normally; a revision change
reports *Could not verify*. When a pack's file hash differs between the two reports,
or a pack appears in only one of them, diff prints one warning line and still compares
by revision. Older 0.3.x versions can read v0.4 reports that carry packs.

`build_quote` treats pack `fix_package` values like built-in ones: a package without a
`prices.yaml` entry renders as an unpriced row, and `--prices` may price pack packages
by their ID without an unknown-package warning.

## Optional AI summary

Pack findings go to the opt-in AI provider with the same containment rules as
built-ins, tagged `"source": "pack"`. Titles always come from the loaded pack file,
never from the saved report. If a request would exceed Fairwarn's fixed AI budget,
pack findings are dropped from the end of the summary first and built-ins are never
dropped.

## Loading errors

A pack that fails validation stops the scan before any network activity with exit 2.
The message names the file and the location, for example:

```text
fairwarn: invalid pack acme.yaml: checks[0].when.all[1].value: must be a single-line string of 1 to 256 characters
```

The strict loader rejects YAML aliases, anchors, merge keys, explicit tags, duplicate
keys, non-string keys, lone surrogates and U+FEFF anywhere in decoded strings, files
over 64 KiB, FIFOs, directories and symlinks to non-regular files.
