# Contributing to Fairwarn

PRs that add requests beyond DNS lookups, the homepage GET with its capped redirects, the HTTP probe and the TLS handshake are closed.

## Report a false result

Attach a redacted excerpt from the saved JSON report. Include the check ID, what you expected and what Fairwarn reported. Only share evidence you own or have permission to share. Don't send a URL to someone else's site for a rescan.

For vulnerabilities, follow the [security policy](SECURITY.md).

## Propose a check

Open a check proposal before writing code. Describe the condition that triggers the finding, which collected fields it reads and why it needs no extra requests. Cite a standard or vendor document that supports the recommendation.

Use a unique ID and follow the [catalog](src/fairwarn/checks/catalog.yaml). Include check_name, title, category, severity, whats_wrong, what_could_happen, fix_effort, citations (label and URL) and fix_package. Start at revision 1 in [the registry](src/fairwarn/checks/registry.py). Bump the revision only for incompatible changes to the detection rule. Copy edits keep the same revision. Never reuse a retired ID.

## Test and sign off

Install the development dependencies with `python -m pip install -e '.[dev,pdf]'`. Add a regression test, run `./scripts/check` and confirm it prints `ALL CHECKS PASSED`.

Read the [Developer Certificate of Origin 1.1](https://developercertificate.org/). By signing off, you certify that you have the right to submit the contribution under the project's [AGPL-3.0-or-later license](LICENSE). The same license applies to incoming contributions and distributed code.

Use `git commit -s` for every commit. The `dco` CI check requires a `Signed-off-by:` trailer matching each commit's author email. To fix the latest commit, run `git commit --amend --no-edit -s`. Leave AI attribution trailers out of commit messages.
