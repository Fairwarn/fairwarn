# Fairwarn

Fairwarn checks a domain's public external footprint without touching internal paths or running active probes.

## Passive-only guarantee

Fairwarn only reads what a site already exposes in normal public responses and DNS records. It never guesses URLs, walks wordlists, brute-forces endpoints, or sends exploit payloads.

## Development

Requires Python 3.11 or newer.

```sh
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
./scripts/check
```

`./scripts/check` runs `pytest`, `ruff check`, `ruff format --check`, and a package build.

## License

Licensed under [AGPL-3.0-or-later](LICENSE).
