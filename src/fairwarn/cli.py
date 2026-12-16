import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from fairwarn import __version__
from fairwarn.checks.registry import run_all_checks
from fairwarn.collector import collect_snapshot
from fairwarn.errors import FairwarnError
from fairwarn.models import SEVERITY_RANK, ScanReport
from fairwarn.pricing import build_quote, load_price_card
from fairwarn.render.html_report import render_html
from fairwarn.render.json_report import render_json


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fairwarn", description="Passive external exposure checks for web domains."
    )
    parser.add_argument(
        "--version", action="store_true", help="Print the fairwarn version and exit."
    )
    commands = parser.add_subparsers(dest="command")
    scan = commands.add_parser("scan", help="Scan a public website.")
    scan.add_argument("url")
    scan.add_argument("--format", choices=("html", "json"), default="html")
    scan.add_argument("--output")
    scan.add_argument("--prices", type=Path)
    scan.add_argument("--fail-on", choices=("low", "medium", "high"))
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.version:
        print(f"fairwarn {__version__}")
        return 0
    if args.command is None:
        parser.print_help()
        return 0
    try:
        card = load_price_card(args.prices) if args.prices else None
        snapshot = collect_snapshot(args.url)
        findings = run_all_checks(snapshot)
        report = ScanReport(
            __version__,
            snapshot.target_input,
            snapshot.https.final_url
            or (snapshot.http_probe.final_url if snapshot.http_probe else None),
            snapshot.scanned_at_utc,
            "This passive scan inspected public DNS, TLS and homepage responses only.",
            (
                "Subresources were not fetched and JavaScript was not executed.",
                "Login tests, hidden-path probing and exploitation were not performed; "
                "these require an authorized active test.",
            ),
            snapshot.collection_warnings,
            findings,
            build_quote(findings, card) if card else None,
        )
        output = render_html(report) if args.format == "html" else render_json(report)
        destination = (
            args.output
            if args.output is not None
            else ("fairwarn-report.html" if args.format == "html" else "-")
        )
        if destination == "-":
            sys.stdout.write(output)
        else:
            Path(destination).write_text(output, encoding="utf-8")
    except (FairwarnError, OSError) as exc:
        print(f"fairwarn: {exc}", file=sys.stderr)
        return 2
    return int(
        bool(
            args.fail_on
            and any(SEVERITY_RANK[f.severity] >= SEVERITY_RANK[args.fail_on] for f in findings)
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
