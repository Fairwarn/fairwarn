import argparse
import os
import sys
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import cast

from fairwarn import __version__
from fairwarn.ai import (
    build_ai_summary,
    load_ai_settings,
    normalize_business_type,
    request_ai,
)
from fairwarn.branding import BrandInputs, BrandProfile, load_brand_inputs
from fairwarn.checks.registry import ACTIVE_REVISIONS, evaluate_checks, load_catalog
from fairwarn.collector import collect_snapshot
from fairwarn.comparison import compare_reports, requested_key, requested_target_key
from fairwarn.errors import AiUnavailableError, FairwarnError, ReportInputError
from fairwarn.models import SEVERITY_RANK, Finding, PriceCard, ScanReport, Severity
from fairwarn.output import write_report
from fairwarn.outreach import write_outreach
from fairwarn.pricing import build_quote, load_price_card
from fairwarn.render.html_report import render_html
from fairwarn.render.json_report import render_json
from fairwarn.report_input import load_report

_PASSIVE_NOTICE = "This passive scan inspected public DNS, TLS and homepage responses only."
_NOT_CHECKED = (
    "Subresources were not fetched and JavaScript was not executed.",
    "Login tests, hidden-path probing and exploitation were not performed; "
    "these require an authorized active test.",
)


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
    scan.add_argument("--baseline", type=Path, help="Compare against a saved Fairwarn JSON report.")
    scan.add_argument(
        "--ai",
        action="store_true",
        help="Send the target host, finding summary, warning codes and optional business type "
        "to your provider. Review generated text before sharing.",
    )
    scan.add_argument(
        "--ai-base-url",
        help="Override FAIRWARN_AI_BASE_URL. Local Ollama and LM Studio must listen on "
        "IPv4 127.0.0.1. For HTTPS set FAIRWARN_AI_API_KEY in the environment.",
    )
    scan.add_argument("--ai-model", help="Override FAIRWARN_AI_MODEL.")
    scan.add_argument("--business-type", help="Optional business type to send with --ai.")
    scan.add_argument(
        "--outreach-output", type=Path, help="Write a new plain-text draft with --ai."
    )
    scan.add_argument(
        "--brand",
        type=Path,
        help="Agency YAML with name, contact link, optional logo and footer for HTML output.",
    )
    diff = commands.add_parser("diff", help="Compare two saved Fairwarn JSON reports.")
    diff.add_argument("before")
    diff.add_argument("after")
    diff.add_argument("--format", choices=("html", "json"), default="html")
    diff.add_argument("--output")
    diff.add_argument("--prices", type=Path)
    diff.add_argument("--fail-on", choices=("low", "medium", "high"))
    diff.add_argument(
        "--brand",
        type=Path,
        help="Agency YAML with name, contact link, optional logo and footer for HTML output.",
    )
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
        if args.command == "diff":
            return _run_diff(args)
        return _run_scan(args)
    except (FairwarnError, OSError) as exc:
        print(f"fairwarn: {exc}", file=sys.stderr)
        return 2


def _run_diff(args: argparse.Namespace) -> int:
    if args.format == "json" and args.brand is not None:
        raise FairwarnError("--brand requires --format html")
    before_path, after_path = Path(args.before), Path(args.after)
    before, after = load_report(before_path), load_report(after_path)
    if before_path.resolve() == after_path.resolve() or (
        before.scanned_at_utc == after.scanned_at_utc
        and requested_key(before) == requested_key(after)
    ):
        _warn("both diff inputs represent the same scan")
    card = _load_prices(args.prices) if args.prices else None
    branded = load_brand_inputs(args.brand) if args.brand else None
    comparison = compare_reports(before, after, ACTIVE_REVISIONS)
    quote = build_quote(after.findings, card) if card else after.quote
    current = replace(after, quote=quote, comparison=comparison)
    destination = _destination(args)
    _refuse_output_collision(destination, _input_paths(args, branded), branded)
    write_report(destination, _render(args, current, brand=branded.profile if branded else None))
    return int(_breached(current.findings, args.fail_on))


def _run_scan(args: argparse.Namespace) -> int:
    if args.format == "json" and args.brand is not None:
        raise FairwarnError("--brand requires --format html")
    business_type = _validate_ai_flags(args)
    branded = load_brand_inputs(args.brand) if args.brand else None
    brand = branded.profile if branded else None
    baseline = load_report(args.baseline) if args.baseline else None
    card = _load_prices(args.prices) if args.prices else None
    if baseline is not None and requested_key(baseline) != requested_target_key(args.url):
        raise ReportInputError("comparison targets differ (requested URL)")
    destination = _destination(args)
    _refuse_output_collision(destination, _input_paths(args, branded), branded)
    snapshot = collect_snapshot(args.url)
    run = evaluate_checks(snapshot)
    findings = run.findings
    report = ScanReport(
        __version__,
        snapshot.target_input,
        snapshot.https.final_url
        or (snapshot.http_probe.final_url if snapshot.http_probe else None),
        snapshot.scanned_at_utc,
        _PASSIVE_NOTICE,
        _NOT_CHECKED,
        snapshot.collection_warnings,
        findings,
        build_quote(findings, card) if card else None,
        schema_version=2,
        check_coverage=run.check_coverage,
    )
    if baseline is not None:
        comparison = compare_reports(baseline, report, ACTIVE_REVISIONS)
        report = replace(report, comparison=comparison)
    outreach = _outreach_destination(args, destination, branded) if args.outreach_output else None
    ai_text = None
    if args.ai and (args.format == "html" or outreach is not None):
        try:
            settings = load_ai_settings(args.ai_base_url, args.ai_model)
            summary = build_ai_summary(report, business_type, outreach=outreach is not None)
            ai_text = request_ai(settings, summary)
        except AiUnavailableError as exc:
            _warn(str(exc))
    context = ai_text.business_context if ai_text is not None else None
    write_report(destination, _render(args, report, ai_context=context, brand=brand))
    if outreach is not None and ai_text is not None and ai_text.outreach is not None:
        try:
            write_outreach(outreach, report, ai_text.outreach)
        except (OSError, ValueError):
            _warn("outreach draft could not be written")
    return int(_breached(findings, args.fail_on))


def _validate_ai_flags(args: argparse.Namespace) -> str | None:
    options = (args.ai_base_url, args.ai_model, args.business_type, args.outreach_output)
    if not args.ai and any(option is not None for option in options):
        raise FairwarnError("AI settings and outreach require --ai")
    if args.outreach_output == Path("-"):
        raise FairwarnError("--outreach-output requires a file path")
    if args.ai and args.format == "json" and args.outreach_output is None:
        raise FairwarnError("--ai with JSON requires --outreach-output")
    if args.business_type is not None:
        return normalize_business_type(args.business_type)
    return None


def _outreach_destination(
    args: argparse.Namespace, destination: str, branded: BrandInputs | None
) -> Path | None:
    outreach: Path = args.outreach_output
    report_path = None if destination == "-" else Path(destination)
    try:
        _refuse_output_collision(
            str(outreach), (*_input_paths(args, branded), report_path), branded
        )
        outreach.lstat()
    except FileNotFoundError:
        return outreach
    except (FairwarnError, OSError, ValueError):
        pass
    _warn("outreach draft could not be written")
    return None


def _load_prices(path: Path) -> PriceCard:
    card = load_price_card(path)
    valid = {check.fix_package for check in load_catalog().values()}
    unknown = card.packages.keys() - valid
    if unknown:
        keys = ", ".join(repr(key) for key in sorted(unknown))
        _warn(
            f"unrecognized price package IDs: {keys}. Valid package IDs: {', '.join(sorted(valid))}"
        )
    return card


def _warn(message: str) -> None:
    print(f"fairwarn: warning: {message}", file=sys.stderr)


def _destination(args: argparse.Namespace) -> str:
    if args.output is not None:
        return cast(str, args.output)
    return "fairwarn-report.html" if args.format == "html" else "-"


def _input_paths(
    args: argparse.Namespace, branded: BrandInputs | None = None
) -> tuple[Path | None, ...]:
    paths = [
        getattr(args, "baseline", None),
        getattr(args, "before", None),
        getattr(args, "after", None),
        args.prices,
    ]
    if branded is not None:
        paths.extend(branded.paths)
    return tuple(paths)


def _render(
    args: argparse.Namespace,
    report: ScanReport,
    *,
    ai_context: str | None = None,
    brand: BrandProfile | None = None,
) -> str:
    if args.format == "html":
        return render_html(report, ai_context=ai_context, brand=brand)
    return render_json(report)


def _breached(findings: Sequence[Finding], fail_on: Severity | None) -> bool:
    return bool(
        fail_on and any(SEVERITY_RANK[f.severity] >= SEVERITY_RANK[fail_on] for f in findings)
    )


def _refuse_output_collision(
    destination: str, inputs: Sequence[Path | None], branded: BrandInputs | None = None
) -> None:
    """Refuse a report destination that would clobber a local input file."""
    if destination == "-":
        return
    target = Path(destination)
    try:
        target_stat = os.stat(target)
    except OSError:
        target_stat = None
    target_real = os.path.realpath(target)
    for source in inputs:
        if source is None:
            continue
        if os.path.realpath(source) == target_real:
            raise FairwarnError(f"output {destination} would overwrite input {source}")
        try:
            source_stat = os.stat(source)
        except OSError:
            continue
        if target_stat is not None and os.path.samestat(source_stat, target_stat):
            raise FairwarnError(f"output {destination} would overwrite input {source}")
    if target_stat is None or branded is None:
        return
    # The retained identities are the files actually read; a swapped name or a
    # stale hard link cannot hide a collision from them.
    target_identity = (target_stat.st_dev, target_stat.st_ino)
    for source, identity in zip(branded.paths, branded.identities, strict=True):
        if target_identity == identity:
            raise FairwarnError(f"output {destination} would overwrite input {source}")


if __name__ == "__main__":
    raise SystemExit(main())
