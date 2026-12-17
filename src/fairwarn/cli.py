import argparse
import os
import signal
import sys
import threading
import time
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic
from typing import cast

from fairwarn import __version__
from fairwarn.ai import (
    build_ai_summary,
    load_ai_settings,
    normalize_business_type,
    request_ai,
)
from fairwarn.batch import load_batch_list, run_batch, scan_target
from fairwarn.branding import BrandInputs, BrandProfile, load_brand_inputs
from fairwarn.checks.registry import ACTIVE_REVISIONS, evaluate_checks, load_catalog
from fairwarn.collector import collect_snapshot
from fairwarn.collector.pacing import BatchClock, BatchPacer
from fairwarn.comparison import compare_reports, requested_key, requested_target_key
from fairwarn.errors import AiUnavailableError, FairwarnError, ReportInputError
from fairwarn.models import PriceCard, ScanReport
from fairwarn.output import BatchOutput, ProtectedInput, write_report
from fairwarn.outreach import write_outreach
from fairwarn.pricing import build_quote, load_price_card, load_tracked_price_card
from fairwarn.render.html_report import render_html
from fairwarn.render.json_report import render_json
from fairwarn.render.pdf_report import PdfRenderer, embedded_logo, require_pdf_renderer
from fairwarn.report import breached, build_scan_report
from fairwarn.report_input import load_report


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
    scan.add_argument("--format", choices=("html", "json", "pdf"), default="html")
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
        help="Agency YAML with name, contact link, optional logo and footer for HTML or PDF.",
    )
    diff = commands.add_parser("diff", help="Compare two saved Fairwarn JSON reports.")
    diff.add_argument("before")
    diff.add_argument("after")
    diff.add_argument("--format", choices=("html", "json", "pdf"), default="html")
    diff.add_argument("--output")
    diff.add_argument("--prices", type=Path)
    diff.add_argument("--fail-on", choices=("low", "medium", "high"))
    diff.add_argument(
        "--brand",
        type=Path,
        help="Agency YAML with name, contact link, optional logo and footer for HTML or PDF.",
    )
    batch = commands.add_parser(
        "batch", help="Scan a list of public websites into one report directory."
    )
    batch.add_argument("list", type=Path, help="UTF-8 text file with one target URL per line.")
    batch.add_argument(
        "--out-dir",
        type=Path,
        required=True,
        help="Existing output directory for index.html and the per-target reports.",
    )
    batch.add_argument("--brand", type=Path, help="Agency YAML applied to every HTML report.")
    batch.add_argument("--prices", type=Path)
    batch.add_argument("--fail-on", choices=("low", "medium", "high"))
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
        if args.command == "batch":
            return _run_batch(args)
        if args.command == "diff":
            return _run_diff(args)
        return _run_scan(args)
    except (FairwarnError, OSError) as exc:
        print(f"fairwarn: {exc}", file=sys.stderr)
        return 2


def _run_diff(args: argparse.Namespace) -> int:
    pdf_renderer = require_pdf_renderer() if args.format == "pdf" else None
    if args.format == "json" and args.brand is not None:
        raise FairwarnError("--brand requires --format html or pdf")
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
    write_report(
        destination,
        _render(args, current, brand=branded.profile if branded else None, pdf=pdf_renderer),
    )
    return int(breached(current.findings, args.fail_on))


def _run_scan(args: argparse.Namespace) -> int:
    pdf_renderer = require_pdf_renderer() if args.format == "pdf" else None
    if args.format == "json" and args.brand is not None:
        raise FairwarnError("--brand requires --format html or pdf")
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
    report = build_scan_report(snapshot, run, prices=card)
    findings = report.findings
    if baseline is not None:
        comparison = compare_reports(baseline, report, ACTIVE_REVISIONS)
        report = replace(report, comparison=comparison)
    outreach = _outreach_destination(args, destination, branded) if args.outreach_output else None
    ai_text = None
    if args.ai and (args.format != "json" or outreach is not None):
        try:
            settings = load_ai_settings(args.ai_base_url, args.ai_model)
            summary = build_ai_summary(report, business_type, outreach=outreach is not None)
            ai_text = request_ai(settings, summary)
        except AiUnavailableError as exc:
            _warn(str(exc))
    context = ai_text.business_context if ai_text is not None else None
    write_report(
        destination, _render(args, report, ai_context=context, brand=brand, pdf=pdf_renderer)
    )
    if outreach is not None and ai_text is not None and ai_text.outreach is not None:
        try:
            write_outreach(outreach, report, ai_text.outreach)
        except (OSError, ValueError):
            _warn("outreach draft could not be written")
    return int(breached(findings, args.fail_on))


def _run_batch(args: argparse.Namespace) -> int:
    entries, list_input = load_batch_list(args.list)
    protected = [list_input]
    branded = load_brand_inputs(args.brand) if args.brand else None
    if branded is not None:
        protected.extend(
            ProtectedInput(path.resolve(), identity)
            for path, identity in zip(branded.paths, branded.identities, strict=True)
        )
    card = None
    if args.prices is not None:
        card, prices_path, prices_identity = load_tracked_price_card(args.prices)
        protected.append(ProtectedInput(prices_path, prices_identity))
        _warn_unknown_packages(card)
    clock = BatchClock(monotonic, lambda: datetime.now(UTC), time.sleep)
    cancelled = threading.Event()
    previous_handler = None

    def _interrupt(signum: int, frame: object) -> None:
        cancelled.set()

    try:
        previous_handler = signal.signal(signal.SIGINT, _interrupt)
    except ValueError:
        previous_handler = None
    try:
        with BatchOutput(args.out_dir, tuple(protected)) as output:
            summary = run_batch(
                entries,
                output=output,
                brand=branded.profile if branded else None,
                prices=card,
                fail_on=args.fail_on,
                scanner=scan_target,
                clock=clock,
                pacer=BatchPacer(clock, cancelled),
                cancelled=cancelled,
            )
    except KeyboardInterrupt:
        print("fairwarn: interrupted; the index was not finalized", file=sys.stderr)
        return 2
    finally:
        if previous_handler is not None:
            signal.signal(signal.SIGINT, previous_handler)
    if summary.index_written:
        print(args.out_dir / "index.html")
    elif summary.index_error is not None:
        print(f"fairwarn: {summary.index_error}", file=sys.stderr)
    if cancelled.is_set():
        # A first Ctrl-C that landed during output cleanup or handler
        # restoration still fails the run; the completed index stands.
        return 2
    return summary.exit_code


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
    _warn_unknown_packages(card)
    return card


def _warn_unknown_packages(card: PriceCard) -> None:
    valid = {check.fix_package for check in load_catalog().values()}
    unknown = card.packages.keys() - valid
    if unknown:
        keys = ", ".join(repr(key) for key in sorted(unknown))
        _warn(
            f"unrecognized price package IDs: {keys}. Valid package IDs: {', '.join(sorted(valid))}"
        )


def _warn(message: str) -> None:
    print(f"fairwarn: warning: {message}", file=sys.stderr)


def _destination(args: argparse.Namespace) -> str:
    if args.output is not None:
        return cast(str, args.output)
    return "-" if args.format == "json" else f"fairwarn-report.{args.format}"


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
    pdf: PdfRenderer | None = None,
) -> str | bytes:
    if pdf is not None:
        logo = embedded_logo(brand)
        html = render_html(report, ai_context=ai_context, brand=brand, print_layout=True)
        return pdf(html, logo=logo)
    if args.format == "html":
        return render_html(report, ai_context=ai_context, brand=brand)
    return render_json(report)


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
