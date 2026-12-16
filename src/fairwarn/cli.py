"""Command-line entry point for fairwarn."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from fairwarn import __version__


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fairwarn",
        description="Passive external exposure checks for web domains.",
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="Print the fairwarn version and exit.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.version:
        print(f"fairwarn {__version__}")
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
