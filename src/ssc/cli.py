"""Command-line entry point. Subcommands map to the two run modes.

    ssc assess --target "CVE-2026-44431"
    ssc discover

Both are invoked from GitHub Actions, but also run locally for development.
Heavy imports are deferred into the handlers so `ssc --help` stays fast and so a
missing optional dependency (e.g. Bedrock creds) doesn't break unrelated commands.
"""

from __future__ import annotations

import argparse
import sys


def _cmd_assess(args: argparse.Namespace) -> int:
    from ssc.run import run_assess

    return run_assess(
        target=args.target,
        input_type=args.input_type,
        settings_path=args.settings,
    )


def _cmd_discover(args: argparse.Namespace) -> int:
    from ssc.run import run_discover

    return run_discover(settings_path=args.settings)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ssc", description="pathogen-sweeper supply-chain impact assessor"
    )
    p.add_argument(
        "--settings",
        default="config/settings.yml",
        help="Path to settings.yml (default: config/settings.yml)",
    )
    sub = p.add_subparsers(dest="command", required=True)

    a = sub.add_parser("assess", help="Assess one CVE / package / advisory URL on demand")
    a.add_argument(
        "--target",
        required=True,
        help="CVE id, 'package[ range]', comma-list, or advisory URL",
    )
    a.add_argument(
        "--input-type",
        choices=["auto", "cve", "package", "url"],
        default="auto",
        help="Override input auto-detection (default: auto)",
    )
    a.set_defaults(func=_cmd_assess)

    d = sub.add_parser("discover", help="Sweep threat-intel sources for new compromised packages")
    d.set_defaults(func=_cmd_discover)

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
