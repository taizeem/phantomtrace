"""Command-line entry point."""

import argparse
import logging
import sys
from collections.abc import Sequence

from pydantic import ValidationError

from phantomtrace import __version__
from phantomtrace.api import server
from phantomtrace.capture import cli as capture_cli
from phantomtrace.config import load_settings
from phantomtrace.forensics import cli as evidence_cli
from phantomtrace.logging_setup import configure_logging

logger = logging.getLogger(__name__)

EXIT_OK = 0
EXIT_CONFIG_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phantomtrace",
        description="Defensive network intelligence and forensics.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("info", help="show the active configuration")
    capture = commands.add_parser("capture", help="read packets")
    capture_cli.add_arguments(capture)
    evidence = commands.add_parser("evidence", help="manage stored evidence")
    evidence_cli.add_arguments(evidence)
    commands.add_parser("serve", help="run the HTTP and WebSocket API")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        settings = load_settings()
    except ValidationError as error:
        # Logging is not configured yet, so report directly to stderr.
        # Input values are left out so that secrets are never echoed.
        for item in error.errors(include_input=False, include_url=False):
            field = ".".join(str(part) for part in item["loc"])
            print(f"configuration error: {field}: {item['msg']}", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    configure_logging(settings)

    if args.command == "capture":
        return capture_cli.run(args, settings)
    if args.command == "evidence":
        return evidence_cli.run(args, settings)
    if args.command == "serve":
        return server.run(settings)

    if args.command == "info":
        logger.debug("showing configuration", extra={"command": args.command})
        print(f"PHANTOMTRACE {__version__}")
        for name, value in settings.model_dump().items():
            print(f"  {name} = {value}")

    return EXIT_OK
