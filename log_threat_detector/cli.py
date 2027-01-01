"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .engine import Engine, available_rules
from .geo import NullGeoProvider, StaticGeoProvider
from .parsers import detect_format, iter_events
from .report import render_json, render_text

FAIL_ON_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-threat-detector",
        description=(
            "Read an authentication log and report brute force, credential stuffing, "
            "off-hours logins and impossible travel."
        ),
    )
    parser.add_argument("logfile", nargs="?", help="log file to read (use - for standard input)")
    parser.add_argument(
        "--format",
        default="auto",
        choices=["auto", "sshd", "json", "generic"],
        help="log format (default: auto)",
    )
    parser.add_argument("--year", type=int, help="year to assume for syslog lines without one")
    parser.add_argument("--config", metavar="FILE", help="JSON file with rule thresholds and enabled rules")
    parser.add_argument("--geo", metavar="FILE", help="JSON map of address or network to latitude/longitude")
    parser.add_argument("--enable", help="comma separated rule ids to run (default: all)")
    parser.add_argument("--disable", default="", help="comma separated rule ids to skip")
    parser.add_argument("--list-rules", action="store_true", help="print the available rules and exit")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--output", metavar="FILE", help="also write the report to FILE")
    parser.add_argument(
        "--fail-on",
        default="high",
        choices=["high", "medium", "low", "info", "none"],
        help="exit non-zero when an alert at or above this severity exists (default: high)",
    )
    parser.add_argument("--version", action="version", version="log-threat-detector " + __version__)
    return parser


def _split(value: str) -> list:
    return [part.strip() for part in (value or "").split(",") if part.strip()]


def load_config(path):
    if not path:
        return {}
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def print_rules() -> None:
    for rule_id, rule_class in sorted(available_rules().items()):
        print("%-24s %s" % (rule_id, rule_class.name))
        print("%-24s %s" % ("", rule_class.description))
        if rule_class.default_config:
            print("%-24s defaults: %s" % ("", json.dumps(rule_class.default_config, sort_keys=True)))
        print("")


def exit_code(alerts, fail_on: str) -> int:
    if fail_on == "none" or not alerts:
        return 0
    threshold = FAIL_ON_ORDER[fail_on]
    worst = max(FAIL_ON_ORDER.get(alert.severity, 0) for alert in alerts)
    return 1 if worst >= threshold else 0


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    if args.list_rules:
        print_rules()
        return 0
    if not args.logfile:
        raise SystemExit("a log file is required (or --list-rules)")

    config = load_config(args.config)
    geo = StaticGeoProvider.from_file(args.geo) if args.geo else NullGeoProvider()

    if args.logfile == "-":
        lines = list(sys.stdin)
    else:
        with open(args.logfile, encoding="utf-8", errors="replace") as handle:
            lines = list(handle)

    parsed = 0
    skipped = 0
    events = []
    chosen_format = detect_format(lines) if args.format == "auto" else args.format
    for event, _line in iter_events(lines, format=chosen_format, year=args.year):
        events.append(event)
        parsed += 1
    skipped = len([line for line in lines if line.strip()]) - parsed

    engine = Engine(
        rule_configs=config.get("rules"),
        geo=geo,
        enabled=_split(args.enable) or config.get("enabled"),
        disabled=set(_split(args.disable)) | set(config.get("disabled", [])),
    )
    alerts = engine.run(events)
    rule_ids = [rule.id for rule in engine.rules]

    if args.json:
        report = render_json(args.logfile, chosen_format, parsed, skipped, alerts, engine.errors, rule_ids)
    else:
        report = render_text(args.logfile, chosen_format, parsed, skipped, alerts, engine.errors, rule_ids)
    sys.stdout.write(report)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(report)
    return exit_code(alerts, args.fail_on)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
