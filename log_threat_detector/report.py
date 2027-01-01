"""Text and JSON renderers."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from . import __version__


def _counts(alerts) -> dict:
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for alert in alerts:
        counts[alert.severity] = counts.get(alert.severity, 0) + 1
    return counts


def render_text(source: str, log_format: str, parsed: int, skipped: int, alerts, errors, rules) -> str:
    lines = []
    lines.append("log-threat-detector %s" % __version__)
    lines.append("Source : %s (%s)" % (source, log_format))
    lines.append("Events : %d parsed, %d skipped" % (parsed, skipped))
    lines.append("Rules  : %s" % ", ".join(rules))
    lines.append("Run at : %s" % datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    lines.append("")

    counts = _counts(alerts)
    summary = ", ".join("%d %s" % (counts[level], level) for level in ("high", "medium", "low", "info"))
    lines.append("Summary: %s" % (summary if alerts else "no alerts"))
    lines.append("")

    if alerts:
        lines.append("Alerts")
        lines.append("------")
        for alert in alerts:
            lines.append("%-6s %-24s %s" % (alert.severity.upper(), alert.rule_id, alert.title))
            lines.append("       %s" % alert.summary)
            for event in alert.events[:6]:
                lines.append("       - %s" % event.short())
            if len(alert.events) > 6:
                lines.append("       - ... and %d more event(s)" % (len(alert.events) - 6))
            if alert.recommendation:
                lines.append("       action: %s" % alert.recommendation)
            lines.append("")

    if errors:
        lines.append("Rule errors")
        lines.append("-----------")
        for error in errors:
            lines.append("  %s" % error)
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_json(source: str, log_format: str, parsed: int, skipped: int, alerts, errors, rules) -> str:
    payload = {
        "tool": "log-threat-detector",
        "version": __version__,
        "source": source,
        "format": log_format,
        "events_parsed": parsed,
        "events_skipped": skipped,
        "rules": list(rules),
        "counts": _counts(alerts),
        "alerts": [alert.to_dict() for alert in alerts],
        "errors": list(errors),
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    return json.dumps(payload, indent=2) + "\n"
