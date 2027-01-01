"""Parsers for the log formats the detector understands.

Three shapes are supported: OpenSSH ``sshd`` syslog lines, one JSON object per
line, and ``key=value`` lines. ``detect_format`` picks one from a sample and the
caller can override it.
"""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timezone

from .events import AuthEvent, Outcome

MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

# Jan  1 03:14:15 host sshd[1234]: Failed password for invalid user root from 203.0.113.5 port 5555 ssh2
SYSLOG_PREFIX = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<clock>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<program>[^:\[]+)(?:\[\d+\])?:\s*(?P<message>.*)$"
)
ISO_PREFIX = re.compile(
    r"^(?P<stamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<program>[^:\[]+)(?:\[\d+\])?:\s*(?P<message>.*)$"
)

SSH_FAILED = re.compile(
    r"Failed (?P<method>password|publickey|keyboard-interactive/pam) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+)"
)
SSH_ACCEPTED = re.compile(
    r"Accepted (?P<method>password|publickey|keyboard-interactive/pam) for (?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+)"
)
SSH_INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)")
SSH_MAX_TRIES = re.compile(r"maximum authentication attempts exceeded for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)")

KV_PATTERN = re.compile(r"(?P<key>[A-Za-z_][A-Za-z0-9_]*)=(?P<value>\"[^\"]*\"|\S+)")


def _build_time(month: str, day: str, clock: str, year: int | None) -> datetime | None:
    if month not in MONTHS:
        return None
    hour, minute, second = (int(part) for part in clock.split(":"))
    year = year or datetime.now(timezone.utc).year
    try:
        return datetime(year, MONTHS[month], int(day), hour, minute, second, tzinfo=timezone.utc)
    except ValueError:
        return None


def _parse_iso(value: str) -> datetime | None:
    text = value.strip().replace(" ", "T", 1)
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    if re.search(r"[+-]\d{2}$", text):
        text += ":00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _valid_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _split_prefix(line: str, year: int | None):
    """Return (timestamp, host, message) for a prefixed line, or None."""

    match = SYSLOG_PREFIX.match(line)
    if match:
        stamp = _build_time(match.group("month"), match.group("day"), match.group("clock"), year)
        if stamp:
            return stamp, match.group("host"), match.group("message")
        return None
    match = ISO_PREFIX.match(line)
    if match:
        stamp = _parse_iso(match.group("stamp"))
        if stamp:
            return stamp, match.group("host"), match.group("message")
    return None


def parse_sshd(line: str, year: int | None = None) -> AuthEvent | None:
    """Parse an OpenSSH ``sshd`` line, with or without a syslog prefix."""

    line = line.rstrip("\n")
    if not line.strip():
        return None

    host = ""
    message = line
    stamp = None
    prefixed = _split_prefix(line, year)
    if prefixed:
        stamp, host, message = prefixed
    else:
        match = ISO_PREFIX.match(line)
        if match:
            stamp = _parse_iso(match.group("stamp"))
            host = match.group("host")
            message = match.group("message")
    if "sshd" not in line.lower() and stamp is None:
        return None

    outcome = None
    method = ""
    user = source_ip = ""
    port = None

    match = SSH_FAILED.search(message)
    if match:
        outcome, user, source_ip, port = Outcome.FAILURE, match.group("user"), match.group("ip"), int(match.group("port"))
        method = match.group("method")
    else:
        match = SSH_ACCEPTED.search(message)
        if match:
            outcome, user, source_ip, port = Outcome.SUCCESS, match.group("user"), match.group("ip"), int(match.group("port"))
            method = match.group("method")
        else:
            match = SSH_INVALID.search(message)
            if match:
                outcome, user, source_ip = Outcome.FAILURE, match.group("user"), match.group("ip")
            else:
                match = SSH_MAX_TRIES.search(message)
                if match:
                    outcome, user, source_ip = Outcome.FAILURE, match.group("user"), match.group("ip")

    if outcome is None:
        return None
    ip = _valid_ip(source_ip)
    if ip is None or stamp is None:
        return None
    if not method:
        method = "unknown"
    return AuthEvent(
        timestamp=stamp,
        user=user,
        source_ip=ip,
        outcome=outcome,
        method=method,
        host=host,
        port=port,
        raw=line,
    )


def parse_json(line: str) -> AuthEvent | None:
    """Parse one JSON object per line, accepting the common key names."""

    try:
        record = json.loads(line)
    except (ValueError, TypeError):
        return None
    if not isinstance(record, dict):
        return None

    stamp = record.get("timestamp") or record.get("ts") or record.get("time") or record.get("@timestamp")
    user = record.get("user") or record.get("username") or record.get("account") or record.get("principal")
    source = record.get("source_ip") or record.get("src_ip") or record.get("ip") or record.get("remote_addr")
    result = record.get("outcome") or record.get("result") or record.get("status") or record.get("event")

    if not (stamp and user and source and result):
        return None
    if isinstance(stamp, (int, float)):
        parsed_time = datetime.fromtimestamp(stamp, tz=timezone.utc)
    else:
        parsed_time = _parse_iso(str(stamp))
    if parsed_time is None:
        return None

    text = str(result).lower()
    if text in ("success", "accepted", "ok", "allow", "true", "1"):
        outcome = Outcome.SUCCESS
    elif text in ("failure", "failed", "deny", "denied", "false", "0", "error"):
        outcome = Outcome.FAILURE
    else:
        return None

    ip = _valid_ip(str(source))
    if ip is None:
        return None
    return AuthEvent(
        timestamp=parsed_time,
        user=str(user),
        source_ip=ip,
        outcome=outcome,
        method=str(record.get("method") or record.get("auth_method") or ""),
        host=str(record.get("host") or record.get("hostname") or ""),
        port=record.get("port") if isinstance(record.get("port"), int) else None,
        raw=line.rstrip("\n"),
    )


def parse_keyvalue(line: str) -> AuthEvent | None:
    """Parse ``key=value`` lines such as ``ts=... user=... src=... result=failure``."""

    fields = {match.group("key").lower(): match.group("value").strip('"') for match in KV_PATTERN.finditer(line)}
    if not fields:
        return None
    stamp = fields.get("ts") or fields.get("timestamp") or fields.get("time")
    user = fields.get("user") or fields.get("username")
    source = fields.get("src") or fields.get("src_ip") or fields.get("source_ip") or fields.get("ip")
    result = fields.get("result") or fields.get("outcome") or fields.get("status")
    if not (stamp and user and source and result):
        return None

    parsed_time = _parse_iso(stamp)
    if parsed_time is None:
        return None
    text = result.lower()
    if text in ("success", "accepted", "ok"):
        outcome = Outcome.SUCCESS
    elif text in ("failure", "failed", "denied"):
        outcome = Outcome.FAILURE
    else:
        return None

    ip = _valid_ip(source)
    if ip is None:
        return None
    return AuthEvent(
        timestamp=parsed_time,
        user=user,
        source_ip=ip,
        outcome=outcome,
        method=fields.get("method", ""),
        host=fields.get("host", ""),
        port=int(fields["port"]) if fields.get("port", "").isdigit() else None,
        raw=line.rstrip("\n"),
    )


PARSERS = {"sshd": parse_sshd, "json": parse_json, "generic": parse_keyvalue}


def detect_format(lines) -> str:
    """Guess the format from the first lines that parse at all."""

    for line in lines:
        if not line.strip():
            continue
        if line.lstrip().startswith("{"):
            return "json"
        if "sshd" in line or re.search(r"Failed password|Accepted password", line):
            return "sshd"
        if KV_PATTERN.search(line):
            return "generic"
    return "sshd"


def iter_events(lines, format: str = "auto", year: int | None = None):
    """Yield ``(AuthEvent, raw_line)`` pairs for the lines that parse."""

    materialised = list(lines)
    chosen = detect_format(materialised) if format == "auto" else format
    if chosen not in PARSERS:
        raise ValueError("unknown log format: %r" % format)
    parser = PARSERS[chosen]
    for line in materialised:
        if not line.strip():
            continue
        event = parser(line, year) if chosen == "sshd" else parser(line)
        if event is not None:
            yield event, line
