"""Shared builders for the test suite."""

from __future__ import annotations

from datetime import datetime, timezone

from log_threat_detector.events import AuthEvent, Outcome


def event(stamp: str, user: str, source_ip: str, outcome: str = "failure", method: str = "password") -> AuthEvent:
    """Build an event from an ISO timestamp such as ``2027-01-01T10:00:00``."""

    moment = datetime.fromisoformat(stamp)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return AuthEvent(
        timestamp=moment,
        user=user,
        source_ip=source_ip,
        outcome=Outcome(outcome),
        method=method,
    )
