"""Successful logins outside the hours an account normally works."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone

from ..engine import Alert, Rule, register

try:  # Python 3.9+
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover - only on very old builds
    ZoneInfo = None


@register
class OffHoursLogin(Rule):
    id = "off_hours"
    name = "Off-hours login"
    description = (
        "Successful authentication outside the configured working window, or on a "
        "weekend when weekdays are expected."
    )
    default_config = {
        "start_hour": 7,
        "end_hour": 19,
        "weekdays_only": True,
        "timezone": "UTC",
    }

    def _zone(self):
        name = self.get("timezone")
        if ZoneInfo is None or name in (None, "UTC"):
            return timezone.utc
        try:
            return ZoneInfo(name)
        except Exception:
            return timezone.utc

    def _outside(self, moment: datetime) -> bool:
        start = int(self.get("start_hour"))
        end = int(self.get("end_hour"))
        if self.get("weekdays_only") and moment.weekday() >= 5:
            return True
        return not (start <= moment.hour < end)

    def evaluate(self, events, context):
        zone = self._zone()
        buckets = defaultdict(list)
        for event in events:
            if not event.is_success:
                continue
            local = event.timestamp.astimezone(zone)
            if self._outside(local):
                buckets[(event.user, local.date().isoformat())].append(local_event(event, local))

        alerts = []
        for (user, day), items in sorted(buckets.items()):
            first = items[0][0]
            alerts.append(
                Alert(
                    rule_id=self.id,
                    title="Login outside working hours",
                    severity="low",
                    summary="%s signed in %d time(s) outside %02d:00-%02d:00 on %s (%s)."
                    % (user, len(items), int(self.get("start_hour")), int(self.get("end_hour")), day,
                       self.get("timezone")),
                    events=[original for _, original in items],
                    recommendation=(
                        "Confirm with the account owner that the session was theirs; if not, "
                        "treat it as account misuse."
                    ),
                    details={
                        "user": user,
                        "day": day,
                        "logins": len(items),
                        "local_times": [local.strftime("%H:%M:%S") for local, _ in items],
                        "timezone": self.get("timezone"),
                        "first_seen": first.isoformat(),
                    },
                )
            )
        return alerts


def local_event(event, local):
    return (local, event)
