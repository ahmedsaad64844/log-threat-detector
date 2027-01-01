"""Two successful logins that no one could have made in person."""

from __future__ import annotations

from collections import defaultdict

from ..engine import Alert, Rule, register
from ..geo import haversine_km


@register
class ImpossibleTravel(Rule):
    id = "impossible_travel"
    name = "Impossible travel"
    description = (
        "Consecutive successful logins from locations that are further apart than "
        "the elapsed time allows, measured against a configurable top speed."
    )
    default_config = {"max_speed_kmh": 900, "min_distance_km": 100}

    def evaluate(self, events, context):
        max_speed = float(self.get("max_speed_kmh"))
        min_distance = float(self.get("min_distance_km"))

        successes = defaultdict(list)
        for event in events:
            if event.is_success:
                successes[event.user].append(event)

        alerts = []
        for user, items in successes.items():
            items.sort(key=lambda event: event.timestamp)
            for previous, current in zip(items, items[1:]):
                if previous.source_ip == current.source_ip:
                    continue
                start = context.geo.lookup(previous.source_ip)
                end = context.geo.lookup(current.source_ip)
                if start is None or end is None:
                    continue
                distance = haversine_km(start, end)
                if distance < min_distance:
                    continue
                hours = (current.timestamp - previous.timestamp).total_seconds() / 3600.0
                if hours <= 0:
                    continue
                speed = distance / hours
                if speed <= max_speed:
                    continue

                alerts.append(
                    Alert(
                        rule_id=self.id,
                        title="Impossible travel between two logins",
                        severity="high",
                        summary=(
                            "%s signed in from %s and then from %s %.1f hours later, "
                            "%.0f km apart, which needs %.0f km/h."
                            % (user, _where(start, previous.source_ip), _where(end, current.source_ip),
                               hours, distance, speed)
                        ),
                        events=[previous, current],
                        recommendation=(
                            "Treat the session as hijacked until proven otherwise: revoke the "
                            "sessions, reset the password and check what the account did."
                        ),
                        details={
                            "user": user,
                            "distance_km": round(distance, 1),
                            "hours_between": round(hours, 3),
                            "implied_speed_kmh": round(speed, 1),
                            "max_speed_kmh": max_speed,
                            "from": {"ip": previous.source_ip, **start.to_dict()},
                            "to": {"ip": current.source_ip, **end.to_dict()},
                        },
                    )
                )
        return alerts


def _where(point, ip):
    return "%s (%s)" % (point.label or point.country or "unknown location", ip)
