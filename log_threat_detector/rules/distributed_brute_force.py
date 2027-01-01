"""One account attacked from many addresses, each trying only a few times."""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from ..engine import Alert, Rule, register


@register
class DistributedBruteForce(Rule):
    id = "distributed_brute_force"
    name = "Distributed brute force"
    description = (
        "Many source addresses attacking one account inside a window, with few "
        "attempts per address. Per-source thresholds never see this pattern."
    )
    default_config = {"window_minutes": 60, "min_sources": 10, "max_failures_per_source": 3}

    def evaluate(self, events, context):
        width = timedelta(minutes=float(self.get("window_minutes")))
        min_sources = int(self.get("min_sources"))
        max_per_source = int(self.get("max_failures_per_source"))

        failures_by_user = defaultdict(list)
        for event in events:
            if event.is_failure:
                failures_by_user[event.user].append(event)

        alerts = []
        for user, items in failures_by_user.items():
            items.sort(key=lambda event: event.timestamp)
            best = []
            for index, anchor in enumerate(items):
                window = [
                    event
                    for event in items[index:]
                    if event.timestamp - anchor.timestamp <= width
                ]
                if len({event.source_ip for event in window}) > len({event.source_ip for event in best}):
                    best = window
            sources = defaultdict(int)
            for event in best:
                sources[event.source_ip] += 1
            if len(sources) < min_sources:
                continue
            if max(sources.values()) > max_per_source:
                continue

            alerts.append(
                Alert(
                    rule_id=self.id,
                    title="Distributed brute force against one account",
                    severity="high",
                    summary=(
                        "%s was attacked from %d addresses in %s minutes, at most %d "
                        "attempts each."
                        % (user, len(sources), self.get("window_minutes"), max(sources.values()))
                    ),
                    events=best,
                    recommendation=(
                        "Require a second factor for the account and block the address "
                        "ranges together rather than one address at a time."
                    ),
                    details={
                        "user": user,
                        "sources": len(sources),
                        "attempts": len(best),
                        "max_failures_per_source": max(sources.values()),
                        "first_seen": best[0].timestamp.isoformat(),
                        "last_seen": best[-1].timestamp.isoformat(),
                    },
                )
            )
        return alerts
