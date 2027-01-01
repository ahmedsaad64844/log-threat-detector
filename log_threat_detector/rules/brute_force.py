"""Repeated failures against one account from one address."""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from ..engine import Alert, Rule, register
from ..windows import largest_window


@register
class BruteForce(Rule):
    id = "brute_force"
    name = "Brute force"
    description = (
        "Repeated authentication failures from one source address against one "
        "account inside a short window, and any success that follows them."
    )
    default_config = {"threshold": 5, "window_minutes": 10}

    def evaluate(self, events, context):
        threshold = int(self.get("threshold"))
        width = timedelta(minutes=float(self.get("window_minutes")))

        failures = defaultdict(list)
        successes = defaultdict(list)
        for event in events:
            key = (event.source_ip, event.user)
            (failures if event.is_failure else successes)[key].append(event)

        alerts = []
        for (source_ip, user), items in failures.items():
            items.sort(key=lambda event: event.timestamp)
            window = largest_window(items, width)
            if len(window) < threshold:
                continue

            first, last = window[0].timestamp, window[-1].timestamp
            after = [
                event
                for event in successes.get((source_ip, user), [])
                if first <= event.timestamp <= last + width
            ]
            details = {
                "source_ip": source_ip,
                "user": user,
                "failures": len(window),
                "first_seen": first.isoformat(),
                "last_seen": last.isoformat(),
                "window_minutes": self.get("window_minutes"),
                "success_after_failures": bool(after),
            }
            if after:
                alerts.append(
                    Alert(
                        rule_id=self.id,
                        title="Successful login after repeated failures",
                        severity="high",
                        summary=(
                            "%s failed %d times against %s from %s between %s and %s and "
                            "then succeeded." % (user, len(window), user, source_ip,
                                                 first.strftime("%H:%M:%S"), last.strftime("%H:%M:%S"))
                        ),
                        events=window + after,
                        recommendation=(
                            "Treat the account as compromised: rotate its credentials, revoke "
                            "its sessions, and block or challenge the source address."
                        ),
                        details=details,
                    )
                )
            else:
                alerts.append(
                    Alert(
                        rule_id=self.id,
                        title="Repeated authentication failures",
                        severity="medium",
                        summary="%d failed attempts against %s from %s within %s minutes."
                        % (len(window), user, source_ip, self.get("window_minutes")),
                        events=window,
                        recommendation=(
                            "Rate limit the source, require a second factor for the account, "
                            "and check whether the account exists under that name."
                        ),
                        details=details,
                    )
                )
        return alerts
