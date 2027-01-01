"""Many accounts tried from one address: the shape of a stuffing run."""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from ..engine import Alert, Rule, register


@register
class CredentialStuffing(Rule):
    id = "credential_stuffing"
    name = "Credential stuffing"
    description = (
        "One source address trying many different accounts in a short window with "
        "a low success rate, which looks like a list of leaked credentials rather "
        "than one user mistyping a password."
    )
    default_config = {"window_minutes": 15, "min_accounts": 10, "max_success_ratio": 0.2}

    def evaluate(self, events, context):
        width = timedelta(minutes=float(self.get("window_minutes")))
        min_accounts = int(self.get("min_accounts"))
        max_ratio = float(self.get("max_success_ratio"))

        by_source = defaultdict(list)
        for event in events:
            by_source[event.source_ip].append(event)

        alerts = []
        for source_ip, items in by_source.items():
            items.sort(key=lambda event: event.timestamp)
            best = []
            for index, anchor in enumerate(items):
                window = [
                    event
                    for event in items[index:]
                    if event.timestamp - anchor.timestamp <= width
                ]
                accounts = {event.user for event in window}
                if len(accounts) > len({event.user for event in best}):
                    best = window
            accounts = {event.user for event in best}
            if len(accounts) < min_accounts:
                continue

            successes = [event for event in best if event.is_success]
            ratio = len(successes) / float(len(best)) if best else 0.0
            if ratio > max_ratio:
                continue

            alerts.append(
                Alert(
                    rule_id=self.id,
                    title="Credential stuffing pattern",
                    severity="high",
                    summary=(
                        "%s tried %d distinct accounts in %s minutes with %d success(es)."
                        % (source_ip, len(accounts), self.get("window_minutes"), len(successes))
                    ),
                    events=best,
                    recommendation=(
                        "Block the source, force a password reset for any account that "
                        "succeeded, and enable breached-password checks on the login."
                    ),
                    details={
                        "source_ip": source_ip,
                        "accounts": len(accounts),
                        "attempts": len(best),
                        "successes": len(successes),
                        "success_ratio": round(ratio, 3),
                        "first_seen": best[0].timestamp.isoformat(),
                        "last_seen": best[-1].timestamp.isoformat(),
                    },
                )
            )
        return alerts
