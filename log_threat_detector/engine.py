"""The rule interface, the registry and the engine that runs the rules."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from .geo import NullGeoProvider


@dataclass
class Alert:
    """One rule hit, with the events that caused it."""

    rule_id: str
    title: str
    severity: str
    summary: str
    events: list = field(default_factory=list)
    recommendation: str = ""
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "rule": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "summary": self.summary,
            "details": self.details,
            "recommendation": self.recommendation,
            "events": [
                {
                    "timestamp": event.timestamp.isoformat(),
                    "user": event.user,
                    "source_ip": event.source_ip,
                    "outcome": event.outcome.value,
                    "method": event.method,
                }
                for event in self.events
            ],
        }


@dataclass
class RuleContext:
    """Everything a rule may need besides the events themselves."""

    geo: object = field(default_factory=NullGeoProvider)
    now: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class Rule:
    """Base class. Subclasses set the identity, defaults and ``evaluate``."""

    id = ""
    name = ""
    description = ""
    default_config = {}

    def __init__(self, config: dict | None = None):
        self.config = dict(self.default_config)
        self.config.update(config or {})

    def get(self, key: str, default=None):
        return self.config.get(key, default)

    def evaluate(self, events, context: RuleContext) -> list:
        raise NotImplementedError

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "<%s %s>" % (type(self).__name__, self.id)


REGISTRY = {}


def register(rule_class):
    """Class decorator that makes a rule discoverable by id."""

    if not rule_class.id:
        raise ValueError("rule %r has no id" % rule_class)
    REGISTRY[rule_class.id] = rule_class
    return rule_class


def available_rules() -> dict:
    """Return ``{id: class}`` for every imported rule."""

    from . import rules  # noqa: F401 - importing registers the built-in rules

    return dict(REGISTRY)


class Engine:
    """Runs the enabled rules over a list of events."""

    def __init__(self, rule_configs: dict | None = None, geo=None, enabled=None, disabled=()):
        configs = rule_configs or {}
        catalogue = available_rules()
        unknown = sorted(set(configs) - set(catalogue))
        if unknown:
            raise ValueError("unknown rule(s) in config: %s" % ", ".join(unknown))
        unknown = sorted(set(enabled or ()) - set(catalogue))
        if unknown:
            raise ValueError("unknown rule(s) requested: %s" % ", ".join(unknown))

        self.geo = geo or NullGeoProvider()
        self.errors = []
        chosen = enabled if enabled is not None else sorted(catalogue)
        self.rules = [
            catalogue[rule_id](configs.get(rule_id))
            for rule_id in chosen
            if rule_id not in set(disabled)
        ]

    def run(self, events) -> list:
        ordered = sorted(events, key=lambda event: event.timestamp)
        context = RuleContext(geo=self.geo)
        alerts = []
        for rule in self.rules:
            try:
                alerts.extend(rule.evaluate(ordered, context))
            except Exception as exc:  # a broken rule must not stop the others
                self.errors.append("%s: %s" % (rule.id, exc))
        order = {"high": 3, "medium": 2, "low": 1, "info": 0}
        alerts.sort(key=lambda alert: (-order.get(alert.severity, 0), alert.rule_id, alert.title))
        return alerts
