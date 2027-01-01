import unittest

from log_threat_detector.engine import Engine, Rule, RuleContext, available_rules, register
from tests.helpers import event


class BrokenRule(Rule):
    id = "broken"
    name = "Broken"
    description = "Always raises, to prove one rule cannot stop the others."
    default_config = {}

    def evaluate(self, events, context):
        raise RuntimeError("boom")


class EngineTests(unittest.TestCase):
    def test_all_built_in_rules_are_registered(self):
        self.assertEqual(
            sorted(available_rules()),
            [
                "brute_force",
                "credential_stuffing",
                "distributed_brute_force",
                "impossible_travel",
                "off_hours",
            ],
        )

    def test_unknown_rule_in_config_is_rejected(self):
        with self.assertRaises(ValueError):
            Engine(rule_configs={"nope": {}})

    def test_unknown_enabled_rule_is_rejected(self):
        with self.assertRaises(ValueError):
            Engine(enabled=["nope"])

    def test_disabled_rule_does_not_run(self):
        engine = Engine(disabled={"brute_force"})
        self.assertNotIn("brute_force", [rule.id for rule in engine.rules])

    def test_enabled_subset(self):
        engine = Engine(enabled=["off_hours"])
        self.assertEqual([rule.id for rule in engine.rules], ["off_hours"])

    def test_rule_failure_is_recorded_and_does_not_stop_the_run(self):
        register(BrokenRule)
        try:
            engine = Engine()
            events = [
                event("2027-01-01T03:12:00", "bob", "203.0.113.20", "success"),
            ]
            alerts = engine.run(events)
            self.assertTrue(any("broken" in message for message in engine.errors))
            self.assertTrue(any(alert.rule_id == "off_hours" for alert in alerts))
        finally:
            from log_threat_detector.engine import REGISTRY

            REGISTRY.pop("broken", None)

    def test_alerts_are_ordered_by_severity(self):
        engine = Engine()
        events = [
            event("2027-01-01T03:12:00", "bob", "203.0.113.20", "success"),
        ]
        events += [event("2027-01-01T10:1%d:00" % i, "alice", "203.0.113.5") for i in range(5)]
        events.append(event("2027-01-01T10:11:30", "alice", "203.0.113.5", "success"))
        alerts = engine.run(events)
        self.assertEqual(alerts[0].severity, "high")
        self.assertEqual(alerts[-1].severity, "low")

    def test_config_overrides_defaults(self):
        engine = Engine(rule_configs={"brute_force": {"threshold": 99}})
        rule = [rule for rule in engine.rules if rule.id == "brute_force"][0]
        self.assertEqual(rule.get("threshold"), 99)
        self.assertEqual(rule.get("window_minutes"), 10)


if __name__ == "__main__":
    unittest.main()
