import unittest
from datetime import timezone

from log_threat_detector.engine import RuleContext
from log_threat_detector.geo import NullGeoProvider, StaticGeoProvider
from log_threat_detector.rules.brute_force import BruteForce
from log_threat_detector.rules.credential_stuffing import CredentialStuffing
from log_threat_detector.rules.distributed_brute_force import DistributedBruteForce
from log_threat_detector.rules.impossible_travel import ImpossibleTravel
from log_threat_detector.rules.off_hours import OffHoursLogin
from tests.helpers import event

LONDON = {"lat": 51.5074, "lon": -0.1278, "label": "London"}
TOKYO = {"lat": 35.6762, "lon": 139.6503, "label": "Tokyo"}
PARIS = {"lat": 48.8566, "lon": 2.3522, "label": "Paris"}
NEAR_PARIS = {"lat": 48.95, "lon": 2.35, "label": "Saint-Denis"}


def context(geo=None):
    return RuleContext(geo=geo or NullGeoProvider())


class BruteForceTests(unittest.TestCase):
    def run_rule(self, events, **config):
        return BruteForce(config).evaluate(sorted(events, key=lambda e: e.timestamp), context())

    def test_threshold_is_reached(self):
        events = [
            event("2027-01-01T10:1%d:00" % i, "alice", "203.0.113.5") for i in range(5)
        ]
        alerts = self.run_rule(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "medium")
        self.assertEqual(alerts[0].details["failures"], 5)

    def test_below_threshold_is_quiet(self):
        events = [
            event("2027-01-01T10:1%d:00" % i, "alice", "203.0.113.5") for i in range(4)
        ]
        self.assertEqual(self.run_rule(events), [])

    def test_failures_spread_beyond_the_window_are_quiet(self):
        events = [
            event("2027-01-01T10:%02d:00" % (i * 5), "alice", "203.0.113.5") for i in range(5)
        ]
        self.assertEqual(self.run_rule(events), [])

    def test_success_after_failures_is_high(self):
        events = [
            event("2027-01-01T10:1%d:00" % i, "alice", "203.0.113.5") for i in range(5)
        ]
        events.append(event("2027-01-01T10:11:30", "alice", "203.0.113.5", "success"))
        alerts = self.run_rule(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "high")
        self.assertTrue(alerts[0].details["success_after_failures"])

    def test_failures_against_different_accounts_are_separate(self):
        events = [event("2027-01-01T10:10:00", "alice", "203.0.113.5")]
        events += [event("2027-01-01T10:11:00", "bob", "203.0.113.5") for _ in range(5)]
        alerts = self.run_rule(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].details["user"], "bob")

    def test_threshold_can_be_configured(self):
        events = [event("2027-01-01T10:10:00", "alice", "203.0.113.5") for _ in range(3)]
        self.assertEqual(self.run_rule(events), [])
        self.assertEqual(len(self.run_rule(events, threshold=3)), 1)


class CredentialStuffingTests(unittest.TestCase):
    def run_rule(self, events, **config):
        return CredentialStuffing(config).evaluate(sorted(events, key=lambda e: e.timestamp), context())

    def test_many_accounts_from_one_address(self):
        events = [
            event("2027-01-01T14:%02d:00" % i, "user%d" % i, "198.51.100.77") for i in range(12)
        ]
        alerts = self.run_rule(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "high")
        self.assertEqual(alerts[0].details["accounts"], 12)

    def test_few_accounts_are_quiet(self):
        events = [
            event("2027-01-01T14:%02d:00" % i, "user%d" % i, "198.51.100.77") for i in range(9)
        ]
        self.assertEqual(self.run_rule(events), [])

    def test_high_success_ratio_is_not_stuffing(self):
        events = [
            event("2027-01-01T14:%02d:00" % i, "user%d" % i, "198.51.100.77", "success")
            for i in range(10)
        ]
        self.assertEqual(self.run_rule(events), [])


class DistributedBruteForceTests(unittest.TestCase):
    def run_rule(self, events, **config):
        return DistributedBruteForce(config).evaluate(sorted(events, key=lambda e: e.timestamp), context())

    def test_many_sources_few_tries_each(self):
        events = []
        for i in range(10):
            ip = "192.0.2.%d" % (10 + i)
            events.append(event("2027-01-01T16:%02d:00" % i, "root", ip))
            events.append(event("2027-01-01T16:%02d:30" % i, "root", ip))
        alerts = self.run_rule(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].details["sources"], 10)

    def test_one_noisy_source_disables_the_pattern(self):
        events = []
        for i in range(10):
            ip = "192.0.2.%d" % (10 + i)
            events.append(event("2027-01-01T16:%02d:00" % i, "root", ip))
        events += [event("2027-01-01T16:20:00", "root", "192.0.2.10") for _ in range(4)]
        self.assertEqual(self.run_rule(events), [])

    def test_few_sources_are_quiet(self):
        events = [event("2027-01-01T16:%02d:00" % i, "root", "192.0.2.%d" % i) for i in range(9)]
        self.assertEqual(self.run_rule(events), [])


class OffHoursTests(unittest.TestCase):
    def run_rule(self, events, **config):
        return OffHoursLogin(config).evaluate(sorted(events, key=lambda e: e.timestamp), context())

    def test_login_before_the_window(self):
        alerts = self.run_rule([event("2027-01-01T03:12:00", "bob", "203.0.113.20", "success")])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "low")

    def test_login_inside_the_window(self):
        self.assertEqual(self.run_rule([event("2027-01-01T10:00:00", "bob", "203.0.113.20", "success")]), [])

    def test_failures_are_not_reported(self):
        self.assertEqual(self.run_rule([event("2027-01-01T03:12:00", "bob", "203.0.113.20")]), [])

    def test_weekend_login(self):
        saturday = event("2027-01-02T10:00:00", "bob", "203.0.113.20", "success")
        self.assertEqual(len(self.run_rule([saturday])), 1)
        self.assertEqual(self.run_rule([saturday], weekdays_only=False), [])

    def test_timezone_shifts_the_window(self):
        early = event("2027-01-01T04:30:00", "bob", "203.0.113.20", "success")
        later = event("2027-01-01T05:30:00", "bob", "203.0.113.20", "success")
        self.assertEqual(len(self.run_rule([early], timezone="Africa/Cairo")), 1)
        self.assertEqual(self.run_rule([later], timezone="Africa/Cairo"), [])

    def test_window_can_be_configured(self):
        night = event("2027-01-01T22:00:00", "bob", "203.0.113.20", "success")
        self.assertEqual(len(self.run_rule([night])), 1)
        self.assertEqual(self.run_rule([night], end_hour=23), [])


class ImpossibleTravelTests(unittest.TestCase):
    def run_rule(self, events, geo=None, **config):
        provider = StaticGeoProvider(geo or {"203.0.113.9": LONDON, "192.0.2.44": TOKYO})
        return ImpossibleTravel(config).evaluate(sorted(events, key=lambda e: e.timestamp), context(provider))

    def test_london_then_tokyo_an_hour_later(self):
        events = [
            event("2027-01-01T11:00:00", "carol", "203.0.113.9", "success"),
            event("2027-01-01T12:00:00", "carol", "192.0.2.44", "success"),
        ]
        alerts = self.run_rule(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "high")
        self.assertGreater(alerts[0].details["implied_speed_kmh"], 900)

    def test_same_address_twice_is_quiet(self):
        events = [
            event("2027-01-01T11:00:00", "carol", "203.0.113.9", "success"),
            event("2027-01-01T11:05:00", "carol", "203.0.113.9", "success"),
        ]
        self.assertEqual(self.run_rule(events), [])

    def test_unknown_location_is_quiet(self):
        events = [
            event("2027-01-01T11:00:00", "carol", "203.0.113.9", "success"),
            event("2027-01-01T12:00:00", "carol", "198.51.100.1", "success"),
        ]
        self.assertEqual(self.run_rule(events), [])

    def test_plausible_speed_is_quiet(self):
        events = [
            event("2027-01-01T11:00:00", "carol", "203.0.113.9", "success"),
            event("2027-01-02T06:00:00", "carol", "192.0.2.44", "success"),
        ]
        self.assertEqual(self.run_rule(events), [])

    def test_short_distance_is_quiet(self):
        events = [
            event("2027-01-01T11:00:00", "carol", "198.51.100.10", "success"),
            event("2027-01-01T11:01:00", "carol", "198.51.100.11", "success"),
        ]
        alerts = self.run_rule(
            events,
            geo={"198.51.100.10": PARIS, "198.51.100.11": NEAR_PARIS},
        )
        self.assertEqual(alerts, [])

    def test_failed_logins_do_not_count(self):
        events = [
            event("2027-01-01T11:00:00", "carol", "203.0.113.9", "success"),
            event("2027-01-01T11:30:00", "carol", "192.0.2.44", "failure"),
        ]
        self.assertEqual(self.run_rule(events), [])


if __name__ == "__main__":
    unittest.main()
