import unittest
from datetime import timezone

from log_threat_detector.events import Outcome
from log_threat_detector.parsers import (
    detect_format,
    iter_events,
    parse_json,
    parse_keyvalue,
    parse_sshd,
)


class SshdParserTests(unittest.TestCase):
    def test_failed_password_with_syslog_prefix(self):
        line = (
            "Jan  1 10:10:00 web01 sshd[1234]: Failed password for alice from "
            "203.0.113.5 port 40122 ssh2"
        )
        event = parse_sshd(line, year=2027)
        self.assertIsNotNone(event)
        self.assertEqual(event.user, "alice")
        self.assertEqual(event.source_ip, "203.0.113.5")
        self.assertIs(event.outcome, Outcome.FAILURE)
        self.assertEqual(event.host, "web01")
        self.assertEqual(event.port, 40122)
        self.assertEqual(event.timestamp.year, 2027)
        self.assertEqual(event.timestamp.month, 1)
        self.assertEqual(event.timestamp.tzinfo, timezone.utc)

    def test_failed_password_for_invalid_user(self):
        line = "Jan  1 10:10:00 web01 sshd[1]: Failed password for invalid user oracle from 198.51.100.7 port 22 ssh2"
        event = parse_sshd(line, year=2027)
        self.assertEqual(event.user, "oracle")
        self.assertIs(event.outcome, Outcome.FAILURE)

    def test_accepted_publickey(self):
        line = "Jan  1 09:00:00 web01 sshd[1]: Accepted publickey for dave from 192.0.2.10 port 50000 ssh2: RSA SHA256:abc"
        event = parse_sshd(line, year=2027)
        self.assertIs(event.outcome, Outcome.SUCCESS)
        self.assertEqual(event.method, "publickey")

    def test_invalid_user_line(self):
        line = "Jan  1 10:10:00 web01 sshd[1]: Invalid user admin from 192.0.2.99"
        event = parse_sshd(line, year=2027)
        self.assertIs(event.outcome, Outcome.FAILURE)
        self.assertEqual(event.user, "admin")

    def test_iso_timestamp(self):
        line = "2027-01-01T10:10:00 web01 sshd[1]: Failed password for alice from 203.0.113.5 port 4000 ssh2"
        event = parse_sshd(line)
        self.assertEqual(event.timestamp.hour, 10)
        self.assertEqual(event.source_ip, "203.0.113.5")

    def test_non_authentication_line_is_ignored(self):
        line = "Jan  1 10:10:00 web01 sshd[1]: Received disconnect from 192.0.2.10 port 22:11: disconnected by user"
        self.assertIsNone(parse_sshd(line, year=2027))

    def test_garbage_line_is_ignored(self):
        self.assertIsNone(parse_sshd("something else entirely", year=2027))
        self.assertIsNone(parse_sshd("", year=2027))

    def test_bad_address_is_ignored(self):
        line = "Jan  1 10:10:00 web01 sshd[1]: Failed password for alice from not-an-ip port 4000 ssh2"
        self.assertIsNone(parse_sshd(line, year=2027))


class JsonParserTests(unittest.TestCase):
    def test_iso_timestamp(self):
        line = '{"timestamp": "2027-01-01T10:00:00Z", "username": "alice", "source_ip": "203.0.113.5", "result": "failure"}'
        event = parse_json(line)
        self.assertEqual(event.user, "alice")
        self.assertIs(event.outcome, Outcome.FAILURE)

    def test_epoch_timestamp_and_success(self):
        line = '{"ts": 1793527200, "user": "bob", "ip": "192.0.2.1", "status": "success"}'
        event = parse_json(line)
        self.assertIs(event.outcome, Outcome.SUCCESS)
        self.assertEqual(event.timestamp.year, 2026)

    def test_missing_fields_are_ignored(self):
        self.assertIsNone(parse_json('{"user": "alice"}'))
        self.assertIsNone(parse_json("not json"))
        self.assertIsNone(parse_json('["a list"]'))


class KeyValueParserTests(unittest.TestCase):
    def test_basic_line(self):
        line = "ts=2027-01-01T10:00:00Z user=alice src=203.0.113.5 result=failure method=password"
        event = parse_keyvalue(line)
        self.assertEqual(event.user, "alice")
        self.assertIs(event.outcome, Outcome.FAILURE)

    def test_quoted_value(self):
        line = 'ts=2027-01-01T10:00:00Z user="john smith" src=203.0.113.5 result=success'
        event = parse_keyvalue(line)
        self.assertEqual(event.user, "john smith")
        self.assertIs(event.outcome, Outcome.SUCCESS)


class DetectionTests(unittest.TestCase):
    def test_detects_each_format(self):
        self.assertEqual(detect_format(['{"a": 1}']), "json")
        self.assertEqual(detect_format(["Jan  1 10:00:00 h sshd[1]: Failed password for a from 1.2.3.4 port 1 ssh2"]), "sshd")
        self.assertEqual(detect_format(["ts=2027-01-01T00:00:00Z user=a src=1.2.3.4 result=failure"]), "generic")

    def test_iter_events_skips_unparsable_lines(self):
        lines = [
            "Jan  1 10:10:00 web01 sshd[1]: Failed password for alice from 203.0.113.5 port 4000 ssh2",
            "",
            "Jan  1 10:10:01 web01 sshd[1]: Received disconnect from 203.0.113.5 port 4000",
            "Jan  1 10:10:02 web01 sshd[1]: Accepted password for alice from 203.0.113.5 port 4001 ssh2",
        ]
        events = list(iter_events(lines, format="auto", year=2027))
        self.assertEqual(len(events), 2)
        self.assertEqual([event.user for event, _ in events], ["alice", "alice"])

    def test_unknown_format_raises(self):
        with self.assertRaises(ValueError):
            list(iter_events([], format="nope"))


if __name__ == "__main__":
    unittest.main()
