import unittest
from datetime import timedelta

from log_threat_detector.windows import largest_window
from tests.helpers import event


class WindowTests(unittest.TestCase):
    def test_picks_the_densest_cluster(self):
        items = [
            event("2027-01-01T10:00:00", "a", "1.1.1.1"),
            event("2027-01-01T11:00:00", "a", "1.1.1.1"),
            event("2027-01-01T11:00:30", "a", "1.1.1.1"),
            event("2027-01-01T11:01:00", "a", "1.1.1.1"),
        ]
        window = largest_window(items, timedelta(minutes=2))
        self.assertEqual(len(window), 3)
        self.assertEqual(window[0].timestamp.hour, 11)

    def test_short_input_is_returned_unchanged(self):
        self.assertEqual(largest_window([], timedelta(minutes=5)), [])
        single = [event("2027-01-01T10:00:00", "a", "1.1.1.1")]
        self.assertEqual(largest_window(single, timedelta(minutes=5)), single)


if __name__ == "__main__":
    unittest.main()
