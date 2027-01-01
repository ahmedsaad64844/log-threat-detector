import json
import os
import tempfile
import unittest

from log_threat_detector.geo import GeoPoint, NullGeoProvider, StaticGeoProvider, haversine_km

LONDON = {"lat": 51.5074, "lon": -0.1278, "country": "GB", "label": "London"}
TOKYO = {"lat": 35.6762, "lon": 139.6503, "country": "JP", "label": "Tokyo"}


class GeoProviderTests(unittest.TestCase):
    def test_exact_match(self):
        provider = StaticGeoProvider({"203.0.113.9": LONDON})
        self.assertEqual(provider.lookup("203.0.113.9").label, "London")

    def test_network_match(self):
        provider = StaticGeoProvider({"198.51.100.0/24": LONDON})
        self.assertEqual(provider.lookup("198.51.100.55").country, "GB")

    def test_most_specific_network_wins(self):
        provider = StaticGeoProvider({"192.0.2.0/24": LONDON, "192.0.2.0/28": TOKYO})
        self.assertEqual(provider.lookup("192.0.2.5").label, "Tokyo")
        self.assertEqual(provider.lookup("192.0.2.200").label, "London")

    def test_unknown_address(self):
        provider = StaticGeoProvider({"203.0.113.9": LONDON})
        self.assertIsNone(provider.lookup("10.0.0.1"))
        self.assertIsNone(provider.lookup("not-an-ip"))

    def test_null_provider(self):
        self.assertIsNone(NullGeoProvider().lookup("203.0.113.9"))

    def test_load_from_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump({"203.0.113.9": LONDON}, handle)
            path = handle.name
        try:
            provider = StaticGeoProvider.from_file(path)
            self.assertEqual(provider.lookup("203.0.113.9").label, "London")
        finally:
            os.unlink(path)

    def test_distance_london_to_tokyo(self):
        distance = haversine_km(GeoPoint(LONDON["lat"], LONDON["lon"], LONDON["country"]),
                         GeoPoint(TOKYO["lat"], TOKYO["lon"], TOKYO["country"]))
        self.assertAlmostEqual(distance, 9559, delta=60)

    def test_distance_to_self_is_zero(self):
        self.assertEqual(
            haversine_km(GeoPoint(LONDON["lat"], LONDON["lon"]), GeoPoint(LONDON["lat"], LONDON["lon"])),
            0.0,
        )


if __name__ == "__main__":
    unittest.main()
