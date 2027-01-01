import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from log_threat_detector.cli import exit_code, main
from log_threat_detector.engine import Alert

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = str(ROOT / "data" / "sample_auth.log")
GEO = str(ROOT / "data" / "geoip_sample.json")
JSON_LOG = str(ROOT / "tests" / "fixtures" / "json_auth.log")
KEYVALUE_LOG = str(ROOT / "tests" / "fixtures" / "keyvalue_auth.log")


class CliTests(unittest.TestCase):
    def run_cli(self, argv):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = main(argv)
        return code, buffer.getvalue()

    def test_sample_log_reports_every_rule(self):
        code, output = self.run_cli([SAMPLE, "--geo", GEO, "--json"])
        payload = json.loads(output)
        self.assertEqual(code, 1)
        self.assertEqual(payload["format"], "sshd")
        self.assertEqual(payload["events_parsed"], 56)
        self.assertEqual(payload["events_skipped"], 2)
        rules = {alert["rule"] for alert in payload["alerts"]}
        self.assertEqual(
            rules,
            {"brute_force", "credential_stuffing", "distributed_brute_force", "impossible_travel", "off_hours"},
        )
        self.assertEqual(payload["counts"]["high"], 4)
        self.assertEqual(payload["counts"]["low"], 1)

    def test_text_report_mentions_the_alert(self):
        code, output = self.run_cli([SAMPLE, "--geo", GEO])
        self.assertIn("Impossible travel between two logins", output)
        self.assertIn("Summary:", output)
        self.assertEqual(code, 1)

    def test_disabling_a_rule(self):
        code, output = self.run_cli([SAMPLE, "--geo", GEO, "--json", "--disable", "off_hours"])
        payload = json.loads(output)
        self.assertNotIn("off_hours", payload["rules"])
        self.assertEqual(payload["counts"]["low"], 0)

    def test_fail_on_none_always_exits_zero(self):
        code, _ = self.run_cli([SAMPLE, "--geo", GEO, "--fail-on", "none"])
        self.assertEqual(code, 0)

    def test_json_fixture(self):
        code, output = self.run_cli([JSON_LOG, "--json"])
        payload = json.loads(output)
        self.assertEqual(payload["format"], "json")
        self.assertEqual(payload["counts"]["high"], 1)

    def test_keyvalue_fixture(self):
        code, output = self.run_cli([KEYVALUE_LOG, "--json"])
        payload = json.loads(output)
        self.assertEqual(payload["format"], "generic")
        self.assertEqual(payload["counts"]["low"], 1)

    def test_list_rules(self):
        code, output = self.run_cli(["--list-rules"])
        self.assertEqual(code, 0)
        for rule_id in ("brute_force", "credential_stuffing", "off_hours", "impossible_travel"):
            self.assertIn(rule_id, output)

    def test_config_file_overrides(self):
        config = ROOT / "data" / "sample-config.json"
        code, output = self.run_cli([SAMPLE, "--geo", GEO, "--config", str(config), "--json"])
        payload = json.loads(output)
        self.assertEqual(payload["counts"]["high"], 4)

    def test_exit_code_thresholds(self):
        medium = [Alert("x", "t", "medium", "s")]
        self.assertEqual(exit_code(medium, "high"), 0)
        self.assertEqual(exit_code(medium, "medium"), 1)
        self.assertEqual(exit_code([], "low"), 0)
        self.assertEqual(exit_code(medium, "none"), 0)


if __name__ == "__main__":
    unittest.main()
