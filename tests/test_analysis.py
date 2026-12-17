import json
import tempfile
import unittest
from pathlib import Path

from main import analyze_events, load_events


class AnalysisTests(unittest.TestCase):
    def test_counts_requests_per_ip(self):
        events = [{"ip": "192.0.2.1"}, {"ip": "192.0.2.1"}, {"ip": "192.0.2.2"}]
        counts, threats = analyze_events(events, 1, set(), {})
        self.assertEqual(counts["192.0.2.1"], 2)
        self.assertEqual(threats[0]["type"], "suspicious_traffic")
        self.assertIn(threats[0]["risk_level"], {"низкий", "средний", "высокий", "критический"})
        self.assertGreaterEqual(threats[0]["risk_score"], 0)
        self.assertLessEqual(threats[0]["risk_score"], 100)

    def test_finds_cve_in_kev_and_adds_cvss(self):
        events = [{"ip": "192.0.2.4", "cve": "CVE-2021-44228"}]
        _, threats = analyze_events(events, 5, {"CVE-2021-44228"}, {"CVE-2021-44228": 10.0})
        self.assertEqual(len(threats), 1)
        self.assertEqual(threats[0]["cvss_score"], 10.0)
        self.assertEqual(threats[0]["severity"], "высокая")

    def test_rejects_broken_event_file(self):
        with tempfile.TemporaryDirectory() as folder:
            broken = Path(folder) / "broken.json"
            broken.write_text(json.dumps([{"path": "/"}]), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_events(broken)

    def test_reads_suricata_eve_json_lines(self):
        with tempfile.TemporaryDirectory() as folder:
            eve = Path(folder) / "eve.log"
            eve.write_text(
                '{"src_ip":"192.0.2.8","event_type":"alert",'
                '"alert":{"signature":"Exploit CVE-2021-44228"}}\n',
                encoding="utf-8",
            )
            events = load_events(eve)
            self.assertEqual(events[0]["ip"], "192.0.2.8")
            self.assertEqual(events[0]["cve"], "CVE-2021-44228")


if __name__ == "__main__":
    unittest.main()
