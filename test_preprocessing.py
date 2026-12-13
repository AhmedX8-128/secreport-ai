import unittest

from pydantic import ValidationError

from preprocessing import normalize_scan
from schemas import FindingIn


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.finding = {
            "id": "f1",
            "type": "xss",
            "severity": "high",
            "location": "/search",
            "parameter": "q",
            "evidence": "...",
            "tool": "zap",
        }
        self.scan = {
            "scan_id": "s1",
            "target": "https://example.com",
            "scanned_at": "2026-12-10T10:00:00Z",
            "tech": {"server": "nginx", "cms": "wordpress"},
            "findings": [self.finding],
        }

    def test_original_sample(self):
        expected_row = dict(self.finding, raw_type="xss")
        expected = dict(self.scan, findings=[expected_row])
        self.assertEqual(normalize_scan(self.scan), expected)

    def test_flat_alert_aliases(self):
        self.scan["alerts"] = [
            {
                "finding_id": "f2",
                "alert": "SQL Injection - PostgreSQL",
                "riskdesc": "High (Medium)",
                "riskcode": 3,
                "url": "/search",
            }
        ]
        del self.scan["findings"]
        result = normalize_scan(self.scan)
        self.assertEqual(
            result["findings"][0],
            {
                "id": "f2",
                "type": "sql_injection",
                "raw_type": "SQL Injection - PostgreSQL",
                "severity": "high",
                "location": "/search",
                "parameter": None,
                "evidence": None,
                "tool": None,
            },
        )
        self.assertEqual(normalize_scan(result), result)

    def test_unknown_alert_preserves_name(self):
        self.finding.update(type="New scanner alert", severity="Informational")
        row = normalize_scan(self.scan)["findings"][0]
        self.assertEqual(row["type"], "other")
        self.assertEqual(row["raw_type"], "New scanner alert")
        self.assertEqual(row["severity"], "info")

    def test_missing_location(self):
        del self.finding["location"]
        with self.assertRaisesRegex(ValueError, r"Missing findings\[0\]\.location"):
            normalize_scan(self.scan)

    def test_conflicting_severity(self):
        self.finding["riskcode"] = 1
        with self.assertRaisesRegex(ValueError, "Conflicting values"):
            normalize_scan(self.scan)

    def test_duplicate_id(self):
        self.scan["findings"].append(dict(self.finding, location="/another-page"))
        with self.assertRaisesRegex(ValueError, "duplicate finding id f1"):
            normalize_scan(self.scan)

    def test_empty_findings(self):
        self.scan["findings"] = []
        self.assertEqual(normalize_scan(self.scan)["findings"], [])

    def test_missing_findings_list(self):
        del self.scan["findings"]
        with self.assertRaisesRegex(ValueError, "Expected exactly one"):
            normalize_scan(self.scan)

    def test_schema_rejects_unknown_severity(self):
        self.finding["severity"] = "urgent"
        with self.assertRaises(ValidationError) as error:
            FindingIn.model_validate(self.finding)
        self.assertEqual(error.exception.errors()[0]["loc"], ("severity",))

    def test_schema_accepts_missing_raw_type(self):
        self.assertIsNone(FindingIn.model_validate(self.finding).raw_type)


if __name__ == "__main__":
    unittest.main(verbosity=2)
