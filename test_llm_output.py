import json
import unittest

from llm_input import prepare_for_llm
from llm_output import validate_llm_output
from preprocessing import normalize_scan


class OutputTests(unittest.TestCase):
    def setUp(self):
        scan = normalize_scan(
            {
                "scan_id": "s1",
                "target": "https://example.com",
                "findings": [
                    {
                        "id": "f1",
                        "type": "xss",
                        "severity": "high",
                        "location": "/search",
                    },
                    {
                        "id": "f2",
                        "type": "missing_hsts",
                        "severity": "low",
                        "location": "/",
                    },
                ],
            }
        )
        self.prepared = prepare_for_llm(scan)
        self.rows = [
            {
                "group_id": group["group_id"],
                "summary": "أبلغت الأداة عن تنبيه.",
                "potential_impact": None,
                "evidence_finding_ids": [],
                "recommended_action": "راجع تفاصيل التنبيه.",
            }
            for group in self.prepared["groups"]
        ]

    def test_json_and_dashboard_order(self):
        raw = json.dumps({"groups": self.rows[::-1]})
        self.assertEqual(validate_llm_output(self.prepared, raw), {"groups": self.rows})

    def test_group_identity_errors(self):
        first, second = self.rows
        for rows in ([first], [first, first], [first, dict(second, group_id="g9")]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                validate_llm_output(self.prepared, {"groups": rows})

    def test_contract_errors(self):
        first, second = self.rows
        for changes in (
            {"severity": "low"},
            {"score": 20},
            {"summary": " "},
            {"potential_impact": 42},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                validate_llm_output(
                    self.prepared, {"groups": [dict(first, **changes), second]}
                )
        del first["potential_impact"]
        with self.assertRaises(ValueError):
            validate_llm_output(self.prepared, {"groups": self.rows})

    def test_evidence_rule(self):
        self.rows[0]["potential_impact"] = "أثر محتمل للملاحظة f3."
        with self.assertRaisesRegex(ValueError, "null without evidence"):
            validate_llm_output(self.prepared, {"groups": self.rows})
        self.rows[0]["evidence_finding_ids"] = ["f3"]
        members = self.prepared["groups"][0]["members"]
        members.append(
            dict(
                members[0],
                finding_id="f3",
                evidence="مقتطف تجريبي",
                evidence_missing=False,
            )
        )
        self.assertEqual(
            validate_llm_output(self.prepared, {"groups": self.rows})["groups"],
            self.rows,
        )

    def test_empty_scan(self):
        self.assertEqual(
            validate_llm_output({"groups": []}, '{"groups": []}'), {"groups": []}
        )

    def test_malformed_json_and_extra_top_level(self):
        for raw in ("not json", {"groups": self.rows, "grade": "A"}):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                validate_llm_output(self.prepared, raw)
