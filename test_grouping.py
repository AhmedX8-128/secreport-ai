import unittest

from grouping import group_findings
from llm_input import prepare_for_llm
from preprocessing import normalize_scan


def scan(names_and_levels):
    rows = [
        {"id": f"f{i}", "alert": name, "risk": level, "url": f"/page/{i}"}
        for i, (name, level) in enumerate(names_and_levels, start=1)
    ]
    return normalize_scan(
        {"scan_id": "s1", "target": "https://example.com", "alerts": rows}
    )


class GroupTests(unittest.TestCase):
    def test_thirty_pages_one_deduction(self):
        result = group_findings(scan([("xss", "low")] * 29 + [("xss", "high")]))
        (group,) = result["groups"]
        self.assertEqual((result["score"], result["grade"]), (85, "B"))
        self.assertEqual((group["count"], len(group["locations"])), (30, 30))
        (request_group,) = prepare_for_llm(result)["groups"]
        self.assertEqual(request_group["group_id"], group["group_id"])
        self.assertEqual(
            [m["finding_id"] for m in request_group["members"]], group["finding_ids"]
        )

    def test_distinct_names_and_order(self):
        result = group_findings(
            scan(
                [
                    ("Unknown A", "info"),
                    ("Unknown B", "medium"),
                    ("SQL Injection - MySQL", "low"),
                    ("SQL Injection", "critical"),
                ]
            )
        )
        self.assertEqual(
            [g["severity"] for g in result["groups"]],
            ["critical", "medium", "low", "info"],
        )
        self.assertEqual(result["score"], 66)
        self.assertEqual(result["grade"], "D")

    def test_score_floor_and_empty_scan(self):
        self.assertIsNone(group_findings(scan([]))["score"])
        result = group_findings(scan([(f"Alert {i}", "critical") for i in range(5)]))
        self.assertEqual((result["score"], result["grade"]), (0, "F"))
