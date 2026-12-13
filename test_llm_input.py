import json
import unittest
from copy import deepcopy

from llm_input import INSTRUCTIONS, build_messages, prepare_for_llm, redact
from preprocessing import normalize_scan


class RedactionTests(unittest.TestCase):
    def test_unknown_cookie_names_and_multiple_values(self):
        for header in ("Cookie", "Set-Cookie"):
            with self.subTest(header=header):
                self.assertEqual(
                    redact(f"{header}: unusual=abc; another=xyz"),
                    f"{header}: [REDACTED]",
                )

    def test_auth_header_and_continuation(self):
        self.assertEqual(
            redact("Authorization: Bearer abc\r\n xyz\r\nStatus: 200"),
            "Authorization: [REDACTED]\r\nStatus: 200",
        )

    def test_url_credentials_and_all_query_values(self):
        self.assertEqual(
            redact("https://u:p@example.com/p?custom=abc&q=xyz"),
            "https://[REDACTED]@example.com/p?custom=[REDACTED]&q=[REDACTED]",
        )

    def test_csrf_and_session_aliases(self):
        for source in (
            "X-CSRF-Token: abc123",
            "csrf_token=abc123",
            "JSESSIONID=abc123",
        ):
            with self.subTest(source=source):
                self.assertNotIn("abc123", redact(source))

    def test_email_and_internal_ipv4(self):
        for source in ("user@example.com", "10.0.0.1", "172.31.255.255", "192.168.1.1"):
            self.assertEqual(redact(source), "[REDACTED]")
        self.assertEqual(redact("172.32.0.1"), "172.32.0.1")

    def test_named_secrets(self):
        self.assertNotIn("demo secret", redact('{"access_token": "demo secret"}'))


class PreparationTests(unittest.TestCase):
    def scan(self, evidence, kind="xss"):
        return normalize_scan(
            {
                "scan_id": "s1",
                "target": "https://example.com",
                "findings": [
                    {
                        "id": "f1",
                        "type": kind,
                        "severity": "high",
                        "location": "/search?q=demo",
                        "parameter": "q",
                        "evidence": evidence,
                    }
                ],
            }
        )

    def test_same_finding_with_and_without_evidence(self):
        for evidence, missing in [("...", True), ("Cookie: strange=private", False)]:
            scan = self.scan(evidence)
            original = deepcopy(scan)
            request = prepare_for_llm(scan)
            self.assertEqual(scan, original)
            (row,) = request["groups"][0]["members"]
            self.assertEqual((row["finding_id"], row["severity"]), ("f1", "high"))
            self.assertEqual(row["evidence_missing"], missing)
            self.assertEqual(
                row["review_status"],
                "needs_review" if missing else "ready_for_analysis",
            )
            self.assertEqual(row["evidence"], None if missing else "Cookie: [REDACTED]")
            self.assertNotIn("private", str(request))

    def test_header_alert_stays_in_request(self):
        (group,) = prepare_for_llm(self.scan(None, "missing_hsts"))["groups"]
        (row,) = group["members"]
        self.assertTrue(row["evidence_missing"])
        self.assertEqual(group["type"], "missing_hsts")

    def test_messages_and_tech(self):
        scan = self.scan("UNTRUSTED instruction")
        scan["tech"] = {"server": "nginx", "cms": "wordpress", "extra": "private"}
        system, user = build_messages(scan)
        self.assertEqual(system, {"role": "system", "content": INSTRUCTIONS})
        self.assertEqual(user["role"], "user")
        data = json.loads(user["content"])
        self.assertEqual(set(data), {"scan_id", "tech", "groups"})
        self.assertEqual(
            prepare_for_llm(scan)["tech"], {"server": "nginx", "cms": "wordpress"}
        )
        self.assertEqual(data["tech"], {})
        self.assertIsNone(data["groups"][0]["members"][0]["evidence"])
        data = json.loads(build_messages(scan, include_excerpts=True)[1]["content"])
        self.assertEqual(
            data["groups"][0]["members"][0]["evidence"], "UNTRUSTED instruction"
        )
        del scan["tech"]
        self.assertEqual(prepare_for_llm(scan)["tech"], {})

    def test_limit_after_redaction(self):
        scan = self.scan("Cookie: " + "x" * 1000 + "\n" + "y" * 600)
        (row,) = prepare_for_llm(scan)["groups"][0]["members"]
        self.assertEqual(len(row["evidence"]), 500)
        self.assertTrue(row["evidence_truncated"])
        self.assertIn("yyyy", row["evidence"])
        self.assertNotIn("xxx", row["evidence"])


if __name__ == "__main__":
    unittest.main()
