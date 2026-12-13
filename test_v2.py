import unittest
from unittest.mock import patch

from app import create_app
from gemini import ProviderFailure
from test_service import simulated


class BackendTests(unittest.TestCase):
    def setUp(self):
        self.token = "a" * 42
        self.app = create_app(
            dict(
                TESTING=True,
                BACKEND_TOKEN=self.token,
                GEMINI_API_KEY="fake",
                GEMINI_MODEL="gemini-flash-latest",
                ALLOW_API_EXCERPTS=False,
                SERVICE_ONLY=False,
            )
        )
        self.client = self.app.test_client()
        self.data = self.client.get("/sample").json
        self.headers = {"Authorization": "Bearer " + self.token}
        p = patch("gemini.requests.post")
        self.post = p.start()
        self.addCleanup(p.stop)
        self.post.return_value.status_code = 200
        self.post.return_value.json.return_value = simulated(
            [{"group_id": "g" + str(i)} for i in range(1, 5)]
        )

    def send(self, options=""):
        return self.client.post(
            "/api/v2/analyze" + options, json=self.data, headers=self.headers
        )

    def test_auth(self):
        self.headers = {}
        self.assertEqual(self.send().status_code, 401)
        self.app.config["BACKEND_TOKEN"] = ""
        self.assertEqual(self.send().status_code, 503)
        self.post.assert_not_called()

    def test_disabled(self):
        self.assertEqual(self.send("?excerpts=1").status_code, 403)
        self.assertEqual(self.send("?mode=oops").status_code, 400)
        self.post.assert_not_called()

    def test_service_only(self):
        self.app.config["SERVICE_ONLY"] = True
        self.assertEqual(self.client.get("/").status_code, 404)
        self.assertEqual(self.client.post("/predict").status_code, 404)
        self.assertEqual(self.send("?mode=local").status_code, 200)

    def test_html(self):
        self.data["scan_id"] = "<script>alert(1)</script>"
        result = self.send("?mode=local").json
        self.assertNotIn("<script>", result["dashboard_html"])
        self.assertEqual(result["report"]["score"], 76)
        self.assertNotIn("ops@example.org", str(result))
        self.post.assert_not_called()

    def test_complete(self):
        res = self.send().json
        self.assertEqual(res["report"]["status"], "complete")
        self.assertEqual(res["report"]["groups"][0]["members"][0]["finding_id"], "B-20")
        outgoing = str(self.post.call_args.kwargs["json"]["contents"])
        self.assertNotIn("B-20", outgoing)
        self.assertIn("withheld", outgoing)
        self.assertIn("missing", outgoing)
        self.assertNotIn("Inventory", outgoing)

    def test_citations(self):
        self.app.config["ALLOW_API_EXCERPTS"] = True
        import json

        part = self.post.return_value.json.return_value["candidates"][0]["content"][
            "parts"
        ][0]
        content = json.loads(part["text"])
        content["groups"][1].update(
            potential_impact="example", evidence_finding_ids=["f1"]
        )
        part["text"] = json.dumps(content)
        group = self.send("?excerpts=1").json["report"]["groups"][1]
        self.assertEqual(group["analysis"]["source_evidence_ids"], ["A-17"])
        self.assertEqual(
            [x["evidence_status"] for x in group["members"]], ["provided", "missing"]
        )

    def test_empty(self):
        self.data["findings"] = []
        r = self.send().json["report"]
        self.assertEqual(r["status"], "empty")
        self.assertIsNone(r["score"])
        self.post.assert_not_called()

    def test_invalid(self):
        self.data["findings"] *= 2
        self.assertEqual(self.send().status_code, 400)
        self.post.assert_not_called()

    def test_unavailable(self):
        self.post.return_value.status_code = 429
        r = self.send().json["report"]
        self.assertEqual(r["warnings"], ["quota"])
        self.assertEqual(r["status"], "unavailable")
        self.assertEqual(r["group_count"], 4)

    @patch("gemini.analyze")
    def test_partial(self, provider):
        self.data["findings"] = [
            dict(self.data["findings"][0], id=str(i), type="group " + str(i))
            for i in range(18)
        ]
        provider.side_effect = [
            {
                "groups": [
                    dict(
                        group_id=f"g{i}",
                        summary="x",
                        recommended_action="y",
                        potential_impact=None,
                        evidence_finding_ids=[],
                    )
                    for i in range(1, 16)
                ]
            },
            ProviderFailure("timeout"),
        ]
        r = self.send().json["report"]
        self.assertEqual(r["status"], "partial")
        self.assertEqual(r["ai"]["validated_groups"], 15)
        self.assertEqual(r["warnings"], ["timeout"])
