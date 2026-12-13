import io
import json
import unittest
from unittest.mock import patch

import requests

from app import create_app


def simulated(groups):
    text = json.dumps(
        {
            "groups": [
                {
                    "group_id": g["group_id"],
                    "summary": "مراجعة التقرير",
                    "potential_impact": None,
                    "recommended_action": "راجع الأدلة",
                    "evidence_finding_ids": [],
                }
                for g in groups
            ]
        }
    )
    return {
        "candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": text}]}}]
    }


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app(
            {
                "TESTING": True,
                "GEMINI_API_KEY": "unit-test-only",
                "GEMINI_MODEL": "gemini-flash-latest",
            }
        )
        self.client = self.app.test_client()
        self.sample = self.client.get("/sample").get_json()
        mock = patch("gemini.requests.post")
        self.post = mock.start()
        self.addCleanup(mock.stop)
        self.view = self.client.post("/preview", json=self.sample).get_json()
        self.post.return_value.status_code = 200
        self.post.return_value.json.return_value = simulated(self.view["groups"])

    def send(self, path="/analyze", view=None):
        return self.client.post(
            path,
            json=self.sample,
            headers={"X-Report-Preview": (view or self.view)["preview_id"]},
        )

    def test_local_only_and_grouping(self):
        self.assertEqual(
            (self.view["score"], self.view["grade"], self.view["missing"]), (76, "C", 2)
        )
        self.assertEqual([g["count"] for g in self.view["groups"]], [2, 2, 1, 1])
        self.assertNotIn("unit-test-only", self.client.get("/health").text)
        self.post.assert_not_called()

    def test_multipart_equivalence(self):
        data = json.dumps(self.sample).encode()
        res = self.client.post(
            "/preview", data={"file": (io.BytesIO(data), "report.json")}
        )
        self.assertEqual(res.json, self.view)
        self.assertEqual(
            self.client.post(
                "/preview", data={"file": (io.BytesIO(data), "r.txt")}
            ).status_code,
            400,
        )

    def test_provider_contract(self):
        res = self.send("/predict")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(len(res.json["analysis"]["groups"]), 4)
        self.post.assert_called_once()
        args, kwargs = self.post.call_args
        self.assertTrue(args[0].endswith("/gemini-flash-latest:generateContent"))
        self.assertFalse(kwargs["allow_redirects"])
        self.assertEqual(kwargs["headers"]["x-goog-api-key"], "unit-test-only")
        body = kwargs["json"]
        self.assertIn("responseJsonSchema", body["generationConfig"])
        sent = body["contents"][0]["parts"][0]["text"]
        self.assertEqual(json.loads(sent), self.view["payload"])
        for value in (
            "example.org",
            "ops@",
            "demo-042",
            "A-17",
            "/help",
            "nginx",
            "Inventory",
            "unit-test-only",
        ):
            self.assertNotIn(value, json.dumps(body))

    def test_opt_in(self):
        v = self.client.post("/preview?excerpts=1", json=self.sample).json
        self.assertNotIn("ops@example.org", str(v))
        self.assertIn("Inventory", str(v["payload"]))
        self.assertEqual(self.send("/analyze?excerpts=1").status_code, 409)
        self.post.assert_not_called()
        self.assertEqual(self.send("/analyze?excerpts=1", v).status_code, 200)

    def test_no_key(self):
        self.app.config["GEMINI_API_KEY"] = ""
        self.assertEqual(self.send().json, {"error": "configuration"})
        self.post.assert_not_called()

    def test_empty(self):
        self.sample["findings"] = []
        v = self.client.post("/preview", json=self.sample).json
        self.assertIsNone(v["score"])
        self.assertIsNone(v["grade"])
        self.assertEqual(self.send().status_code, 422)
        self.post.assert_not_called()

    def test_stale_preview(self):
        self.sample["findings"].pop()
        self.assertEqual(self.send().status_code, 409)
        self.post.assert_not_called()

    def test_budget(self):
        self.sample["findings"] = [
            dict(self.sample["findings"][0], id=str(i), type="notice " + str(i))
            for i in range(16)
        ]
        self.assertFalse(self.client.post("/preview", json=self.sample).json["fits"])
        self.assertEqual(self.send().status_code, 413)
        self.post.assert_not_called()

    def test_duplicate_and_invalid_json(self):
        for body in ['{"id":"x","id":"x"}', "{", '{"value":NaN}', b"\xff"]:
            self.assertEqual(
                self.client.post(
                    "/preview", data=body, content_type="application/json"
                ).status_code,
                400,
            )
        self.assertEqual(
            self.client.post(
                "/preview", data=" " * 1048577, content_type="application/json"
            ).status_code,
            413,
        )

    def test_provider_errors(self):
        for status, code in [
            (429, "quota"),
            (403, "credentials"),
            (404, "model"),
            (500, "provider"),
        ]:
            self.post.return_value.status_code = status
            self.assertEqual(self.send().json, {"error": code})
        self.post.side_effect = requests.Timeout("private")
        self.assertEqual(self.send().json, {"error": "timeout"})
        self.post.side_effect = requests.ConnectionError("private")
        self.assertEqual(self.send().json, {"error": "network"})

    def test_untrusted_response(self):
        self.post.return_value.json.return_value = {
            "candidates": [{"finishReason": "MAX_TOKENS"}]
        }
        self.assertEqual(self.send().json, {"error": "incomplete"})
        result = simulated(self.view["groups"])
        part = result["candidates"][0]["content"]["parts"][0]
        data = json.loads(part["text"])
        data["groups"][0].update(
            potential_impact="unsupported", evidence_finding_ids=["f3"]
        )
        part["text"] = json.dumps(data)
        self.post.return_value.json.return_value = result
        self.assertEqual(self.send().json, {"error": "invalid_output"})

    def test_mixed_evidence(self):
        v = self.client.post("/preview?excerpts=1", json=self.sample).json
        result = simulated(v["groups"])
        part = result["candidates"][0]["content"]["parts"][0]
        data = json.loads(part["text"])
        self.post.return_value.json.return_value = result
        for fid, code in [("f2", 502), ("f3", 502), ("f99", 502), ("f1", 200)]:
            data["groups"][1].update(
                potential_impact="للعضو " + fid, evidence_finding_ids=[fid]
            )
            part["text"] = json.dumps(data)
            self.assertEqual(self.send("/analyze?excerpts=1", v).status_code, code)

    def test_origin_and_caching(self):
        r = self.client.post(
            "/preview", json=self.sample, headers={"Origin": "https://example.org"}
        )
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.headers["Cache-Control"], "no-store")
        self.assertNotIn("Access-Control-Allow-Origin", r.headers)
