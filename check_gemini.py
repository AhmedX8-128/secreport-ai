import argparse

from app import app


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--live",
        action="store_true",
        help="Send one synthetic request to Google. Usage charges may apply.",
    )
    if not parser.parse_args().live:
        parser.print_help()
        return 0
    if not app.config["GEMINI_API_KEY"]:
        print("Set GEMINI_API_KEY locally in .env first.")
        return 1
    sample = {
        "scan_id": "demo",
        "target": "example.org",
        "findings": [
            {"id": "sample", "type": "Missing CSP", "location": "/", "severity": "low"}
        ],
    }
    with app.test_client() as client:
        view = client.post("/preview", json=sample).get_json()
        res = client.post(
            "/analyze", json=sample, headers={"X-Report-Preview": view["preview_id"]}
        )
    if res.status_code != 200:
        print("Gemini check failed:", res.get_json()["error"])
        return 1
    print("Validated one synthetic group with", res.get_json()["model"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
