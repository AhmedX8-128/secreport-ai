import argparse
import json
import os
from pathlib import Path

import requests
from dotenv import load_dotenv

root = Path(__file__).resolve().parents[1]
load_dotenv(root / ".env")
parser = argparse.ArgumentParser()
parser.add_argument(
    "--live",
    action="store_true",
    help="Send the synthetic example to Gemini. Quotas apply.",
)
parser.add_argument("--excerpts", action="store_true")
args = parser.parse_args()
token = os.getenv("BACKEND_TOKEN")
if not token:
    raise SystemExit("Set BACKEND_TOKEN in .env and restart app.py")
response = requests.post(
    "http://127.0.0.1:5055/api/v2/analyze",
    params={"mode": "gemini" if args.live else "local", "excerpts": int(args.excerpts)},
    headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
    data=(root / "examples/sample.json").read_bytes(),
    timeout=(5, 450),
    allow_redirects=False,
)
if response.status_code != 200:
    raise SystemExit(f"{response.status_code} {response.text[:120]}")
body = response.json()
report = body["report"]
dest = root / "reports" / report["request_id"]
dest.mkdir(parents=True, exist_ok=False)
(dest / "report.json").write_text(
    json.dumps(report, indent=2, ensure_ascii=False), encoding="utf8"
)
(dest / "dashboard.html").write_text(body["dashboard_html"], encoding="utf8")
print(report["status"], report["warnings"], dest / "dashboard.html")
if report["status"] not in ("complete", "local", "empty"):
    raise SystemExit(2)
