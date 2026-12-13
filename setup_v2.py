import secrets
from pathlib import Path

from dotenv import dotenv_values, set_key

root = Path(__file__).resolve().parent
path = root / ".env"
if not path.exists():
    path.write_bytes((root / ".env.example").read_bytes())
if not dotenv_values(path).get("BACKEND_TOKEN"):
    set_key(str(path), "BACKEND_TOKEN", secrets.token_urlsafe(32), quote_mode="never")
print("Local configuration ready. Restart app.py after editing .env.")
