import json
import re

import requests

from llm_input import INSTRUCTIONS
from llm_output import validate_llm_output
from schemas import AnalysisResponse

DEFAULT_MODEL = "gemini-flash-latest"
BASE = "https://generativelanguage.googleapis.com/v1beta/models/"


class ProviderFailure(Exception):
    def __init__(self, code, status=502):
        super().__init__(code)
        self.code, self.status = code, status


def response_schema():

    schema = AnalysisResponse.model_json_schema()
    item = schema.pop("$defs")["GroupAnalysis"]
    schema["properties"]["groups"]["items"] = item

    def clean(value):
        if isinstance(value, list):
            return [clean(x) for x in value]
        if isinstance(value, dict):
            return {
                k: clean(v)
                for k, v in value.items()
                if k not in {"title", "minLength", "maxLength"}
            }
        return value

    return clean(schema)


def analyze(payload, key, model=DEFAULT_MODEL):
    if not key or not re.fullmatch(r"gemini-[a-zA-Z0-9._-]{1,80}", model):
        raise ProviderFailure("configuration", 503)
    body = {
        "systemInstruction": {"parts": [{"text": INSTRUCTIONS}]},
        "contents": [
            {
                "role": "user",
                "parts": [{"text": json.dumps(payload, ensure_ascii=False)}],
            }
        ],
        "generationConfig": {
            "responseMimeType": "application/json",
            "responseJsonSchema": response_schema(),
            "maxOutputTokens": 8192,
        },
    }
    try:
        result = requests.post(
            BASE + model + ":generateContent",
            json=body,
            headers={"x-goog-api-key": key},
            allow_redirects=False,
            timeout=(10, 180),
        )
    except requests.Timeout:
        raise ProviderFailure("timeout", 504) from None
    except requests.RequestException:
        raise ProviderFailure("network") from None
    if result.status_code == 429:
        raise ProviderFailure("quota", 429)
    if result.status_code in (401, 403):
        raise ProviderFailure("credentials", 503)
    if result.status_code == 404:
        raise ProviderFailure("model", 503)
    if result.status_code != 200:
        raise ProviderFailure("provider")
    try:
        candidate = result.json()["candidates"][0]
        if candidate["finishReason"] != "STOP":
            raise ProviderFailure("incomplete")
        raw = "".join(
            part["text"]
            for part in candidate["content"]["parts"]
            if not part.get("thought")
        )
        return validate_llm_output(payload, raw)
    except (
        TypeError,
        ValueError,
        KeyError,
        IndexError,
        AttributeError,
        RecursionError,
    ):
        raise ProviderFailure("invalid_output") from None
