import json
import re

from llm_input import redact
from schemas import AnalysisResponse


def unique_fields(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("Duplicate JSON property")
        obj[key] = value
    return obj


def validate_llm_output(prepared_scan: dict, model_output: str | dict) -> dict:
    if isinstance(model_output, str):
        model_output = json.loads(model_output, object_pairs_hook=unique_fields)
    response = AnalysisResponse.model_validate(model_output)
    expected = {g["group_id"]: g for g in prepared_scan["groups"]}
    accepted = {}
    for analysis in response.groups:
        gid = analysis.group_id
        if gid not in expected or gid in accepted:
            raise ValueError("Unknown or duplicate group_id")
        members = expected[gid]["members"]
        ids = {m["finding_id"] for m in members}
        available = {m["finding_id"] for m in members if not m["evidence_missing"]}
        cited = analysis.evidence_finding_ids
        impact = analysis.potential_impact
        if impact and not available:
            raise ValueError("potential_impact must be null without evidence")
        if (
            bool(impact) != bool(cited)
            or len(cited) != len(set(cited))
            or not set(cited) <= available
        ):
            raise ValueError("Invalid evidence references")
        result = analysis.model_dump()
        for field in ("summary", "potential_impact", "recommended_action"):
            text = result[field]
            if not text:
                continue
            refs = set(re.findall(r"(?<![a-z0-9])f[0-9]+(?![a-z0-9])", text.casefold()))
            if not refs <= (set(cited) if field == "potential_impact" else ids):
                raise ValueError("Unsupported inline reference")
            result[field] = redact(text)
        accepted[gid] = result
    if expected.keys() != accepted.keys():
        raise ValueError("Missing groups")
    return {"groups": [accepted[gid] for gid in expected]}
