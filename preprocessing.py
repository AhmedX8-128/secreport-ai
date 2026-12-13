import re
from unicodedata import normalize

from schemas import FindingIn

SEVERITIES = {"info", "low", "medium", "high", "critical"}
SEVERITY_ALIASES = {
    "informational": "info",
    "information": "info",
    "moderate": "medium",
    "important": "high",
}
ZAP_RISK_CODES = {"0": "info", "1": "low", "2": "medium", "3": "high"}
TYPE_ALIASES = {
    "xss": (
        "cross site scripting",
        "cross site scripting reflected",
        "cross site scripting persistent",
        "cross site scripting dom based",
    ),
    "sql_injection": (
        "sqli",
        "sql injection mysql",
        "sql injection postgresql",
        "sql injection sqlite",
        "sql injection oracle",
        "sql injection mssql",
    ),
    "missing_csp": ("content security policy csp header not set", "csp header not set"),
    "missing_hsts": ("strict transport security header not set", "hsts header not set"),
    "directory_listing": ("directory browsing",),
    "weak_ssl": ("weak cipher", "weak tls cipher"),
    "outdated_software": ("vulnerable js library",),
    "open_port": (),
}


def _field(record, names, path, *, required=False):
    values = []
    for name in names:
        value = record.get(name)
        if value is None:
            continue
        if not isinstance(value, str):
            raise ValueError(f"{path}.{name} must be text or null")
        if len(value) > (8192 if name == "evidence" else 512):
            raise ValueError(f"Field too long: {path}.{name}")
        if value.strip():
            values.append(value.strip())

    if len(set(values)) > 1:
        raise ValueError(f"Conflicting values for {path}.{names[0]}")
    if required and not values:
        raise ValueError(f"Missing {path}.{names[0]}")
    return values[0] if values else None


def _normalize_type(raw):
    name = " ".join(re.findall(r"[a-z0-9]+", normalize("NFKC", raw).casefold()))
    for key, aliases in TYPE_ALIASES.items():
        if name == key.replace("_", " ") or name in aliases:
            return key
    return "other"


def _normalize_severity(row, path):
    levels = set()
    for key in ("severity", "risk", "riskdesc"):
        value = _field(row, (key,), path)
        if value is None:
            continue

        label = re.fullmatch(r"([a-z]+)(?:\s*\([a-z]+\))?", value.lower())
        level = label.group(1) if label else ""
        level = SEVERITY_ALIASES.get(level, level)
        if level not in SEVERITIES:
            raise ValueError(f"Unknown {path}.{key}: {value!r}")
        levels.add(level)

    code = row.get("riskcode")
    if code is not None:
        level = ZAP_RISK_CODES.get(str(code).strip())
        if level is None:
            raise ValueError(f"Unknown {path}.riskcode: {code!r}")
        levels.add(level)
    if not levels:
        raise ValueError(f"Missing {path}.severity")
    if len(levels) > 1:
        raise ValueError(f"Conflicting values for {path}.severity")
    return levels.pop()


def _normalize_finding(row, path):
    if not isinstance(row, dict):
        raise ValueError(f"{path} must be an object")
    if "instances" in row:
        raise ValueError(f"{path}: nested instances require a source adapter")

    source_type = _field(row, ("type", "alert_name", "alert"), path, required=True)
    finding = {
        "id": _field(row, ("id", "finding_id"), path, required=True),
        "type": _normalize_type(source_type),
        "raw_type": _field(row, ("raw_type",), path) or source_type,
        "severity": _normalize_severity(row, path),
        "location": _field(row, ("location", "url", "path"), path, required=True),
        "parameter": _field(row, ("parameter", "param"), path),
        "evidence": _field(row, ("evidence",), path),
        "tool": _field(row, ("tool", "scanner"), path),
    }
    return FindingIn.model_validate(finding).model_dump()


def normalize_scan(raw_result: dict) -> dict:
    if not isinstance(raw_result, dict):
        raise ValueError("Expected a JSON object")
    keys = [key for key in ("findings", "alerts") if key in raw_result]
    if len(keys) != 1:
        raise ValueError("Expected exactly one findings or alerts list")
    list_name = keys[0]
    rows = raw_result[list_name]
    if not isinstance(rows, list):
        raise ValueError(f"{list_name} must be a list")

    if len(rows) > 200:
        raise ValueError("Maximum 200 findings")
    tech = raw_result.get("tech")
    if tech is None:
        tech = {}
    if not isinstance(tech, dict):
        raise ValueError("tech must be an object or null")

    result = {
        "scan_id": _field(raw_result, ("scan_id", "id"), "scan", required=True),
        "target": _field(raw_result, ("target", "target_url"), "scan", required=True),
        "scanned_at": _field(raw_result, ("scanned_at", "timestamp"), "scan"),
        "tech": {
            "server": _field(tech, ("server",), "tech"),
            "cms": _field(tech, ("cms",), "tech"),
        },
        "findings": [],
    }
    seen_ids = set()
    for index, row in enumerate(rows):
        path = f"{list_name}[{index}]"
        finding = _normalize_finding(row, path)
        finding_id = finding["id"]
        if finding_id in seen_ids:
            raise ValueError(f"{path}: duplicate finding id {finding_id}")
        seen_ids.add(finding_id)
        result["findings"].append(finding)
    return result
