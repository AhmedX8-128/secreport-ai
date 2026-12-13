from unicodedata import normalize

DEDUCTION = {"critical": 25, "high": 15, "medium": 7, "low": 2, "info": 0}


def _grade(score):
    for minimum, grade in [(90, "A"), (80, "B"), (70, "C"), (60, "D")]:
        if score >= minimum:
            return grade
    return "F"


def group_findings(normalized_scan: dict) -> dict:
    by_name = {}
    for row in normalized_scan["findings"]:
        raw = row.get("raw_type") or row["type"]
        name = " ".join(normalize("NFKC", raw).casefold().split())
        by_name.setdefault((row["type"], name), []).append(row)
    groups = []
    for (kind, _), members in by_name.items():
        highest = max((row["severity"] for row in members), key=DEDUCTION.__getitem__)
        groups.append(
            {
                "type": kind,
                "raw_type": members[0].get("raw_type") or kind,
                "severity": highest,
                "deduction": DEDUCTION[highest],
                "finding_ids": [row["id"] for row in members],
                "locations": list(dict.fromkeys(row["location"] for row in members)),
                "count": len(members),
            }
        )
    groups.sort(key=lambda g: (-g["deduction"], g["type"], g["raw_type"].casefold()))
    for index, group in enumerate(groups, 1):
        group["group_id"] = f"g{index}"
    score = max(0, 100 - sum(g["deduction"] for g in groups)) if groups else None
    return {
        **normalized_scan,
        "groups": groups,
        "score": score,
        "grade": _grade(score) if score is not None else None,
    }
