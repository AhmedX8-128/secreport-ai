from typing import Annotated, Literal, Optional

from pydantic import BaseModel, ConfigDict, StringConstraints


class FindingIn(BaseModel):
    id: str
    type: str
    raw_type: Optional[str] = None
    severity: Literal["info", "low", "medium", "high", "critical"]
    location: str
    parameter: Optional[str] = None
    evidence: Optional[str] = None
    tool: Optional[str] = None



ReportText = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1400)
]


class GroupAnalysis(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    group_id: ReportText
    summary: ReportText
    potential_impact: Optional[ReportText]
    recommended_action: ReportText
    evidence_finding_ids: list[ReportText]


class AnalysisResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    groups: list[GroupAnalysis]
