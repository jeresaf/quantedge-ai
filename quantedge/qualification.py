"""Fail-closed research evidence checklist. No execution or promotion authority."""
from dataclasses import dataclass
import re

GATES=("G01","G02","G03","G04","G05","G06","G07","G08","G09","G10","G11","G12","G13","G14","G15")
@dataclass(frozen=True)
class Evidence:
    gate:str
    status:str
    artifact_sha256:str|None
    reason:str
    def __post_init__(self):
        if self.gate not in GATES or self.status not in ("PASS","FAIL","BLOCKED","NOT_APPLICABLE") or not isinstance(self.reason,str) or not self.reason.strip():
            raise ValueError("invalid gate record")
        if self.artifact_sha256 is not None and (not isinstance(self.artifact_sha256,str) or not re.fullmatch("[0-9a-f]{64}",self.artifact_sha256)):
            raise ValueError("invalid artifact digest")
        if self.status=="PASS" and self.artifact_sha256 is None:
            raise ValueError("passing gate requires evidence reference")

def assess(records):
    """Evidence references are unverified assertions; even all PASS cannot promote."""
    by={}
    for r in records:
        if not isinstance(r,Evidence) or r.gate in by: raise ValueError("duplicate or invalid gate")
        by[r.gate]=r
    missing=[g for g in GATES if g not in by]
    failures=[g for g in GATES if g in by and by[g].status=="FAIL"]
    pending=[g for g in GATES if g in by and by[g].status!="PASS"]
    return {"promotion":"BLOCKED","status":"REJECTED" if failures else "INDEPENDENT_REVIEW_REQUIRED",
            "missing":missing,"failed":failures,"pending":pending,
            "reason":"Evidence authenticity, applicability, independent approval and execution authority not implemented."}
