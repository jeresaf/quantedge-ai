"""Research-program evidence catalogue and fail-closed admission review.

Historical summaries are not a complete attempt ledger. No authority to allocate
new research, release protected dates, or execute a strategy is implemented.
"""
from datetime import date
from pathlib import Path
import json
from .experiment_registry import digest
from .ledger_review import hash_id

EXPECTED=("economic","rotation","funding_flow")
RESERVED_START=date(2025,2,1)
RESERVED_END=date(2025,12,31)

def catalog(path):
    path=Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size>1024*1024:
        raise ValueError("bounded programme catalogue required")
    with path.open(encoding="utf-8") as f: data=json.load(f)
    if type(data) is not dict or set(data)!={"schema","studies","historical_completeness","reserved"} or data["schema"]!=1 or data["historical_completeness"]!="INCOMPLETE":
        raise ValueError("invalid programme catalogue")
    if data["reserved"]!=["2025-02-01","2025-12-31"]: raise ValueError("reserved dates changed")
    studies=data["studies"]
    if type(studies) is not list or tuple(s["study"] for s in studies)!=EXPECTED:
        raise ValueError("unexpected study inventory")
    runs=set();reports=set()
    for s in studies:
        if set(s)!={"study","commit","run","attempts","candidates","screens_passed","report_sha256","classification"}:
            raise ValueError("invalid study fields")
        if not isinstance(s["commit"],str) or len(s["commit"])!=40 or any(c not in "0123456789abcdef" for c in s["commit"]) or type(s["run"]) is not int or s["run"]<=0 or s["run"] in runs:
            raise ValueError("invalid study provenance")
        runs.add(s["run"])
        if any(type(s[k]) is not int for k in ("attempts","candidates","screens_passed")) or not 0<=s["screens_passed"]<=s["candidates"]<=s["attempts"] or s["classification"]!="EXPLORATORY_ONLY":
            raise ValueError("invalid study counts")
        hs=s["report_sha256"]
        if type(hs) is not list or not hs or any(not hash_id(h) or h in reports for h in hs) or len(set(hs))!=len(hs): raise ValueError("duplicate or invalid report identity")
        reports.update(hs)
    return data

def assess(data,requested_attempts,*,start,end):
    if type(requested_attempts) is not int or not 1<=requested_attempts<=2000 or type(start) is not date or type(end) is not date or start>end:
        raise ValueError("invalid research request")
    reasons=["HISTORICAL_ATTEMPT_INVENTORY_INCOMPLETE","NO_INDEPENDENT_BUDGET_AUTHORITY"]
    if start<=RESERVED_END and RESERVED_START<=end: reasons.append("RESERVED_PERIOD")
    # Deliberately no PASS path: even a complete local catalogue cannot authorize release.
    return {"status":"BLOCKED","requested_attempts":requested_attempts,
            "known_distinct_evaluations_lower_bound":sum(s["attempts"] for s in data["studies"]),
            "known_candidates":sum(s["candidates"] for s in data["studies"]),
            "known_descriptive_screens_passed":sum(s["screens_passed"] for s in data["studies"]),
            "reasons":reasons,"catalog_sha256":digest(data),"new_attempts_authorized":0,
            "holdout_release_authorized":False,"promotion":"BLOCKED"}
