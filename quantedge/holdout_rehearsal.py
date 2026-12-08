"""One-shot synthetic custody rehearsal, not a financial holdout release.

A trusted custodian supplies a binary classification fixture. No market-data
reader, network, arbitrary evaluator, model training or strategy execution.
"""
from pathlib import Path
from hashlib import sha256
import json
from .signed_budget import Budget,validate,current,clock,hex_value
from .experiment_registry import digest
from .admission import protect_dates
from datetime import date

MAX_BYTES=65536
MIN_ROWS=100
MAX_ROWS=2000

def plan(fixture_sha256,start,end):
    if not hex_value(fixture_sha256,64): raise ValueError("invalid fixture commitment")
    if type(start) is not str or type(end) is not str: raise ValueError("canonical dates required")
    a,b=date.fromisoformat(start),date.fromisoformat(end)
    if a.isoformat()!=start or b.isoformat()!=end: raise ValueError("canonical dates required")
    protect_dates(a,b)
    return {"schema":1,"classification":"SYNTHETIC_CUSTODY_REHEARSAL","fixture_sha256":fixture_sha256,
            "start":start,"end":end,"evaluator":"fixed-binary-agreement-v1",
            "code_sha256":{name:sha256((Path(__file__).parent/name).read_bytes()).hexdigest()
                           for name in ("holdout_rehearsal.py","signed_budget.py","admission.py")},
            "release":"AGGREGATE_COUNTS_ONLY","attempts":1}

def unique_pairs(items):
    out={}
    for key,value in items:
        if key in out: raise ValueError("duplicate fixture key")
        out[key]=value
    return out

def read_fixture(path,expected):
    p=Path(path)
    if p.is_symlink() or not p.is_file(): raise ValueError("unsafe fixture")
    with p.open("rb") as f: raw=f.read(MAX_BYTES+1)
    if len(raw)>MAX_BYTES or sha256(raw).hexdigest()!=expected:
        raise ValueError("fixture commitment mismatch")
    data=json.loads(raw,object_pairs_hook=unique_pairs)
    if type(data) is not dict or set(data)!={"schema","classification","pairs"} or type(data["schema"]) is not int or data["schema"]!=1 or data["classification"]!="SYNTHETIC_ONLY":
        raise ValueError("invalid synthetic fixture")
    rows=data["pairs"]
    if type(rows) is not list or not MIN_ROWS<=len(rows)<=MAX_ROWS:
        raise ValueError("fixture sample size invalid")
    if any(type(r) is not list or len(r)!=2 or any(type(x) is not int or x not in (0,1) for x in r) for r in rows):
        raise ValueError("binary fixture required")
    return rows

def evaluate_once(budget,envelope,fixture_path,*,at=None):
    """Consume a signed grant before reading fixture; return only fixed counts.

    Any exception or process interruption after admission consumes the grant.
    No resume/retry or result recovery interface is supplied. Caller and file
    ownership are trusted; this is not an isolated execution environment.
    """
    if type(budget) is not Budget: raise ValueError("synthetic budget required")
    at=current() if at is None else clock(at)
    validate(envelope,budget.policy,at)
    g=envelope["grant"]
    mandate=plan(g["fixture_sha256"],g["start"],g["end"])
    if g["attempts"]!=1 or g["campaign_id"]!=digest(mandate):
        raise PermissionError("one-shot mandate binding required")
    # No filesystem access to the fixture occurs before the committed attempt.
    gid=budget.admit(envelope,at=at)
    seq=budget.begin(gid,"sealed-fixture",digest(mandate),at=at)
    try:
        rows=read_fixture(fixture_path,g["fixture_sha256"])
        report={"schema":1,"status":"SYNTHETIC_REHEARSAL_COMPLETE","grant_id":gid,
                "campaign_id":g["campaign_id"],"observations":len(rows),
                "agreements":sum(a==b for a,b in rows),
                "reference_positive":sum(b for _,b in rows),
                "production_admission":False,"holdout_release":False,"promotion":"BLOCKED"}
        h=digest(report)
    except Exception:
        # Redact parser errors and paths; no individual observations leave the interface.
        budget.finish(gid,seq,"FAILED",digest({"status":"FIXTURE_REJECTED"}))
        budget.close(gid,"fixture rejected")
        raise ValueError("synthetic fixture rejected; allowance consumed") from None
    budget.finish(gid,seq,"OK",h)
    budget.close(gid,"synthetic aggregate produced")
    return dict(report,report_sha256=h)
