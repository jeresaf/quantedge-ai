"""Shared lifetime budgets for offline specialist fixture invocations only."""
import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from .experiment_registry import canonical,digest
from .intelligence_checkpoint import connect
from .intelligence_portability import read_checkpoint,verify_bytes,publish_file
from .intelligence_providers import prepare,encode,validate_response,MAX_BYTES,PROVIDER
from .intelligence_invocations import execute,MODES,FAILURES,MIN_DEADLINE,MAX_DEADLINE

CLASSIFICATION="SYNTHETIC_SHARED_PROVIDER_BUDGET_ONLY"
DEFAULT_LIMITS={"attempts":10,"bytes":200000,"mock_units":50000,"mock_credits":150000}
MAX_LIMITS=dict(DEFAULT_LIMITS)
MAX_EVENTS=20

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def usage(input_bytes,output_bytes):
    """Artificial four-byte units and integer credits; not tokens or money."""
    a,b=(input_bytes+3)//4,(output_bytes+3)//4
    return {"attempts":1,"bytes":input_bytes+output_bytes,"mock_units":a+b,
            "mock_credits":2*a+3*b}

def zero():
    return dict.fromkeys(DEFAULT_LIMITS,0)

def policy(raw,checkpoint_sha256,limits,deadline_ms,mode):
    state=verify_bytes(raw,checkpoint_sha256)
    if type(limits) is not dict or set(limits)!=set(DEFAULT_LIMITS):
        raise ValueError("invalid budget inventory")
    for key,cap in MAX_LIMITS.items():
        if type(limits[key]) is not int or not 0<=limits[key]<=cap:
            raise ValueError("invalid budget ceiling: "+key)
    if type(deadline_ms) is not int or not MIN_DEADLINE<=deadline_ms<=MAX_DEADLINE:
        raise ValueError("invalid fixture deadline")
    if type(mode) is not str or mode not in MODES:
        raise ValueError("invalid fixture fault mode")
    body={"classification":CLASSIFICATION,"checkpoint_export_sha256":checkpoint_sha256,
          "limits":dict(limits),"deadline_ms":deadline_ms,"fault_mode":mode,
          "provider":PROVIDER,"accounting":"LIFETIME_RESERVATION_NO_REFUND",
          "response_allowance_bytes":MAX_BYTES,"mock_bytes_per_unit":4,
          "mock_input_credits_per_unit":2,"mock_output_credits_per_unit":3,
          "automatic_retry":False,"automatic_fallback":False}
    return state,dict(body,sha256=digest(body))

def reservation(state,config,role,sequence,previous,charged,active):
    if type(role) is not str or role in active:
        raise PermissionError("duplicate or invalid role reservation")
    request,_,_=prepare(state,role)
    input_bytes=len(encode(request))
    charge=usage(input_bytes,MAX_BYTES)
    for key,value in charge.items():
        if charged[key]+value>config["limits"][key]:
            raise PermissionError("budget exhausted: "+key)
    body={"sequence":sequence,"kind":"RESERVATION","role":role,
          "policy_sha256":config["sha256"],"previous":previous,
          "request":request,"request_bytes":input_bytes,"charge":charge}
    return dict(body,sha256=digest(body))

def terminal(state,config,reserved,sequence,previous,status,response):
    if type(status) is not str or status not in ("SUCCEEDED",*FAILURES):
        raise ValueError("invalid invocation status")
    accepted=None
    measured=zero()
    if status=="SUCCEEDED":
        if config["fault_mode"]!="normal" or type(response) is not bytes:
            raise ValueError("invalid successful response")
        accepted=validate_response(state,reserved["role"],reserved["request"],response)
        measured=usage(reserved["request_bytes"],len(response))
        if any(measured[k]>reserved["charge"][k] for k in measured):
            raise ValueError("response exceeded reservation")
    elif response is not None:
        raise ValueError("failure must not retain response")
    body={"sequence":sequence,"kind":"OUTCOME","role":reserved["role"],
          "policy_sha256":config["sha256"],"previous":previous,
          "reservation_sha256":reserved["sha256"],"status":status,
          "response_sha256":sha(response) if response is not None else None,
          "accepted_response_bytes":len(response) if response is not None else 0,
          "successful_fixture_usage":measured}
    return dict(body,sha256=digest(body)),accepted

def read(db,expected_policy_sha256):
    if type(expected_policy_sha256) is not str or not re.fullmatch("[0-9a-f]{64}",expected_policy_sha256):
        raise ValueError("expected budget policy fingerprint required")
    meta=db.execute("SELECT checkpoint,config FROM fixture LIMIT 2").fetchall()
    if len(meta)!=1:
        raise ValueError("invalid budget fixture")
    raw,stored=meta[0]
    config=json.loads(stored)
    state,expected=policy(raw,config["checkpoint_export_sha256"],config["limits"],
                          config["deadline_ms"],config["fault_mode"])
    if stored!=canonical(expected) or expected["sha256"]!=expected_policy_sha256:
        raise ValueError("budget policy mismatch")
    rows=db.execute("SELECT seq,receipt,response FROM budget_event ORDER BY seq LIMIT ?",(MAX_EVENTS+1,)).fetchall()
    if len(rows)>MAX_EVENTS:
        raise ValueError("excess budget events")
    events=[]
    active={}
    charged=zero()
    measured=zero()
    previous=expected["sha256"]
    for sequence,(seq,raw_receipt,blob) in enumerate(rows,1):
        if seq!=sequence or type(raw_receipt) is not str or len(raw_receipt)>65536:
            raise ValueError("invalid event sequence")
        item=json.loads(raw_receipt)
        if type(item) is not dict:
            raise ValueError("invalid budget event")
        role=item["role"]
        if item["kind"]=="RESERVATION":
            if blob is not None:
                raise ValueError("reservation cannot contain a response")
            try:
                row=reservation(state,expected,role,seq,previous,charged,active)
            except PermissionError as exc:
                raise ValueError("invalid stored reservation") from exc
            for key,value in row["charge"].items():
                charged[key]+=value
            active[role]={"reservation":row,"status":"STARTED","response":None}
        elif item["kind"]=="OUTCOME":
            if type(role) is not str or role not in active or active[role]["status"]!="STARTED":
                raise ValueError("outcome without active reservation")
            row,response=terminal(state,expected,active[role]["reservation"],seq,previous,item["status"],blob)
            active[role].update(status=row["status"],outcome=row,response=response)
            for key,value in row["successful_fixture_usage"].items():
                measured[key]+=value
        else:
            raise ValueError("unknown budget event")
        if raw_receipt!=canonical(row):
            raise ValueError("budget event fingerprint or content mismatch")
        events.append(row)
        previous=row["sha256"]
    result={"classification":CLASSIFICATION,"policy":expected,"events":events,
            "head":previous,"charged":charged,"remaining":{k:expected["limits"][k]-v for k,v in charged.items()},
            "successful_fixture_usage":measured,"invocations":active,
            "attempts_reserved":charged["attempts"],
            "attempts_pending":sum(v["status"]=="STARTED" for v in active.values()),
            "attempts_succeeded":sum(v["status"]=="SUCCEEDED" for v in active.values()),
            "attempts_failed":sum(v["status"] not in ("STARTED","SUCCEEDED") for v in active.values()),
            "actual_token_usage_measured":False,"actual_api_spend":0,
            "automatic_retry":False,"automatic_fallback":False,"model_calls":0,
            "economic_evaluations":0,"real_orders":0,"holdout_accessed":False,
            "research_admission":False,"production_admission":False,"promotion":"BLOCKED"}
    return state,result

def create(checkpoint,destination,checkpoint_sha256,limits=None,deadline_ms=3000,mode="normal"):
    raw=read_checkpoint(checkpoint)
    _,config=policy(raw,checkpoint_sha256,DEFAULT_LIMITS if limits is None else limits,deadline_ms,mode)
    destination=Path(destination)
    with TemporaryDirectory(prefix=".qe-budget-",dir=destination.parent) as tmp:
        p=Path(tmp)/"budget.db"
        fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        os.close(fd)
        with closing(connect(p)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE fixture(checkpoint BLOB NOT NULL,config TEXT NOT NULL)")
            db.execute("CREATE TABLE budget_event(seq INTEGER PRIMARY KEY,receipt TEXT NOT NULL,response BLOB)")
            db.execute("INSERT INTO fixture VALUES(?,?)",(raw,canonical(config)))
            result=read(db,config["sha256"])[1]
        if any(Path(str(p)+s).exists() for s in ("-journal","-wal","-shm")):
            raise ValueError("unexpected database sidecar")
        publish_file(p,destination)
    return result

def snapshot(path,policy_sha256):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN")
        return read(db,policy_sha256)[1]

def reserve(path,policy_sha256,role):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        state,before=read(db,policy_sha256)
        row=reservation(state,before["policy"],role,len(before["events"])+1,before["head"],
                        before["charged"],before["invocations"])
        db.execute("INSERT INTO budget_event VALUES(?,?,NULL)",(row["sequence"],canonical(row)))
        after=read(db,policy_sha256)[1]
        return state,row,after

def finish(path,policy_sha256,role,reservation_sha256,status,response=None):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        state,before=read(db,policy_sha256)
        item=before["invocations"].get(role)
        if item is None or item["status"]!="STARTED" or item["reservation"]["sha256"]!=reservation_sha256:
            raise PermissionError("invocation no longer owns completion")
        row,_=terminal(state,before["policy"],item["reservation"],len(before["events"])+1,
                       before["head"],status,response)
        db.execute("INSERT INTO budget_event VALUES(?,?,?)",(row["sequence"],canonical(row),response))
        return read(db,policy_sha256)[1]

def invoke(path,policy_sha256,role):
    state,row,reserved=reserve(path,policy_sha256,role)
    config=reserved["policy"]
    status,raw=execute({"request":row["request"],"fault_mode":config["fault_mode"],
                        "deadline_ms":config["deadline_ms"]})
    if status=="SUCCEEDED":
        try:
            validate_response(state,role,row["request"],raw)
            if config["fault_mode"]!="normal":
                raise ValueError("fault fixture cannot succeed")
        except (ValueError,PermissionError):
            status,raw="INVALID_RESPONSE",None
    return finish(path,policy_sha256,role,row["sha256"],status,raw)

def recover(path,policy_sha256,role,reservation_sha256):
    return finish(path,policy_sha256,role,reservation_sha256,"INTERRUPTED")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    c=sub.add_parser("create")
    c.add_argument("checkpoint",type=Path);c.add_argument("database",type=Path)
    c.add_argument("--sha256",required=True)
    for key,value in DEFAULT_LIMITS.items():
        c.add_argument("--max-"+key.replace("_","-"),type=int,default=value)
    c.add_argument("--deadline-ms",type=int,default=3000)
    c.add_argument("--fault-mode",choices=MODES,default="normal")
    for action in ("show","invoke","recover"):
        a=sub.add_parser(action);a.add_argument("database",type=Path)
        a.add_argument("--policy-sha256",required=True)
        if action!="show":
            a.add_argument("--role",required=True)
        if action=="recover":
            a.add_argument("--reservation-sha256",required=True)
    a=p.parse_args()
    if a.action=="create":
        result=create(a.checkpoint,a.database,a.sha256,{k:getattr(a,"max_"+k) for k in DEFAULT_LIMITS},
                      a.deadline_ms,a.fault_mode)
    elif a.action=="show":
        result=snapshot(a.database,a.policy_sha256)
    elif a.action=="invoke":
        result=invoke(a.database,a.policy_sha256,a.role)
    else:
        result=recover(a.database,a.policy_sha256,a.role,a.reservation_sha256)
    print(canonical(result))

if __name__=="__main__":
    main()
