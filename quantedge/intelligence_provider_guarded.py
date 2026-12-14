"""Integrated offline provider/guarded fixture ledger; never real inference."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from .experiment_registry import canonical,digest
from .intelligence_architecture import rehearse,SCENARIOS
from .intelligence_checkpoint import connect,view,validate,cancel_receipt
from .intelligence_guarded import genesis,next_transition,state_view,check_expectation
from .intelligence_providers import prepare,encode,validate_response,MAX_BYTES
from .intelligence_budget import usage,zero,DEFAULT_LIMITS
from .intelligence_invocations import execute,FAILURES,MODES,MIN_DEADLINE,MAX_DEADLINE
from .intelligence_portability import publish_file
from .intelligence_consensus import notice,MAX_REQUIREMENTS

CLASSIFICATION="SYNTHETIC_PROVIDER_GUARDED_LEDGER_ONLY"
MAX_EVENTS=20+MAX_REQUIREMENTS

def policy(scenario,limits,deadline_ms,mode):
    plan=rehearse(scenario)
    if type(limits) is not dict or set(limits)!=set(DEFAULT_LIMITS):
        raise ValueError("invalid limits")
    if any(type(v) is not int or not 0<=v<=DEFAULT_LIMITS[k] for k,v in limits.items()):
        raise ValueError("invalid ceiling")
    if type(deadline_ms) is not int or not MIN_DEADLINE<=deadline_ms<=MAX_DEADLINE or mode not in MODES:
        raise ValueError("invalid offline invocation policy")
    body={"classification":CLASSIFICATION,"task":plan["task"],"limits":dict(limits),
          "deadline_ms":deadline_ms,"fault_mode":mode,"refunds":False}
    return plan,dict(body,sha256=digest(body))

def candidate(plan,latest,cancel):
    if latest["status"]!="PENDING":
        raise PermissionError("guarded workflow is terminal")
    events=latest["orchestration"]["checkpoint"]["events"]
    event=cancel_receipt(plan,events) if cancel else plan["events"][len(events)]
    events=events+[event]
    checkpoint=view(plan,events,validate(plan,events))
    request,_,_=prepare(checkpoint,event["role"])
    return checkpoint,request

def reservation(plan,config,latest,charged,previous,seq,cancel):
    if type(cancel) is not bool:
        raise ValueError("invalid cancellation")
    checkpoint,request=candidate(plan,latest,cancel)
    charge=usage(len(encode(request)),MAX_BYTES)
    if any(charged[k]+charge[k]>config["limits"][k] for k in charge):
        raise PermissionError("provider budget exhausted")
    body={"sequence":seq,"kind":"RESERVATION","previous":previous,
          "guarded_sha256":latest["sha256"],"request":request,"charge":charge,"cancel":cancel}
    return checkpoint,dict(body,sha256=digest(body))

def completion(plan,config,latest,reserved,checkpoint,seq,previous,status,raw):
    if status not in ("SUCCEEDED",*FAILURES):
        raise ValueError("invalid provider outcome")
    response=None
    updated=latest
    if status=="SUCCEEDED":
        if config["fault_mode"]!="normal":
            raise ValueError("fault fixture cannot succeed")
        request=reserved["request"]
        response=validate_response(checkpoint,request["role"],request,raw)
        updated=next_transition(plan,latest,reserved["cancel"])
        if updated["orchestration"]["checkpoint"]!=checkpoint or updated["orchestration"]["outputs"][-1]["output"]!=response["product"]:
            raise ValueError("provider and guarded evidence differ")
    elif raw is not None:
        raise ValueError("failed outcome cannot retain response")
    body={"sequence":seq,"kind":"OUTCOME","previous":previous,"reservation_sha256":reserved["sha256"],
          "status":status,"response":response,"guarded_sha256":updated["sha256"]}
    return updated,dict(body,sha256=digest(body))

def escalation(latest,notices,seq,previous,requirement_sha256):
    guarded=state_view(latest,notices)
    required=guarded["next_requirement"]
    if guarded["status"]!="BLOCKED" or required is None or required["sha256"]!=requirement_sha256:
        raise PermissionError("unexpected escalation requirement")
    receipt=notice(latest["consensus"],required,guarded["notice_head"])
    body={"sequence":seq,"kind":"ESCALATION_NOTICE","previous":previous,
          "guarded_sha256":latest["sha256"],"receipt":receipt}
    return dict(body,sha256=digest(body))

def read(db,expected_policy_sha256):
    meta=db.execute("SELECT config FROM fixture LIMIT 2").fetchall()
    if len(meta)!=1:
        raise ValueError("invalid fixture inventory")
    stored=meta[0][0]
    c=json.loads(stored)
    plan,config=policy(c["task"]["scenario"],c["limits"],c["deadline_ms"],c["fault_mode"])
    if stored!=canonical(config) or config["sha256"]!=expected_policy_sha256:
        raise ValueError("policy mismatch")
    latest=genesis(plan)
    charged=zero()
    previous=config["sha256"]
    pending=None
    checkpoint=None
    failure=None
    events=[]
    notices=[]
    rows=db.execute("SELECT seq,record FROM provider_event ORDER BY seq LIMIT ?",(MAX_EVENTS+1,)).fetchall()
    if len(rows)>MAX_EVENTS:
        raise ValueError("excess provider events")
    for i,(seq,raw) in enumerate(rows,1):
        if seq!=i or type(raw) is not str or len(raw)>65536 or failure:
            raise ValueError("invalid provider history")
        item=json.loads(raw)
        if item["kind"]=="RESERVATION" and pending is None:
            checkpoint,row=reservation(plan,config,latest,charged,previous,i,item["cancel"])
            pending=row
            for k,v in row["charge"].items():
                charged[k]+=v
        elif item["kind"]=="OUTCOME" and pending is not None:
            status=item["status"]
            response=encode(item["response"]) if item["response"] is not None else None
            latest,row=completion(plan,config,latest,pending,checkpoint,i,previous,status,response)
            pending=None
            if status!="SUCCEEDED":
                failure=status
        elif item["kind"]=="ESCALATION_NOTICE" and pending is None:
            try:
                row=escalation(latest,notices,i,previous,item["receipt"]["requirement_sha256"])
            except PermissionError as exc:
                raise ValueError("invalid persisted escalation") from exc
            notices.append(row["receipt"])
        else:
            raise ValueError("invalid invocation ordering")
        if canonical(row)!=raw:
            raise ValueError("provider evidence mismatch")
        previous=row["sha256"]
        events.append(row)
    guarded=state_view(latest,notices)
    status="PROVIDER_FAILED" if failure else "STARTED" if pending else guarded["status"]
    body={"classification":CLASSIFICATION,"policy":config,"cursor":guarded["cursor"],
          "status":status,"guarded":guarded,"events":events,"pending":pending,
          "failure":failure,"charged":charged,"remaining":{k:config["limits"][k]-v for k,v in charged.items()},
          "provider_event_head":previous,"model_calls":0,"actual_api_spend":0,
          "economic_evaluations":0,"real_orders":0,"holdout_accessed":False,
          "research_admission":False,"production_admission":False,"promotion":"BLOCKED"}
    return plan,dict(body,head=digest(body))

def create(path,scenario,limits=None,deadline_ms=3000,mode="normal"):
    _,config=policy(scenario,DEFAULT_LIMITS if limits is None else limits,deadline_ms,mode)
    path=Path(path)
    with TemporaryDirectory(prefix=".qe-provider-guarded-",dir=path.parent) as tmp:
        p=Path(tmp)/"fixture.db"
        os.close(os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600))
        with closing(connect(p)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE fixture(config TEXT NOT NULL)")
            db.execute("CREATE TABLE provider_event(seq INTEGER PRIMARY KEY,record TEXT NOT NULL)")
            db.execute("INSERT INTO fixture VALUES(?)",(canonical(config),))
            result=read(db,config["sha256"])[1]
        if any(Path(str(p)+s).exists() for s in ("-journal","-wal","-shm")):
            raise ValueError("unexpected sidecar")
        publish_file(p,path)
    return result

def snapshot(path,policy_sha256):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN")
        return read(db,policy_sha256)[1]

def reserve(path,policy_sha256,cursor,head,*,cancel=False):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        plan,before=read(db,policy_sha256)
        check_expectation(before,cursor,head)
        if before["status"]!="PENDING":
            raise PermissionError("no pending provider transition")
        checkpoint,row=reservation(plan,before["policy"],before["guarded"]["latest"],
                                   before["charged"],before["provider_event_head"],len(before["events"])+1,cancel)
        db.execute("INSERT INTO provider_event VALUES(?,?)",(row["sequence"],canonical(row)))
        return checkpoint,row,read(db,policy_sha256)[1]

def finish(path,policy_sha256,reservation_sha256,status,raw=None):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        plan,before=read(db,policy_sha256)
        pending=before["pending"]
        if before["status"]!="STARTED" or pending["sha256"]!=reservation_sha256:
            raise PermissionError("stale provider completion")
        latest=before["guarded"]["latest"]
        checkpoint,_=candidate(plan,latest,pending["cancel"])
        _,row=completion(plan,before["policy"],latest,pending,checkpoint,len(before["events"])+1,
                         before["provider_event_head"],status,raw)
        db.execute("INSERT INTO provider_event VALUES(?,?)",(row["sequence"],canonical(row)))
        return read(db,policy_sha256)[1]

def advance(path,policy_sha256,cursor,head,*,cancel=False):
    checkpoint,row,reserved=reserve(path,policy_sha256,cursor,head,cancel=cancel)
    config=reserved["policy"]
    status,raw=execute({"request":row["request"],"deadline_ms":config["deadline_ms"],"fault_mode":config["fault_mode"]})
    if status=="SUCCEEDED":
        try:
            validate_response(checkpoint,row["request"]["role"],row["request"],raw)
            if config["fault_mode"]!="normal":
                raise ValueError("fault fixture cannot succeed")
        except (ValueError,PermissionError):
            status,raw="INVALID_RESPONSE",None
    return finish(path,policy_sha256,row["sha256"],status,raw)

def recover(path,policy_sha256,reservation_sha256):
    return finish(path,policy_sha256,reservation_sha256,"INTERRUPTED")

def record_notice(path,policy_sha256,cursor,head,requirement_sha256):
    """Record a local notice only; cannot verify a reviewer or clear a block."""
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        _,before=read(db,policy_sha256)
        check_expectation(before,cursor,head)
        if before["status"]!="BLOCKED":
            raise PermissionError("no blocked decision to escalate")
        guarded=before["guarded"]
        row=escalation(guarded["latest"],guarded["notices"],len(before["events"])+1,
                       before["provider_event_head"],requirement_sha256)
        db.execute("INSERT INTO provider_event VALUES(?,?)",(row["sequence"],canonical(row)))
        after=read(db,policy_sha256)[1]
        if (after["status"]!="BLOCKED" or after["charged"]!=before["charged"] or
            after["guarded"]["outstanding_reviews"]!=guarded["outstanding_reviews"] or
            after["guarded"]["latest"]!=guarded["latest"]):
            raise ValueError("escalation changed protected state")
        return after

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    c=sub.add_parser("create")
    c.add_argument("database",type=Path);c.add_argument("--scenario",choices=SCENARIOS,default="nominal")
    c.add_argument("--max-attempts",type=int,default=10)
    for action in ("show","advance","cancel","recover","record-notice"):
        a=sub.add_parser(action);a.add_argument("database",type=Path)
        a.add_argument("--policy-sha256",required=True)
        if action in ("advance","cancel","record-notice"):
            a.add_argument("--cursor",type=int,required=True);a.add_argument("--head",required=True)
        if action=="record-notice":
            a.add_argument("--requirement",required=True)
        if action=="recover":
            a.add_argument("--reservation-sha256",required=True)
    a=p.parse_args()
    if a.action=="create":
        result=create(a.database,a.scenario,{**DEFAULT_LIMITS,"attempts":a.max_attempts})
    elif a.action=="show":
        result=snapshot(a.database,a.policy_sha256)
    elif a.action=="record-notice":
        result=record_notice(a.database,a.policy_sha256,a.cursor,a.head,a.requirement)
    elif a.action=="recover":
        result=recover(a.database,a.policy_sha256,a.reservation_sha256)
    else:
        result=advance(a.database,a.policy_sha256,a.cursor,a.head,cancel=a.action=="cancel")
    print(canonical(result))

if __name__=="__main__":
    main()
