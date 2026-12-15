"""Shared disposable fixture budget across checkpoints; never paid-provider billing."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from .experiment_registry import canonical,digest
from .intelligence_checkpoint import connect
from .intelligence_budget import DEFAULT_LIMITS,usage,zero
from .intelligence_providers import MAX_BYTES,prepare,encode
from .intelligence_portability import publish_file
from .provider_readiness import state,rejects
from .provider_credentials import policy as credential_policy

TASKS=(("nominal","SUPERVISOR"),("data_gap","MARKET_INTELLIGENCE"),
       ("validation_veto","VALIDATION"),("risk_veto","RISK"))
LIMITS={**DEFAULT_LIMITS,"attempts":2}
TERMINALS=("RECONCILED_FIXTURE","UNCERTAIN_CHARGE")

def policy():
    body={"classification":"SHARED_FIXTURE_EXPENDITURE_POLICY_ONLY",
          "credential_policy_sha256":credential_policy()["sha256"],
          "limits":dict(LIMITS),"response_allowance_bytes":MAX_BYTES,
          "tasks":[{"scenario":s,"role":r} for s,r in TASKS],
          "accounting":"LIFETIME_RESERVATION_NO_REFUND",
          "scope":"ONE_SHARED_DISPOSABLE_SQLITE_LEDGER",
          "actual_calls_ceiling":0,"actual_spend_ceiling":0,
          "automatic_retry":False,"automatic_fallback":False,
          "research_admission":False,"production_admission":False,
          "release_authorized":False,"promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def request(task):
    if type(task) is not int or not 0<=task<len(TASKS):
        raise ValueError("unknown fixed budget task")
    scenario,role=TASKS[task]
    req,_,_=prepare(state(scenario),role)
    return req

def reservation(task,seq,previous,charged,active):
    req=request(task)
    if task in active:
        raise PermissionError("duplicate fixture task")
    charge=usage(len(encode(req)),MAX_BYTES)
    if any(charged[k]+charge[k]>LIMITS[k] for k in LIMITS):
        raise PermissionError("shared fixture budget exhausted")
    body={"seq":seq,"kind":"RESERVATION","task":task,"previous":previous,
          "request_sha256":req["sha256"],"charge":charge}
    return dict(body,sha256=digest(body))

def terminal(task,seq,previous,active,reservation_sha256,status,response_bytes):
    if type(task) is not int or task not in active or active[task]["status"]!="STARTED":
        raise PermissionError("fixture task no longer owns outcome")
    item=active[task]["reservation"]
    if type(reservation_sha256) is not str or reservation_sha256!=item["sha256"]:
        raise PermissionError("reservation identity mismatch")
    if type(status) is not str or status not in TERMINALS:
        raise ValueError("invalid terminal status")
    measured=None
    if status=="RECONCILED_FIXTURE":
        if type(response_bytes) is not int or not 0<=response_bytes<=MAX_BYTES:
            raise ValueError("invalid fabricated response length")
        measured=usage(len(encode(request(task))),response_bytes)
        if any(measured[k]>item["charge"][k] for k in measured):
            raise ValueError("fixture usage exceeds reservation")
    elif response_bytes is not None:
        raise ValueError("uncertain usage must remain unknown")
    body={"seq":seq,"kind":"OUTCOME","task":task,"previous":previous,
          "reservation_sha256":reservation_sha256,"status":status,
          "fabricated_response_bytes":response_bytes,"reconciled_fixture_usage":measured}
    return dict(body,sha256=digest(body))

def read(db):
    p=policy()
    if db.execute("SELECT policy FROM meta LIMIT 2").fetchall()!=[(canonical(p),)]:
        raise ValueError("shared fixture policy mismatch")
    rows=db.execute("SELECT seq,event FROM events ORDER BY seq LIMIT 5").fetchall()
    if len(rows)>4:
        raise ValueError("excess shared fixture events")
    charged=zero()
    measured=zero()
    active={}
    previous=p["sha256"]
    events=[]
    for n,(seq,raw) in enumerate(rows,1):
        if seq!=n or type(raw) is not str or len(raw)>8192:
            raise ValueError("invalid shared fixture sequence")
        event=json.loads(raw)
        task=event["task"]
        if event["kind"]=="RESERVATION":
            row=reservation(task,n,previous,charged,active)
            for k,v in row["charge"].items(): charged[k]+=v
            active[task]={"reservation":row,"status":"STARTED"}
        elif event["kind"]=="OUTCOME":
            row=terminal(task,n,previous,active,event["reservation_sha256"],
                         event["status"],event["fabricated_response_bytes"])
            active[task]["status"]=row["status"]
            for k,v in (row["reconciled_fixture_usage"] or {}).items(): measured[k]+=v
        else:
            raise ValueError("unknown fixture event")
        if canonical(row)!=raw:
            raise ValueError("shared fixture receipt mismatch")
        events.append(row)
        previous=row["sha256"]
    return {"policy_sha256":p["sha256"],"events":events,"head":previous,
            "charged":charged,"remaining":{k:LIMITS[k]-charged[k] for k in LIMITS},
            "reconciled_fixture_usage":measured,
            "active":active,"uncertain_count":sum(x["status"]=="UNCERTAIN_CHARGE" for x in active.values())}

def create(path):
    path=Path(path)
    with TemporaryDirectory(dir=path.parent) as temp:
        dbpath=Path(temp)/"fixture.db"
        fd=os.open(dbpath,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        os.close(fd)
        with closing(connect(dbpath)) as db,db:
            db.execute("CREATE TABLE meta(policy TEXT NOT NULL)")
            db.execute("CREATE TABLE events(seq INTEGER PRIMARY KEY,event TEXT NOT NULL)")
            db.execute("INSERT INTO meta VALUES(?)",(canonical(policy()),))
        publish_file(dbpath,path)

def snapshot(path):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN")
        return read(db)

def reserve(path,task):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        s=read(db)
        row=reservation(task,len(s["events"])+1,s["head"],s["charged"],s["active"])
        db.execute("INSERT INTO events VALUES(?,?)",(row["seq"],canonical(row)))
        read(db)
        return row

def finish(path,task,reservation_sha256,status,response_bytes=None):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        s=read(db)
        row=terminal(task,len(s["events"])+1,s["head"],s["active"],
                     reservation_sha256,status,response_bytes)
        db.execute("INSERT INTO events VALUES(?,?)",(row["seq"],canonical(row)))
        read(db)
        return row

def qualification():
    with TemporaryDirectory() as tmp:
        path=Path(tmp)/"serial.db"
        create(path)
        a=reserve(path,0)
        b=reserve(path,1)
        before=snapshot(path)
        cases=[]
        def denial(label,fn,errors):
            prior=snapshot(path)
            rejects(fn,errors)
            if snapshot(path)!=prior:
                raise RuntimeError("denial changed fixture ledger")
            cases.append({"case":label,"status":"DENY_NO_MUTATION"})
        denial("duplicate",lambda:reserve(path,0),PermissionError)
        denial("exhausted",lambda:reserve(path,2),PermissionError)
        denial("wrong_receipt",lambda:finish(path,0,b["sha256"],"RECONCILED_FIXTURE",100),PermissionError)
        denial("over_allowance",lambda:finish(path,0,a["sha256"],"RECONCILED_FIXTURE",MAX_BYTES+1),ValueError)
        finish(path,0,a["sha256"],"RECONCILED_FIXTURE",100)
        finish(path,1,b["sha256"],"UNCERTAIN_CHARGE")
        denial("duplicate_outcome",lambda:finish(path,0,a["sha256"],"RECONCILED_FIXTURE",100),PermissionError)
        denial("late_uncertain_outcome",lambda:finish(path,1,b["sha256"],"RECONCILED_FIXTURE",100),PermissionError)
        denial("no_refund",lambda:reserve(path,3),PermissionError)
        after=snapshot(path)
        if after["charged"]!=before["charged"] or after["uncertain_count"]!=1:
            raise RuntimeError("reservation retention mismatch")
        race=[]
        for repeat in range(3):
            path=Path(tmp)/("race-"+str(repeat)+".db")
            create(path)
            barrier=Barrier(4)
            def contender(task):
                barrier.wait(timeout=10)
                try:
                    reserve(path,task)
                    return True
                except PermissionError:
                    return False
            with ThreadPoolExecutor(max_workers=4) as pool:
                outcomes=list(pool.map(contender,range(4)))
            result=snapshot(path)
            if sum(outcomes)!=2 or result["charged"]["attempts"]!=2 or len(result["events"])!=2:
                raise RuntimeError("shared reservation race mismatch")
            race.append({"trial":repeat+1,"contenders":4,"winners":2,"denied":2})
    body={"classification":"SHARED_EXPENDITURE_FIXTURE_QUALIFICATION_ONLY",
          "policy_sha256":policy()["sha256"],"serial_cases":cases,
          "serial_reservations":2,"serial_reconciled":1,"serial_uncertain":1,
          "serial_charged":after["charged"],"serial_remaining":after["remaining"],
          "serial_reconciled_usage":after["reconciled_fixture_usage"],
          "race_trials":race,"race_winners":6,"race_denied":6,
          "status":"PASS_SHARED_FIXTURE_BUDGET_ONLY","actual_api_spend":0,"model_calls":0,
          "economic_evaluations":0,"real_orders":0,"provider_connected":False,
          "research_admission":False,"production_admission":False,
          "release_authorized":False,"promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--qualification",action="store_true")
    a=p.parse_args()
    print(canonical(qualification() if a.qualification else policy()))

if __name__=="__main__":
    main()
