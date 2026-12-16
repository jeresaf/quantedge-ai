"""Phase 12B: persisted fixed-fixture supervisor routing, no execution authority."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
from .experiment_registry import canonical,digest
from .intelligence_architecture import rehearse,SCENARIOS

CLASSIFICATION="SYNTHETIC_PERSISTED_ROUTING_ONLY"
SCHEMA=1

def connect(path,*,read_only=False):
    if type(read_only) is not bool:raise ValueError("boolean read-only flag required")
    return sqlite3.connect(Path(path).resolve().as_uri()+("?mode=ro" if read_only else "?mode=rw"),uri=True,timeout=5)

def cancel_receipt(plan,events):
    previous=events[-1]["sha256"] if events else digest(plan["task"])
    body={"seq":len(events)+1,"role":"MONITOR","action":"summarize_route",
          "product":"route_report","status":"FIXTURE_CANCELLED","reason":"operator_cancelled_fixture",
          "input_receipts":{e["role"]:e["sha256"] for e in events},"previous":previous}
    return dict(body,sha256=digest(body))

def validate(plan,events):
    if len(events)>len(plan["events"]):
        raise ValueError("too many persisted transitions")
    for i,event in enumerate(events):
        if event==plan["events"][i]:
            continue
        if i==len(events)-1 and event==cancel_receipt(plan,events[:i]):
            return "CANCELLED"
        raise ValueError("invalid persisted receipt at sequence "+str(i+1))
    if len(events)==len(plan["events"]):
        return plan["outcome"]
    return "PENDING"

def read(db):
    meta=db.execute("SELECT schema,scenario,task_sha256 FROM fixture").fetchall()
    if len(meta)!=1 or meta[0][0]!=SCHEMA:
        raise ValueError("invalid fixture metadata")
    _,scenario,task_hash=meta[0]
    plan=rehearse(scenario)
    if digest(plan["task"])!=task_hash:
        raise ValueError("fixture identity mismatch")
    rows=db.execute("SELECT seq,receipt FROM transition ORDER BY seq").fetchall()
    events=[]
    for i,(seq,raw) in enumerate(rows,1):
        event=json.loads(raw)
        if seq!=i or canonical(event)!=raw:
            raise ValueError("invalid persisted transition encoding")
        events.append(event)
    status=validate(plan,events)
    return plan,events,status

def view(plan,events,status):
    body={"classification":CLASSIFICATION,"task":plan["task"],"events":events,
          "cursor":len(events),"head":events[-1]["sha256"] if events else digest(plan["task"]),
          "status":status,"agent_implementations_invoked":0,"model_calls":0,
          "economic_evaluations":0,"real_orders":0,"holdout_accessed":False,
          "production_admission":False,"promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def create(path,scenario):
    plan=rehearse(scenario)
    path=Path(path)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    os.close(fd)
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE fixture(schema INTEGER NOT NULL,scenario TEXT NOT NULL,task_sha256 TEXT NOT NULL)")
        db.execute("CREATE TABLE transition(seq INTEGER PRIMARY KEY,receipt TEXT NOT NULL)")
        db.execute("INSERT INTO fixture VALUES(?,?,?)",(SCHEMA,scenario,digest(plan["task"])))
    return snapshot(path)

def snapshot(path):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN")
        return view(*read(db))

def advance(path,expected_cursor,expected_head,*,cancel=False):
    if type(expected_cursor) is not int or expected_cursor<0 or type(expected_head) is not str or type(cancel) is not bool:
        raise ValueError("invalid checkpoint expectation")
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        plan,events,status=read(db)
        before=view(plan,events,status)
        if expected_cursor!=before["cursor"] or expected_head!=before["head"]:
            raise PermissionError("stale checkpoint; read current state")
        if status!="PENDING":
            raise PermissionError("terminal fixture cannot advance")
        event=cancel_receipt(plan,events) if cancel else plan["events"][len(events)]
        db.execute("INSERT INTO transition VALUES(?,?)",(event["seq"],canonical(event)))
        return view(*read(db))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="action",required=True)
    c=sub.add_parser("create")
    c.add_argument("database",type=Path);c.add_argument("--scenario",choices=SCENARIOS,default="nominal")
    s=sub.add_parser("show");s.add_argument("database",type=Path)
    for action in ("advance","cancel"):
        a=sub.add_parser(action);a.add_argument("database",type=Path)
        a.add_argument("--cursor",type=int,required=True);a.add_argument("--head",required=True)
    args=parser.parse_args()
    if args.action=="create":
        result=create(args.database,args.scenario)
    elif args.action=="show":
        result=snapshot(args.database)
    else:
        result=advance(args.database,args.cursor,args.head,cancel=args.action=="cancel")
    print(canonical(result))

if __name__=="__main__":
    main()
