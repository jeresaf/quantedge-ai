"""Atomic, fixed-fixture orchestration reference; no external agent authority."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from .experiment_registry import canonical,digest
from .intelligence_architecture import rehearse,SCENARIOS
from .intelligence_checkpoint import connect,validate,view,cancel_receipt
from .intelligence_portability import publish_file
from .intelligence_messaging import project
from .intelligence_specialists import run

CLASSIFICATION="SYNTHETIC_ATOMIC_ORCHESTRATION_ONLY"
SCHEMA=1

def reference(plan,events):
    checkpoint=view(plan,events,validate(plan,events))
    transcript=project(checkpoint)
    report=run(checkpoint)
    task=digest(plan["task"])
    previous=digest({"classification":CLASSIFICATION,"task_sha256":task})
    messages=transcript["messages"]
    acknowledgements=[]
    # Bind to stable message identities, not the changing prefix transcript hash.
    for message in messages:
        body={"sequence":message["sequence"],"task_sha256":task,
              "message_sha256":message["sha256"],
              "recipient_receipt_sha256":message["recipient_receipt_sha256"],
              "previous":previous,"status":"FIXTURE_ACKNOWLEDGED"}
        previous=digest(body)
        acknowledgements.append(dict(body,sha256=previous))
    # Every output has a route and exactly the recorded incoming dependencies.
    for event,output in zip(events,report["outputs"],strict=True):
        incoming=[m for m in messages if m["recipient_receipt_sha256"]==event["sha256"]]
        if output["route_receipt_sha256"]!=event["sha256"] or {
                m["sender"]:m["sender_receipt_sha256"] for m in incoming
                }!=event["input_receipts"]:
            raise ValueError("inconsistent fixture dependency")
    body={"classification":CLASSIFICATION,"checkpoint":checkpoint,
          "cursor":checkpoint["cursor"],"status":checkpoint["status"],
          "messages":messages,"acknowledgements":acknowledgements,
          "outputs":report["outputs"],"transcript_sha256":transcript["sha256"],
          "reference_report_sha256":report["sha256"],
          "recorded_products":sum(r["output"] is not None for r in report["outputs"]),
          "recorded_skips":sum(r["status"]=="NOT_ROUTED" for r in report["outputs"]),
          "model_calls":0,"economic_evaluations":0,"real_orders":0,
          "holdout_accessed":False,"production_admission":False,"promotion":"BLOCKED"}
    # The optimistic concurrency token commits all three sequences.
    return dict(body,head=digest(body))

def read_rows(db,table,limit):
    rows=db.execute("SELECT seq,record FROM "+table+" ORDER BY seq LIMIT ?",(limit+1,)).fetchall()
    if len(rows)>limit:
        raise ValueError("excess "+table+" records")
    records=[]
    for i,(seq,raw) in enumerate(rows,1):
        if seq!=i or type(raw) is not str or len(raw)>65536:
            raise ValueError("invalid "+table+" record")
        row=json.loads(raw)
        if type(row) is not dict or canonical(row)!=raw:
            raise ValueError("noncanonical "+table+" record")
        records.append(row)
    return records

def read(db):
    meta=db.execute("SELECT schema,scenario,task_sha256 FROM fixture LIMIT 2").fetchall()
    if len(meta)!=1 or meta[0][0]!=SCHEMA:
        raise ValueError("invalid orchestration metadata")
    plan=rehearse(meta[0][1])
    if meta[0][2]!=digest(plan["task"]):
        raise ValueError("fixture identity mismatch")
    events=read_rows(db,"route",10)
    result=reference(plan,events)
    # Compare canonical encodings to distinguish booleans from numbers.
    for table,expected in (("route",result["checkpoint"]["events"]),
                           ("message",result["messages"]),
                           ("acknowledgement",result["acknowledgements"]),
                           ("specialist_output",result["outputs"])):
        if canonical(read_rows(db,table,18 if table in ("message","acknowledgement") else 10))!=canonical(expected):
            raise ValueError("inconsistent "+table+" prefix")
    return plan,result

def create(path,scenario):
    plan=rehearse(scenario)
    path=Path(path)
    with TemporaryDirectory(prefix=".qe-orchestration-",dir=path.parent) as tmp:
        p=Path(tmp)/"fixture.db"
        fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        os.close(fd)
        with closing(connect(p)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE fixture(schema INTEGER NOT NULL,scenario TEXT NOT NULL,task_sha256 TEXT NOT NULL)")
            for table in ("route","message","acknowledgement","specialist_output"):
                db.execute("CREATE TABLE "+table+"(seq INTEGER PRIMARY KEY,record TEXT NOT NULL)")
            db.execute("INSERT INTO fixture VALUES(?,?,?)",(SCHEMA,scenario,digest(plan["task"])))
            _,result=read(db)
        if any(Path(str(p)+suffix).exists() for suffix in ("-journal","-wal","-shm")):
            raise ValueError("unexpected database sidecar")
        publish_file(p,path)
    return result

def snapshot(path):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN")
        return read(db)[1]

def advance(path,expected_cursor,expected_head,*,cancel=False):
    if (type(expected_cursor) is not int or expected_cursor<0 or
        type(expected_head) is not str or not re.fullmatch("[0-9a-f]{64}",expected_head)
        or type(cancel) is not bool):
        raise ValueError("invalid orchestration expectation")
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        plan,before=read(db)
        if before["cursor"]!=expected_cursor or before["head"]!=expected_head:
            raise PermissionError("stale orchestration state")
        if before["status"]!="PENDING":
            raise PermissionError("terminal fixture cannot advance")
        events=before["checkpoint"]["events"]
        event=cancel_receipt(plan,events) if cancel else plan["events"][len(events)]
        after=reference(plan,events+[event])
        groups=(("route",events,after["checkpoint"]["events"]),
                ("message",before["messages"],after["messages"]),
                ("acknowledgement",before["acknowledgements"],after["acknowledgements"]),
                ("specialist_output",before["outputs"],after["outputs"]))
        # Acknowledgements are inserted before the dependent output, in one transaction.
        for table,old,new in groups:
            if new[:len(old)]!=old:
                raise ValueError("non-monotonic "+table+" prefix")
            db.executemany("INSERT INTO "+table+" VALUES(?,?)",
                           [(i+1,canonical(row)) for i,row in enumerate(new) if i>=len(old)])
        actual=read(db)[1]
        if actual!=after:
            raise ValueError("committed reference differs")
        return actual

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    c=sub.add_parser("create")
    c.add_argument("database",type=Path);c.add_argument("--scenario",choices=SCENARIOS,default="nominal")
    s=sub.add_parser("show");s.add_argument("database",type=Path)
    for action in ("advance","cancel"):
        a=sub.add_parser(action);a.add_argument("database",type=Path)
        a.add_argument("--cursor",type=int,required=True);a.add_argument("--head",required=True)
    a=p.parse_args()
    if a.action=="create":
        result=create(a.database,a.scenario)
    elif a.action=="show":
        result=snapshot(a.database)
    else:
        result=advance(a.database,a.cursor,a.head,cancel=a.action=="cancel")
    print(canonical(result))

if __name__=="__main__":
    main()
