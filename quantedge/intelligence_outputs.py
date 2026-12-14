"""Persistent deterministic specialist output receipts for one fixed fixture.

This stores reference records, not external agent executions or economic results.
"""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from .experiment_registry import canonical,digest
from .intelligence_checkpoint import connect
from .intelligence_portability import read_checkpoint,verify_bytes,publish_file,MAX_BYTES
from .intelligence_messaging import project
from .intelligence_specialists import run

CLASSIFICATION="SYNTHETIC_PERSISTED_SPECIALIST_OUTPUTS_ONLY"
MAX_OUTPUTS=10

def read(db,expected_sha256):
    rows=db.execute("SELECT checkpoint FROM fixture LIMIT 2").fetchall()
    if len(rows)!=1 or type(rows[0][0]) is not bytes or len(rows[0][0])>MAX_BYTES:
        raise ValueError("invalid output fixture")
    state=verify_bytes(rows[0][0],expected_sha256)
    report=run(state)
    transcript=project(state)
    expected=report["outputs"]
    rows=db.execute("SELECT seq,record FROM specialist_output ORDER BY seq LIMIT ?",(MAX_OUTPUTS+1,)).fetchall()
    if len(rows)>len(expected):
        raise ValueError("excess output records")
    accepted=[]
    prior={}
    for i,(seq,raw) in enumerate(rows):
        row=expected[i]
        if seq!=i+1 or raw!=canonical(row):
            raise ValueError("invalid persisted output prefix")
        if any(prior.get(role)!=sha for role,sha in row["input_output_sha256"].items()):
            raise ValueError("output dependency missing")
        accepted.append(row)
        prior[row["role"]]=row["sha256"]
    previous=accepted[-1]["sha256"] if accepted else (
        expected[0]["previous"] if expected else report["head"])
    body={"classification":CLASSIFICATION,"checkpoint_export_sha256":expected_sha256,
          "checkpoint_status":state["status"],"transcript_sha256":transcript["sha256"],
          "reference_report_sha256":report["sha256"],"task_sha256":report["task_sha256"],
          "cursor":len(accepted),"head":previous,"output_count":len(expected),
          "outputs":accepted,"next_output":expected[len(accepted)] if len(accepted)<len(expected) else None,
          "status":"RECORDED" if len(accepted)==len(expected) else "PENDING",
          "recorded_products":sum(r["output"] is not None for r in accepted),
          "recorded_skips":sum(r["status"]=="NOT_ROUTED" for r in accepted),
          "model_calls":0,"economic_evaluations":0,"real_orders":0,
          "holdout_accessed":False,"production_admission":False,"promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def create(source,destination,expected_sha256):
    raw=read_checkpoint(source)
    verify_bytes(raw,expected_sha256)
    destination=Path(destination)
    with TemporaryDirectory(prefix=".qe-outputs-",dir=destination.parent) as tmp:
        p=Path(tmp)/"outputs.db"
        fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        os.close(fd)
        with closing(connect(p)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE fixture(checkpoint BLOB NOT NULL)")
            db.execute("CREATE TABLE specialist_output(seq INTEGER PRIMARY KEY,record TEXT NOT NULL)")
            db.execute("INSERT INTO fixture VALUES(?)",(raw,))
            result=read(db,expected_sha256)
        if any(Path(str(p)+suffix).exists() for suffix in ("-journal","-wal","-shm")):
            raise ValueError("unexpected database sidecar")
        publish_file(p,destination)
    return result

def snapshot(path,expected_sha256):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN")
        return read(db,expected_sha256)

def record(path,expected_sha256,expected_cursor,expected_head,output_sha256):
    if type(expected_cursor) is not int or expected_cursor<0:
        raise ValueError("invalid output cursor")
    for value in (expected_head,output_sha256):
        if type(value) is not str or not re.fullmatch("[0-9a-f]{64}",value):
            raise ValueError("invalid output fingerprint")
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        before=read(db,expected_sha256)
        if before["cursor"]!=expected_cursor or before["head"]!=expected_head:
            raise PermissionError("stale output record")
        row=before["next_output"]
        if row is None or row["sha256"]!=output_sha256:
            raise PermissionError("unexpected or duplicate output")
        db.execute("INSERT INTO specialist_output VALUES(?,?)",(row["sequence"],canonical(row)))
        return read(db,expected_sha256)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    c=sub.add_parser("create")
    c.add_argument("checkpoint",type=Path);c.add_argument("database",type=Path)
    c.add_argument("--sha256",required=True)
    for action in ("show","record"):
        a=sub.add_parser(action);a.add_argument("database",type=Path)
        a.add_argument("--sha256",required=True)
        if action=="record":
            a.add_argument("--cursor",type=int,required=True)
            a.add_argument("--head",required=True)
            a.add_argument("--output",required=True)
    a=p.parse_args()
    if a.action=="create":
        result=create(a.checkpoint,a.database,a.sha256)
    elif a.action=="show":
        result=snapshot(a.database,a.sha256)
    else:
        result=record(a.database,a.sha256,a.cursor,a.head,a.output)
    print(canonical(result))

if __name__=="__main__":
    main()
