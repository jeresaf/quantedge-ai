"""Append-only materialized memory of validated offline specialist products.

A derived local index, not a prompt store, training data, or authority. Every
read reconciles against the same queue journal in one database transaction.
"""
import argparse
from contextlib import closing
import json
from pathlib import Path
from . import agent_queue as q
from .experiment_registry import canonical,digest
from .intelligence_checkpoint import connect
from .intelligence_providers import validate_response

CLASS="PHASE14_VERIFIED_FIXTURE_MEMORY_ONLY"
MAX_RECORDS=q.CAPACITY*10

def derive(db):
    q.check(db)
    records={}
    for task, in db.execute("SELECT task FROM queue_task ORDER BY task"):
        spec,state=q.read_task(db,task) # verify the entire source journal first
        for seq,raw in db.execute("SELECT seq,receipt FROM queue_event WHERE task=? ORDER BY seq",(task,)):
            r=json.loads(raw)
            if r["kind"]!="FINISH" or r["outcome"]!="SUCCEEDED":continue
            cursor=r["step"]-1
            _,event,checkpoint=q.context(spec,cursor)
            cfg=q.configuration(spec,cursor)
            response=validate_response(checkpoint,event["role"],cfg["request"],r["response"].encode())
            body={"classification":CLASS,"task":task,"scenario":spec["scenario"],
                  "role":event["role"],"step":r["step"],"source_seq":seq,
                  "source_receipt_sha256":r["sha256"],"claim_sha256":r["claim_sha256"],
                  "request_sha256":cfg["request"]["sha256"],"response_sha256":response["sha256"],
                  "route_status":event["status"],"product":response["product"],
                  "external_data":False,"execution_authorized":False}
            row=dict(body,sha256=digest(body))
            records[(task,seq)]=canonical(row)
    q.require(len(records)<=MAX_RECORDS,"memory capacity exceeded")
    return records

def retained(db):
    rows=db.execute("SELECT task,source_seq,record FROM agent_memory ORDER BY task,source_seq LIMIT ?",(MAX_RECORDS+1,)).fetchall()
    q.require(len(rows)<=MAX_RECORDS,"memory capacity exceeded")
    result={}
    for task,seq,raw in rows:
        q.require(type(raw) is str and len(raw)<=q.MAX_BYTES*2 and (task,seq) not in result,
                  "invalid memory row")
        result[(task,seq)]=raw
    return result

def reconcile(db,*,refresh=False):
    expected=derive(db);stored=retained(db)
    q.require(all(expected.get(k)==v for k,v in stored.items()),"memory source mismatch")
    missing=sorted(set(expected)-set(stored))
    if missing and not refresh:raise PermissionError("memory index stale; explicit refresh required")
    for task,seq in missing:
        db.execute("INSERT INTO agent_memory VALUES(?,?,?)",(task,seq,expected[(task,seq)]))
    q.require(retained(db)==expected,"memory reconciliation failed")
    return expected,len(missing)

def refresh(path):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE");q.check(db)
        db.execute("CREATE TABLE IF NOT EXISTS agent_memory(task TEXT NOT NULL,source_seq INTEGER NOT NULL,record TEXT NOT NULL,PRIMARY KEY(task,source_seq))")
        rows,added=reconcile(db,refresh=True)
        return {"classification":CLASS,"records":len(rows),"added":added,
                "external_calls":0,"actual_api_spend":0,"promotion":"BLOCKED"}

def query(path,*,task=None,role=None):
    if task is not None:q.require(type(task) is str and 1<=len(task)<=64,"invalid task filter")
    if role is not None:q.require(type(role) is str and role in q.BY_NAME,"invalid role filter")
    with closing(connect(path)) as db,db:
        db.execute("BEGIN")
        rows,_=reconcile(db)
        records=[json.loads(rows[k]) for k in sorted(rows)]
        records=[r for r in records if (task is None or r["task"]==task) and (role is None or r["role"]==role)]
        return {"classification":CLASS,"records":records,"count":len(records),
                "external_calls":0,"actual_api_spend":0,"economic_evaluations":0,
                "real_orders":0,"research_admission":False,"production_admission":False,
                "release_authorized":False,"promotion":"BLOCKED"}

def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="action",required=True)
    for action in ("refresh","query"):
        a=sub.add_parser(action);a.add_argument("database",type=Path)
        if action=="query":
            a.add_argument("--task");a.add_argument("--role",choices=tuple(q.BY_NAME))
    a=p.parse_args()
    print(canonical(refresh(a.database) if a.action=="refresh" else query(a.database,task=a.task,role=a.role)))

if __name__=="__main__":main()
