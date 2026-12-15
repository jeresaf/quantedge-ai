"""Phase 14D–E: source-bound logical mailboxes and conservative feedback review.

No external model, arbitrary agent message, strategy modification or execution.
Role labels are logical destinations, not independently authenticated identities.
"""
import argparse
from contextlib import closing
import json
from pathlib import Path
from . import agent_queue as q,agent_memory as memory
from .experiment_registry import canonical,digest
from .intelligence_checkpoint import connect

CLASS="PHASE14_EVIDENCE_COLLABORATION_ONLY"
RECOMMENDATIONS=("DESIGN_COMPLETE_ONLY","STOP_DESIGN")
MAX_MESSAGES=memory.MAX_RECORDS*2
AUTHORITY={"external_calls":0,"actual_api_spend":0,"model_calls":0,"economic_evaluations":0,
           "real_orders":0,"new_attempts_authorized":0,"strategy_modified":False,
           "holdout_release_authorized":False,"research_admission":False,
           "production_admission":False,"release_authorized":False,"promotion":"BLOCKED"}

def setup(db):
    db.execute("CREATE TABLE IF NOT EXISTS collaboration_message(id TEXT PRIMARY KEY,record TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS collaboration_ack(id TEXT PRIMARY KEY,record TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS collaboration_review(task TEXT PRIMARY KEY,record TEXT NOT NULL)")

def source(db):
    rows,_=memory.reconcile(db)
    return [json.loads(rows[k]) for k in sorted(rows)]

def project(records):
    messages={}
    for r in records:
        sender=r["role"]
        if sender=="MONITOR":continue
        destinations=["MONITOR"]
        if r["route_status"]=="DESIGN_ROUTED":
            destinations.extend(role.name for role in q.BY_NAME.values()
                                if role.name!="MONITOR" and sender in role.requires)
        for recipient in sorted(set(destinations)):
            body={"classification":CLASS,"type":"VALIDATED_PRODUCT_NOTICE",
                  "task":r["task"],"scenario":r["scenario"],"sender":sender,"recipient":recipient,
                  "source_seq":r["source_seq"],"source_receipt_sha256":r["source_receipt_sha256"],
                  "memory_sha256":r["sha256"],"response_sha256":r["response_sha256"],
                  "route_status":r["route_status"],"product":r["product"],
                  "execution_authorized":False}
            msg=dict(body,sha256=digest(body))
            q.require(msg["sha256"] not in messages,"duplicate message identity")
            messages[msg["sha256"]]=msg
    q.require(len(messages)<=MAX_MESSAGES,"message bound exceeded")
    return messages

def retained(db,table,limit):
    # Table names selected only by internal allowlist.
    q.require(table in ("collaboration_message","collaboration_ack","collaboration_review"),"invalid table")
    key="task" if table=="collaboration_review" else "id"
    rows=db.execute(f"SELECT {key},record FROM {table} ORDER BY {key} LIMIT ?",(limit+1,)).fetchall()
    q.require(len(rows)<=limit,"collaboration bound exceeded")
    result={}
    for ident,raw in rows:
        q.require(type(raw) is str and len(raw)<=q.MAX_BYTES*2 and ident not in result,"invalid stored record")
        row=json.loads(raw)
        q.require(canonical(row)==raw,"noncanonical collaboration record")
        result[ident]=row
    return result

def order(messages):
    return sorted(messages,key=lambda m:(m["source_seq"],m["sender"],m["sha256"]))

def acknowledgment(msg,prior):
    body={"classification":CLASS,"type":"LOGICAL_RECEIPT_ACK_ONLY",
          "task":msg["task"],"recipient":msg["recipient"],"message_sha256":msg["sha256"],
          "previous":prior,"execution_authorized":False}
    return dict(body,sha256=digest(body))

def mailbox(db,*,refresh=False):
    records=source(db)
    expected=project(records)
    stored=retained(db,"collaboration_message",MAX_MESSAGES)
    q.require(all(canonical(expected.get(k))==canonical(v) for k,v in stored.items()),"mailbox source mismatch")
    missing=sorted(set(expected)-set(stored))
    if missing and not refresh:raise PermissionError("mailbox stale; explicit refresh required")
    for key in missing:
        db.execute("INSERT INTO collaboration_message VALUES(?,?)",(key,canonical(expected[key])))
    q.require(canonical(retained(db,"collaboration_message",MAX_MESSAGES))==canonical(expected),"mailbox mismatch")
    acks=retained(db,"collaboration_ack",MAX_MESSAGES)
    q.require(set(acks)<=set(expected),"acknowledgment without message")
    groups={}
    for msg in expected.values():groups.setdefault((msg["task"],msg["recipient"]),[]).append(msg)
    for (task,role),items in groups.items():
        previous=digest({"task":task,"recipient":role,"classification":CLASS})
        gap=False
        for msg in order(items):
            ack=acks.get(msg["sha256"])
            if ack is None:gap=True;continue
            q.require(not gap and canonical(ack)==canonical(acknowledgment(msg,previous)),
                      "acknowledgment order or provenance mismatch")
            previous=ack["sha256"]
    return records,expected,acks,len(missing)

def task_messages(messages,task,role):
    q.require(type(role) is str and role in q.BY_NAME,"unknown logical recipient")
    q.require(type(task) is str and 1<=len(task)<=64,"invalid task")
    return order(m for m in messages.values() if m["task"]==task and m["recipient"]==role)

def refresh(path):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE");setup(db)
        _,messages,acks,added=mailbox(db,refresh=True)
        return {"classification":CLASS,"messages":len(messages),"added":added,
                "acknowledged":len(acks),**AUTHORITY}

def inbox(path,task,recipient):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN");q.read_task(db,task)
        _,messages,acks,_=mailbox(db)
        items=task_messages(messages,task,recipient)
        return {"classification":CLASS,"task":task,"recipient":recipient,
                "messages":[dict(m,acknowledged=m["sha256"] in acks) for m in items],**AUTHORITY}

def acknowledge(path,task,recipient,message_sha256):
    q.require(q.hex64(message_sha256),"message identity required")
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE");q.read_task(db,task)
        _,messages,acks,_=mailbox(db)
        items=task_messages(messages,task,recipient)
        pending=next((m for m in items if m["sha256"] not in acks),None)
        if pending is None or pending["sha256"]!=message_sha256:
            raise PermissionError("duplicate, foreign or out-of-order message")
        previous=digest({"task":task,"recipient":recipient,"classification":CLASS})
        for m in items:
            if m["sha256"]==message_sha256:break
            previous=acks[m["sha256"]]["sha256"]
        ack=acknowledgment(pending,previous)
        db.execute("INSERT INTO collaboration_ack VALUES(?,?)",(message_sha256,canonical(ack)))
        mailbox(db)
        return ack

def decision(db,records,task,recommendation):
    q.require(type(recommendation) is str and recommendation in RECOMMENDATIONS,"unsupported recommendation")
    _,state=q.read_task(db,task)
    if state["status"] not in q.TERMINAL:raise PermissionError("terminal task required")
    rows=[r for r in records if r["task"]==task]
    vetoes=[r for r in rows if r["route_status"]=="FIXTURE_VETO"]
    status=state["status"]
    q.require(status!="VETOED" or len(vetoes)==1,"veto evidence missing")
    q.require(status!="COMPLETE" or (not vetoes and len(rows)==10),"complete evidence missing")
    allowed=status=="COMPLETE" and recommendation=="DESIGN_COMPLETE_ONLY"
    if vetoes:
        followup={"MARKET_INTELLIGENCE":"REVIEW_DATA_COMPLETENESS",
                  "VALIDATION":"REVIEW_SPECIFICATION_COMPLETENESS",
                  "RISK":"REVIEW_FIXTURE_WORK_LIMIT"}[vetoes[0]["role"]]
    elif status=="COMPLETE":followup="DOCUMENT_REVIEWED_DESIGN"
    else:followup={"FAILED":"INVESTIGATE_WORKER_FAILURE","CANCELLED":"REVIEW_CANCELLATION",
                   "INTERRUPTED":"REVIEW_INTERRUPTED_CLAIM"}[status]
    body={"classification":CLASS,"type":"SUPERVISORY_FEEDBACK_PROPOSAL_ONLY",
          "task":task,"source_head":state["head"],"terminal_status":status,
          "recommendation":recommendation,"disagreement":recommendation=="DESIGN_COMPLETE_ONLY" and not allowed,
          "decision":"DESIGN_COMPLETE_ONLY" if allowed else "STOP_DESIGN",
          "veto_evidence":[{"role":r["role"],"memory_sha256":r["sha256"]} for r in vetoes],
          "evidence_sha256":[r["sha256"] for r in rows],"followup":followup,
          "followup_status":"PROPOSED_NOT_APPLIED","execution_authorized":False,**AUTHORITY}
    return dict(body,sha256=digest(body))

def verified_reviews(db,records):
    rows=retained(db,"collaboration_review",q.CAPACITY)
    for task,row in rows.items():
        q.require(canonical(row)==canonical(decision(db,records,task,row["recommendation"])),
                  "review evidence mismatch")
    return rows

def review(path,task,head,recommendation):
    q.require(q.hex64(head),"exact terminal head required")
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        records,_,_,_=mailbox(db)
        rows=verified_reviews(db,records)
        if task in rows:raise PermissionError("task already reviewed")
        result=decision(db,records,task,recommendation)
        if result["source_head"]!=head:raise PermissionError("stale task head")
        db.execute("INSERT INTO collaboration_review VALUES(?,?)",(task,canonical(result)))
        verified_reviews(db,records)
        return result

def feedback(path):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN");records,_,_,_=mailbox(db)
        rows=verified_reviews(db,records)
        return {"classification":CLASS,"reviews":[rows[k] for k in sorted(rows)],**AUTHORITY}

def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="action",required=True)
    for action in ("refresh","inbox","ack","review","feedback"):
        a=sub.add_parser(action);a.add_argument("database",type=Path)
        if action in ("inbox","ack","review"):a.add_argument("task")
        if action in ("inbox","ack"):a.add_argument("--recipient",required=True,choices=tuple(q.BY_NAME))
        if action=="ack":a.add_argument("--message-sha256",required=True)
        if action=="review":
            a.add_argument("--head",required=True);a.add_argument("--recommendation",choices=RECOMMENDATIONS,required=True)
    a=p.parse_args()
    if a.action=="refresh":r=refresh(a.database)
    elif a.action=="inbox":r=inbox(a.database,a.task,a.recipient)
    elif a.action=="ack":r=acknowledge(a.database,a.task,a.recipient,a.message_sha256)
    elif a.action=="review":r=review(a.database,a.task,a.head,a.recommendation)
    else:r=feedback(a.database)
    print(canonical(r))

if __name__=="__main__":main()
