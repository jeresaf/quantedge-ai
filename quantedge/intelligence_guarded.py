"""Guarded atomic fixture supervisor with criticism and consensus evidence."""
import argparse
from contextlib import closing
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from .experiment_registry import canonical,digest
from .intelligence_architecture import rehearse,SCENARIOS
from .intelligence_checkpoint import connect,cancel_receipt
from .intelligence_orchestrator import reference,read_rows
from .intelligence_specialists import run
from .intelligence_critics import review
from .intelligence_consensus import decision,notice,fingerprint,MAX_REQUIREMENTS,CLASSIFICATION as DOCKET
from .intelligence_portability import FORMAT,publish_file

CLASSIFICATION="SYNTHETIC_CRITIC_GUARDED_SUPERVISOR_ONLY"
SCHEMA=1

def encoded(value):
    return (canonical(value)+"\n").encode()

def transition(plan,events,previous):
    orchestration=reference(plan,events)
    checkpoint=orchestration["checkpoint"]
    report=run(checkpoint)
    assessment=review(checkpoint,report)
    raw=encoded({"format":FORMAT,"state":checkpoint})
    consensus=decision(raw,encoded(report),encoded(assessment),fingerprint(raw))
    if report["sha256"]!=orchestration["reference_report_sha256"]:
        raise ValueError("specialist report identity mismatch")
    disposition=consensus["resolution"]["disposition"]
    status={"INCOMPLETE":"PENDING","CANCELLED":"CANCELLED",
            "FIXTURE_AGREEMENT_ONLY":"FIXTURE_AGREEMENT_ONLY"}.get(disposition,"BLOCKED")
    body={"sequence":len(events),"previous":previous,"orchestration":orchestration,
          "specialist_report":report,"assessment":assessment,"consensus":consensus,
          "status":status,"disposition":disposition}
    return dict(body,sha256=digest(body))

def genesis(plan):
    return transition(plan,[],digest({"classification":CLASSIFICATION,"task":plan["task"]}))

def next_transition(plan,before,cancel):
    if before["status"]!="PENDING":
        raise PermissionError("guarded fixture is terminal; no further specialist processing")
    events=before["orchestration"]["checkpoint"]["events"]
    event=cancel_receipt(plan,events) if cancel else plan["events"][len(events)]
    return transition(plan,events+[event],before["sha256"])

def state_view(latest,notices):
    consensus=latest["consensus"]
    requirements=consensus["requirements"]
    if len(notices)>len(requirements):
        raise ValueError("excess escalation notices")
    previous=digest({"classification":DOCKET,"decision_sha256":consensus["sha256"]})
    for i,row in enumerate(notices):
        expected=notice(consensus,requirements[i],previous)
        if canonical(row)!=canonical(expected):
            raise ValueError("invalid escalation notice")
        previous=expected["sha256"]
    body={"classification":CLASSIFICATION,"cursor":latest["sequence"],
          "status":latest["status"],"disposition":latest["disposition"],"latest":latest,
          "notice_cursor":len(notices),"notices":notices,"notice_head":previous,
          "next_requirement":requirements[len(notices)] if len(notices)<len(requirements) else None,
          "outstanding_reviews":len(requirements),"independent_review_verified":False,
          "override_authorized":False,"retry_authorized":False,
          "model_calls":0,"economic_evaluations":0,"real_orders":0,
          "holdout_accessed":False,"research_admission":False,"production_admission":False,
          "promotion":"BLOCKED"}
    return dict(body,head=digest(body))

def read(db):
    meta=db.execute("SELECT schema,scenario,task_sha256 FROM fixture LIMIT 2").fetchall()
    if len(meta)!=1 or meta[0][0]!=SCHEMA:
        raise ValueError("invalid guarded fixture metadata")
    plan=rehearse(meta[0][1])
    if meta[0][2]!=digest(plan["task"]):
        raise ValueError("fixture identity mismatch")
    latest=genesis(plan)
    for row in read_rows(db,"guarded_transition",10):
        if latest["status"]!="PENDING":
            raise ValueError("persisted transition after terminal decision")
        events=row.get("orchestration",{}).get("checkpoint",{}).get("events")
        if type(events) is not list or not events or type(events[-1]) is not dict:
            raise ValueError("invalid persisted event")
        expected=next_transition(plan,latest,events[-1].get("status")=="FIXTURE_CANCELLED")
        if canonical(row)!=canonical(expected):
            raise ValueError("guarded transition evidence mismatch")
        latest=expected
    return plan,state_view(latest,read_rows(db,"escalation_notice",MAX_REQUIREMENTS))

def create(path,scenario):
    plan=rehearse(scenario)
    path=Path(path)
    with TemporaryDirectory(prefix=".qe-guarded-",dir=path.parent) as tmp:
        p=Path(tmp)/"fixture.db"
        fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        os.close(fd)
        with closing(connect(p)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE fixture(schema INTEGER NOT NULL,scenario TEXT NOT NULL,task_sha256 TEXT NOT NULL)")
            for table in ("guarded_transition","escalation_notice"):
                db.execute("CREATE TABLE "+table+"(seq INTEGER PRIMARY KEY,record TEXT NOT NULL)")
            db.execute("INSERT INTO fixture VALUES(?,?,?)",(SCHEMA,scenario,digest(plan["task"])))
            _,result=read(db)
        if any(Path(str(p)+s).exists() for s in ("-journal","-wal","-shm")):
            raise ValueError("unexpected database sidecar")
        publish_file(p,path)
    return result

def snapshot(path):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN")
        return read(db)[1]

def check_expectation(before,cursor,head):
    if type(cursor) is not int or cursor<0 or type(head) is not str or not re.fullmatch("[0-9a-f]{64}",head):
        raise ValueError("invalid guarded expectation")
    if before["cursor"]!=cursor or before["head"]!=head:
        raise PermissionError("stale guarded fixture state")

def advance(path,cursor,head,*,cancel=False):
    if type(cancel) is not bool:
        raise ValueError("invalid cancellation")
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        plan,before=read(db)
        check_expectation(before,cursor,head)
        latest=next_transition(plan,before["latest"],cancel)
        raw=canonical(latest)
        if len(raw)>65536:
            raise ValueError("guarded evidence exceeds record bound")
        db.execute("INSERT INTO guarded_transition VALUES(?,?)",(latest["sequence"],raw))
        actual=read(db)[1]
        if actual!=state_view(latest,[]):
            raise ValueError("guarded transition commit mismatch")
        return actual

def record_notice(path,cursor,head,requirement_sha256):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        _,before=read(db)
        check_expectation(before,cursor,head)
        required=before["next_requirement"]
        if before["status"]!="BLOCKED" or required is None or required["sha256"]!=requirement_sha256:
            raise PermissionError("unexpected escalation notice")
        row=notice(before["latest"]["consensus"],required,before["notice_head"])
        db.execute("INSERT INTO escalation_notice VALUES(?,?)",(row["sequence"],canonical(row)))
        actual=read(db)[1]
        if actual!=state_view(before["latest"],before["notices"]+[row]):
            raise ValueError("escalation commit mismatch")
        return actual

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    c=sub.add_parser("create")
    c.add_argument("database",type=Path);c.add_argument("--scenario",choices=SCENARIOS,default="nominal")
    s=sub.add_parser("show");s.add_argument("database",type=Path)
    for action in ("advance","cancel","record-notice"):
        a=sub.add_parser(action);a.add_argument("database",type=Path)
        a.add_argument("--cursor",type=int,required=True);a.add_argument("--head",required=True)
        if action=="record-notice":
            a.add_argument("--requirement",required=True)
    a=p.parse_args()
    if a.action=="create":
        result=create(a.database,a.scenario)
    elif a.action=="show":
        result=snapshot(a.database)
    elif a.action=="record-notice":
        result=record_notice(a.database,a.cursor,a.head,a.requirement)
    else:
        result=advance(a.database,a.cursor,a.head,cancel=a.action=="cancel")
    print(canonical(result))

if __name__=="__main__":
    main()
