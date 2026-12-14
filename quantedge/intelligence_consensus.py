"""Persistent synthetic consensus docket; acknowledgement is not review approval."""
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
from .intelligence_portability import read_checkpoint,verify_bytes,publish_file,MAX_BYTES
from .intelligence_resolution import resolve

CLASSIFICATION="SYNTHETIC_CONSENSUS_DOCKET_ONLY"
VETO_REVIEWERS={"MARKET_INTELLIGENCE":"DATA_QUALITY_REVIEWER",
                "VALIDATION":"VALIDATION_REVIEWER","RISK":"RISK_REVIEWER"}
REVIEWER_ORDER=("INDEPENDENT_INTEGRITY_REVIEWER","DATA_QUALITY_REVIEWER",
                "VALIDATION_REVIEWER","RISK_REVIEWER","SPECIALIST_REVIEWER",
                "INDEPENDENT_CRITIC_REVIEWER")
MAX_REQUIREMENTS=len(REVIEWER_ORDER)

def fingerprint(raw):
    return hashlib.sha256(raw).hexdigest()

def decision(checkpoint,report,assessment,checkpoint_sha256):
    blobs=(checkpoint,report,assessment)
    if any(type(raw) is not bytes or not 0<len(raw)<=MAX_BYTES for raw in blobs):
        raise ValueError("bounded evidence files required")
    state=verify_bytes(checkpoint,checkpoint_sha256)
    submitted=json.loads(report)
    findings=json.loads(assessment)
    # Require unambiguous, canonical files as emitted by the fixture CLIs.
    for raw,obj in ((report,submitted),(assessment,findings)):
        if raw!=(canonical(obj)+"\n").encode():
            raise ValueError("noncanonical review evidence")
    resolution=resolve(state,submitted,findings)
    hashes=dict(zip(("checkpoint","report","assessment"),map(fingerprint,blobs)))
    evidence_sha256=digest(hashes)
    reasons={}
    def add(reviewer,reason,subject):
        reasons.setdefault(reviewer,[]).append({"reason":reason,"subject":subject})
    if resolution["integrity_failure"]:
        add("INDEPENDENT_INTEGRITY_REVIEWER","EVIDENCE_INTEGRITY_FAILURE",resolution["sha256"])
    # A trusted recorded veto survives even when the submitted evidence is corrupt.
    for role in resolution["recorded_veto_roles"]:
        if role not in VETO_REVIEWERS:
            raise ValueError("unknown recorded veto")
        add(VETO_REVIEWERS[role],"RECORDED_SPECIALIST_VETO",role)
    if not resolution["integrity_failure"]:
        for item in resolution["disagreements"]:
            if item["classification"] in ("SUBSTANTIVE_CRITIC_OBJECTION","UNRESOLVED_CRITIC_OBJECTION"):
                for reviewer in ("SPECIALIST_REVIEWER","INDEPENDENT_CRITIC_REVIEWER"):
                    add(reviewer,"UNRESOLVED_CRITIC_OBJECTION",item["sha256"])
    requirements=[]
    for reviewer in REVIEWER_ORDER:
        if reviewer in reasons:
            body={"sequence":len(requirements)+1,"reviewer_role":reviewer,
                  "reasons":reasons[reviewer],"resolution_sha256":resolution["sha256"],
                  "review_status":"REQUIRED_UNVERIFIED"}
            requirements.append(dict(body,sha256=digest(body)))
    if bool(requirements)!=resolution["review_required"]:
        raise ValueError("review requirement inventory inconsistent")
    body={"classification":CLASSIFICATION,"evidence_sha256":evidence_sha256,
          "evidence_hashes":hashes,"resolution":resolution,"requirements":requirements,
          "independent_review_verified":False,"override_authorized":False,
          "retry_authorized":False,"research_admission":False,"production_admission":False,
          "economic_evaluations":0,"model_calls":0,"real_orders":0,
          "holdout_accessed":False,"promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def notice(decision,requirement,previous):
    body={"sequence":requirement["sequence"],"decision_sha256":decision["sha256"],
          "requirement_sha256":requirement["sha256"],"previous":previous,
          "status":"LOCAL_ESCALATION_NOTICE_RECORDED","review_verified":False}
    return dict(body,sha256=digest(body))

def read(db,expected_evidence_sha256):
    if type(expected_evidence_sha256) is not str or not re.fullmatch("[0-9a-f]{64}",expected_evidence_sha256):
        raise ValueError("expected evidence fingerprint required")
    rows=db.execute("SELECT checkpoint,report,assessment,decision FROM docket LIMIT 2").fetchall()
    if len(rows)!=1:
        raise ValueError("invalid docket inventory")
    checkpoint,report,assessment,stored=rows[0]
    if type(checkpoint) is not bytes:
        raise ValueError("invalid checkpoint evidence")
    expected=decision(checkpoint,report,assessment,fingerprint(checkpoint))
    if expected["evidence_sha256"]!=expected_evidence_sha256 or stored!=canonical(expected):
        raise ValueError("docket evidence mismatch")
    requirements=expected["requirements"]
    rows=db.execute("SELECT seq,receipt FROM escalation_notice ORDER BY seq LIMIT ?",(MAX_REQUIREMENTS+1,)).fetchall()
    if len(rows)>len(requirements):
        raise ValueError("unexpected escalation notices")
    previous=digest({"classification":CLASSIFICATION,"decision_sha256":expected["sha256"]})
    accepted=[]
    for i,(seq,raw) in enumerate(rows):
        receipt=notice(expected,requirements[i],previous)
        if seq!=i+1 or raw!=canonical(receipt):
            raise ValueError("invalid escalation notice prefix")
        accepted.append(receipt)
        previous=receipt["sha256"]
    return {"decision":expected,"cursor":len(accepted),"head":previous,
            "notices":accepted,
            "next_requirement":requirements[len(accepted)] if len(accepted)<len(requirements) else None,
            "notice_status":"PENDING" if len(accepted)<len(requirements) else "RECORDED" if requirements else "NOT_REQUIRED",
            "outstanding_reviews":len(requirements),"disposition":expected["resolution"]["disposition"],
            "independent_review_verified":False,"production_admission":False,
            "research_admission":False,"promotion":"BLOCKED"}

def create(checkpoint,report,assessment,destination,checkpoint_sha256):
    blobs=tuple(read_checkpoint(p) for p in (checkpoint,report,assessment))
    result=decision(*blobs,checkpoint_sha256)
    destination=Path(destination)
    with TemporaryDirectory(prefix=".qe-consensus-",dir=destination.parent) as tmp:
        p=Path(tmp)/"docket.db"
        fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        os.close(fd)
        with closing(connect(p)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE docket(checkpoint BLOB NOT NULL,report BLOB NOT NULL,assessment BLOB NOT NULL,decision TEXT NOT NULL)")
            db.execute("CREATE TABLE escalation_notice(seq INTEGER PRIMARY KEY,receipt TEXT NOT NULL)")
            db.execute("INSERT INTO docket VALUES(?,?,?,?)",(*blobs,canonical(result)))
            state=read(db,result["evidence_sha256"])
        if any(Path(str(p)+s).exists() for s in ("-journal","-wal","-shm")):
            raise ValueError("unexpected database sidecar")
        publish_file(p,destination)
    return state

def snapshot(path,expected_evidence_sha256):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN")
        return read(db,expected_evidence_sha256)

def record_notice(path,expected_evidence_sha256,expected_cursor,expected_head,requirement_sha256):
    if type(expected_cursor) is not int or expected_cursor<0:
        raise ValueError("invalid notice cursor")
    for value in (expected_head,requirement_sha256):
        if type(value) is not str or not re.fullmatch("[0-9a-f]{64}",value):
            raise ValueError("invalid notice fingerprint")
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        before=read(db,expected_evidence_sha256)
        if before["cursor"]!=expected_cursor or before["head"]!=expected_head:
            raise PermissionError("stale escalation state")
        required=before["next_requirement"]
        if required is None or required["sha256"]!=requirement_sha256:
            raise PermissionError("unexpected or duplicate escalation notice")
        row=notice(before["decision"],required,before["head"])
        db.execute("INSERT INTO escalation_notice VALUES(?,?)",(row["sequence"],canonical(row)))
        return read(db,expected_evidence_sha256)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    c=sub.add_parser("create")
    for name in ("checkpoint","report","assessment","database"):
        c.add_argument(name,type=Path)
    c.add_argument("--sha256",required=True,help="checkpoint export fingerprint")
    for action in ("show","record-notice"):
        a=sub.add_parser(action)
        a.add_argument("database",type=Path)
        a.add_argument("--evidence-sha256",required=True)
        if action=="record-notice":
            a.add_argument("--cursor",type=int,required=True)
            a.add_argument("--head",required=True)
            a.add_argument("--requirement",required=True)
    a=p.parse_args()
    if a.action=="create":
        result=create(a.checkpoint,a.report,a.assessment,a.database,a.sha256)
    elif a.action=="show":
        result=snapshot(a.database,a.evidence_sha256)
    else:
        result=record_notice(a.database,a.evidence_sha256,a.cursor,a.head,a.requirement)
    print(canonical(result))

if __name__=="__main__":
    main()
