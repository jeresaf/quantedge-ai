"""Source-bound paper-only allocation gateway and order lifecycle evidence.

The trusted-local fixture operator supplies two journal paths. A design review
never grants actual execution authority. No arbitrary market data or orders.
"""
import argparse
from contextlib import closing
from dataclasses import dataclass
from decimal import Decimal as D
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import os
from . import fixed_paper_portfolio as paper,agent_queue as q,agent_collaboration as c
from .intelligence_checkpoint import connect
from .intelligence_portability import publish_file
from .experiment_registry import canonical,digest
from .point_in_time_fixture import AUTHORITY

CLASS="PHASE16_SOURCE_BOUND_PAPER_GATEWAY_ONLY"
SCENARIOS=("nominal","risk_veto","data_gap","validation_veto")
TASK="paper-gate"
ROLES=("MARKET_INTELLIGENCE","VALIDATION","RISK","PORTFOLIO","EXECUTION")

def require(ok,message):
    if not ok:raise ValueError(message)

def seal(body):return dict(body,sha256=digest(body))

def source(path,scenario,head):
    require(type(scenario) is str and scenario in SCENARIOS,"fixed source scenario required")
    require(q.hex64(head),"exact source head required")
    with closing(connect(path,read_only=True)) as db,db:
        db.execute("BEGIN");q.check(db)
        spec,state=q.read_task(db,TASK)
        records,_,_,_=c.mailbox(db)
        reviews=c.verified_reviews(db,records)
        if (state["head"]!=head or state["status"] not in ("COMPLETE","VETOED")
                or spec["scenario"]!=scenario or spec["fault_mode"]!="normal"
                or spec.get("routing_policy")!="split-v1" or TASK not in reviews):
            raise PermissionError("source task scope or review mismatch")
        review=reviews[TASK]
        rows=[r for r in records if r["task"]==TASK]
        required={r["role"]:r for r in rows if r["role"] in ROLES}
        eligible=(state["status"]=="COMPLETE" and review["decision"]=="DESIGN_COMPLETE_ONLY"
                  and set(required)==set(ROLES)
                  and all(r["route_status"]=="DESIGN_ROUTED" for r in required.values()))
        return seal({"classification":CLASS,"task":TASK,"scenario":scenario,"source_head":head,
                     "review_sha256":review["sha256"],"review_decision":review["decision"],
                     "required_role_evidence":{role:required[role]["sha256"] for role in ROLES if role in required},
                     "paper_gate":"ALLOW_FIXED_FIXTURE" if eligible else "DENY",
                     "execution_authorized":False,**AUTHORITY})

def policy_record(evidence):
    return dict(paper.policy("nominal").record(),schema="phase16-source-bound-v1",
                classification=CLASS,source_evidence=evidence,
                source_evidence_sha256=evidence["sha256"])

@dataclass(frozen=True)
class BoundPolicy(paper.FixedPolicy):
    # Canonical immutable string avoids mutable policy fields.
    source_json:str=""
    def __post_init__(self):
        super().__post_init__()
        evidence=json.loads(self.source_json)
        require(self.scenario=="nominal" and canonical(evidence)==self.source_json
                and evidence["classification"]==CLASS
                and evidence["sha256"]==digest({k:v for k,v in evidence.items() if k!="sha256"})
                and evidence["paper_gate"]=="ALLOW_FIXED_FIXTURE"
                and evidence["scenario"]=="nominal"
                and evidence["execution_authorized"] is False,"eligible source evidence required")
    def record(self):
        return policy_record(json.loads(self.source_json))

class BoundJournal(paper.FixedJournal):
    policy_type=BoundPolicy

def checked(source_path,scenario,head,pin):
    e=source(source_path,scenario,head)
    if e["paper_gate"]!="ALLOW_FIXED_FIXTURE":raise PermissionError("specialist review vetoes paper allocation")
    p=BoundPolicy(source_json=canonical(e))
    require(type(pin) is str and pin==digest(p.record()),"bound policy pin mismatch")
    return p

def create(path,source_path,scenario,head,pin):
    p=checked(source_path,scenario,head,pin)
    path=Path(path)
    with TemporaryDirectory(dir=path.parent,prefix=".qe-bound-") as directory:
        tmp=Path(directory)/"portfolio.db"
        fd=os.open(tmp,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
        BoundJournal(tmp,p).inspect()
        publish_file(tmp,path)
    return snapshot(path,source_path,scenario,head,pin)

def existing(path,p):
    return BoundJournal.read_existing(path,p)

def lifecycle(j):
    """Verify entire journal and project order transitions in one read snapshot."""
    with closing(j.connect()) as db,db:
        db.execute("BEGIN")
        book,head,seen=j._replay(db)
        previous={};events=[]
        for seq,(cid,(_,entry)) in enumerate(seen.items(),1):
            state=entry["state"]
            current=state["orders"]
            for symbol,order in sorted(current.items()):
                prior=previous.get(symbol)
                if prior==order:continue
                if prior is None:
                    require(order["status"]=="ACCEPTED" and D(order["remaining"])==D(order["quantity"]),
                            "invalid initial order state")
                else:
                    require(prior["id"]==order["id"] and prior["status"] in ("ACCEPTED","PARTIAL")
                            and order["status"] in ("PARTIAL","FILLED")
                            and D(0)<=D(order["remaining"])<D(prior["remaining"]),
                            "invalid fixture lifecycle transition")
                    require((order["status"]=="FILLED")==(D(order["remaining"])==0),"remaining mismatch")
                events.append(seal({"sequence":seq,"command_id":cid,"symbol":symbol,
                                    "order_id":order["id"],"previous_status":None if prior is None else prior["status"],
                                    "status":order["status"],"remaining":order["remaining"],
                                    "state_sha256":digest(state)}))
            require(set(previous)<=set(current),"missing order history")
            previous=current
        for symbol,order in previous.items():
            filled=sum((D(f["quantity"]) for f in book.fills if f["order_id"]==order["id"]),D(0))
            require(filled==D(order["quantity"])-D(order["remaining"]),"fill reconciliation mismatch")
        state=next(reversed(seen.values()))[1]["state"] if seen else book.snapshot()
        return {"head":head,"events":len(seen),"state":state,"fills":book.fills,"lifecycle":events}

def snapshot(path,source_path,scenario,head,pin):
    p=checked(source_path,scenario,head,pin)
    r=lifecycle(existing(path,p))
    return seal(dict(r,classification=CLASS,source_evidence=json.loads(p.source_json),
                     policy_sha256=pin,status="COMPLETE" if r["events"]==5 else "RUNNING" if r["events"] else "READY",
                     simulated_fills=len(r["fills"]),actual_capital_allocated=False,**AUTHORITY))

def advance(path,source_path,scenario,head,pin,expected_head):
    p=checked(source_path,scenario,head,pin)
    j=existing(path,p);before=j.inspect()
    if before["head"]!=expected_head or before["events"]>=5:
        raise PermissionError("stale or terminal paper gateway")
    j.read_only=False
    j.apply_many([paper.agenda("nominal")[before["events"]]],expected_head=expected_head)
    return snapshot(path,source_path,scenario,head,pin)

def drain(path,source_path,scenario,head,pin,limit=5):
    require(type(limit) is int and 1<=limit<=5,"bounded gateway advance required")
    s=snapshot(path,source_path,scenario,head,pin)
    for _ in range(limit):
        if s["status"]=="COMPLETE":break
        s=advance(path,source_path,scenario,head,pin,s["head"])
    return s

def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="action",required=True)
    for action in ("gate","create","show","drain"):
        a=sub.add_parser(action);a.add_argument("source",type=Path)
        a.add_argument("--scenario",required=True,choices=SCENARIOS);a.add_argument("--source-head",required=True)
        if action!="gate":
            a.add_argument("database",type=Path);a.add_argument("--pin",required=True)
        if action=="drain":a.add_argument("--limit",type=int,default=5)
    a=p.parse_args()
    if a.action=="gate":
        e=source(a.source,a.scenario,a.source_head)
        r={"evidence":e,"policy_sha256":digest(policy_record(e)) if e["paper_gate"]=="ALLOW_FIXED_FIXTURE" else None}
    else:
        args=(a.database,a.source,a.scenario,a.source_head,a.pin)
        r=create(*args) if a.action=="create" else snapshot(*args) if a.action=="show" else drain(*args,a.limit)
    print(canonical(r))

if __name__=="__main__":main()
