"""Phase 15C-D: immutable design contract and durable causal event replay.

Runs only fixed abstract observation fixtures. Scheduled notices are not
orders, fills, trading signals or economic evaluations.
"""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from . import point_in_time_fixture as pit
from .experiment_registry import canonical,digest
from .intelligence_checkpoint import connect
from .intelligence_portability import publish_file
from .prospective_design import candidate
from .prospective_execution import contract as execution_contract

CLASS="PHASE15_ABSTRACT_EVENT_REPLAY_ONLY"
SCENARIOS={"nominal":(2,3,8,12),"missing_input":(2,5,8,12)}
TERMINAL=("COMPLETE","HALTED","CANCELLED")
MAX_EVENTS=64

def require(ok,message):
    if not ok:raise ValueError(message)

def seal(body):
    return dict(body,sha256=digest(body))

def specification(scenario):
    require(type(scenario) is str and scenario in SCENARIOS,"fixed scenario required")
    return seal({"schema":1,"classification":CLASS,"scenario":scenario,
                 "fixture_manifest_sha256":pit.manifest(pit.fixture())["sha256"],
                 "feature_policy_sha256":pit.policy()["sha256"],
                 "reference_candidate_sha256":candidate()["sha256"],
                 "reference_execution_contract_sha256":execution_contract()["sha256"],
                 "reference_candidate_executed":False,
                 "series":list(pit.SERIES),"window":2,"decision_hours":list(SCENARIOS[scenario]),
                 "delay_hours":1,"event_priority":["OBSERVATION","BOUNDARY","DECISION"],
                 "missing_input":"HALT_NO_RETRY","scheduled_action":"ABSTRACT_NOTICE_ONLY",
                 "strategy_rule":"ALL_REQUIRED_FIXTURE_FEATURES_AVAILABLE",
                 "parameter_search_allowed":False,"execution_authorized":False,**pit.AUTHORITY})

def check_spec(spec,pin):
    require(type(spec) is dict and type(pin) is str and spec.get("sha256")==pin,
            "exact contract pin required")
    expected=specification(spec.get("scenario"))
    require(canonical(spec)==canonical(expected),"fixed strategy contract mismatch")
    return expected

def agenda(spec):
    rows=pit.fixture()
    pit.pinned(rows,spec["fixture_manifest_sha256"])
    items=[]
    for hour in pit.DECISIONS:
        for r in rows:
            if r["observed_hour"]==hour:
                items.append({"kind":"OBSERVATION","hour":hour,"observation":r})
        items.append({"kind":"BOUNDARY","hour":hour})
        if hour in spec["decision_hours"]:items.append({"kind":"DECISION","hour":hour})
    require(len(items)<=MAX_EVENTS,"agenda bound exceeded")
    return items

def initial(spec):
    return {"status":"READY","cursor":0,"head":spec["sha256"],"arrivals":[],
            "pending":None,"scheduled":0,"delivered":0,"decisions":0,"reason":None}

def transition(spec,items,state,*,cancel=False):
    require(state["status"] not in TERMINAL,"terminal replay")
    require(type(cancel) is bool,"boolean cancellation required")
    s=dict(state,arrivals=list(state["arrivals"]))
    seq=s["cursor"]+1
    result={}
    if cancel:
        event={"kind":"CANCEL","hour":None}
        result={"status":"CANCELLED","abandoned_notice":s["pending"]}
        s.update(status="CANCELLED",pending=None,reason="OPERATOR_CANCELLED")
    else:
        require(s["cursor"]<len(items),"agenda exhausted")
        event=items[s["cursor"]]
        kind,hour=event["kind"],event["hour"]
        s["status"]="RUNNING"
        if kind=="OBSERVATION":
            s["arrivals"].append(event["observation"])
            pit.validate(s["arrivals"])
            result={"status":"OBSERVATION_RECORDED","source_sha256":event["observation"]["sha256"]}
        elif kind=="BOUNDARY":
            pending=s["pending"]
            if pending is None:result={"status":"NO_NOTICE_DUE"}
            else:
                require(hour==pending["due_hour"],"notice boundary mismatch")
                result={"status":"NOTICE_DELIVERED","notice":pending}
                s["pending"]=None;s["delivered"]+=1
        elif kind=="DECISION":
            require(s["pending"] is None,"unresolved prior notice")
            features=[r for r in pit.project(s["arrivals"],hour) if r["window"]==spec["window"]]
            require(len(features)==len(spec["series"]),"feature inventory mismatch")
            s["decisions"]+=1
            evidence=[{"series":f["series"],"status":f["status"],"sha256":f["sha256"]} for f in features]
            if any(f["status"]!="AVAILABLE" for f in features):
                result={"status":"INPUT_VETO","features":evidence}
                s.update(status="HALTED",reason="MISSING_OR_WARMUP_FEATURE")
            else:
                notice=seal({"classification":"ABSTRACT_DELAYED_NOTICE_ONLY",
                             "contract_sha256":spec["sha256"],"decision_hour":hour,
                             "due_hour":hour+spec["delay_hours"],"features":evidence,
                             "execution_authorized":False})
                result={"status":"NOTICE_SCHEDULED","notice":notice}
                s["pending"]=notice;s["scheduled"]+=1
        else:raise ValueError("unknown agenda event")
        if seq==len(items) and s["status"]!="HALTED":
            require(s["pending"] is None and s["scheduled"]==s["delivered"],"unresolved terminal notice")
            s["status"]="COMPLETE"
    receipt=seal({"sequence":seq,"previous":state["head"],"contract_sha256":spec["sha256"],
                  "event":event,"result":result,"replay_status":s["status"],
                  "execution_authorized":False})
    s.update(cursor=seq,head=receipt["sha256"])
    return s,receipt

def replay(spec,pin,rows):
    spec=check_spec(spec,pin);items=agenda(spec);s=initial(spec)
    require(len(rows)<=MAX_EVENTS,"journal bound exceeded")
    receipts=[]
    for i,(seq,raw) in enumerate(rows,1):
        require(seq==i and type(raw) is str and len(raw)<=16384,"invalid journal row")
        row=json.loads(raw)
        cancel=row.get("event",{}).get("kind")=="CANCEL"
        s,expected=transition(spec,items,s,cancel=cancel)
        require(raw==canonical(expected),"journal receipt mismatch")
        receipts.append(expected)
    return spec,items,s,receipts

def read(db,pin):
    rows=db.execute("SELECT specification FROM replay_meta LIMIT 2").fetchall()
    require(len(rows)==1 and type(rows[0][0]) is str and len(rows[0][0])<=8192,"invalid replay metadata")
    spec=json.loads(rows[0][0])
    require(rows[0][0]==canonical(spec),"noncanonical replay metadata")
    events=db.execute("SELECT seq,receipt FROM replay_event ORDER BY seq LIMIT ?",(MAX_EVENTS+1,)).fetchall()
    return replay(spec,pin,events)

def summary(spec,items,s,receipts):
    body={"classification":CLASS,"contract":spec,"status":s["status"],
          "cursor":s["cursor"],"agenda_events":len(items),"head":s["head"],
          "observations_received":len(s["arrivals"]),"decisions":s["decisions"],
          "notices_scheduled":s["scheduled"],"notices_delivered":s["delivered"],
          "pending_notice":s["pending"],"reason":s["reason"],"receipts":receipts,
          "orders_created":0,"fills_created":0,"returns_computed":False,
          "execution_authorized":False,**pit.AUTHORITY}
    return seal(body)

def create(path,scenario,pin):
    spec=check_spec(specification(scenario),pin)
    path=Path(path)
    with TemporaryDirectory(dir=path.parent,prefix=".qe-replay-") as tmp:
        p=Path(tmp)/"replay.db"
        fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.close(fd)
        with closing(connect(p)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE replay_meta(specification TEXT NOT NULL)")
            db.execute("CREATE TABLE replay_event(seq INTEGER PRIMARY KEY,receipt TEXT NOT NULL)")
            db.execute("INSERT INTO replay_meta VALUES(?)",(canonical(spec),))
            read(db,pin)
        publish_file(p,path)
    return snapshot(path,pin)

def snapshot(path,pin):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN")
        return summary(*read(db,pin))

def advance(path,pin,head,*,cancel=False):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        spec,items,s,receipts=read(db,pin)
        if s["head"]!=head or s["status"] in TERMINAL:raise PermissionError("stale or terminal replay")
        _,r=transition(spec,items,s,cancel=cancel)
        db.execute("INSERT INTO replay_event VALUES(?,?)",(r["sequence"],canonical(r)))
        return summary(*read(db,pin))

def drain(path,pin,limit=MAX_EVENTS):
    require(type(limit) is int and 1<=limit<=MAX_EVENTS,"bounded replay limit required")
    s=snapshot(path,pin)
    for _ in range(limit):
        if s["status"] in TERMINAL:break
        s=advance(path,pin,s["head"])
    return s

def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="action",required=True)
    a=sub.add_parser("contract");a.add_argument("scenario",choices=tuple(SCENARIOS))
    for name in ("create","show","advance","drain","cancel"):
        a=sub.add_parser(name);a.add_argument("database",type=Path);a.add_argument("--pin",required=True)
        if name=="create":a.add_argument("--scenario",required=True,choices=tuple(SCENARIOS))
        if name in ("advance","cancel"):a.add_argument("--head",required=True)
        if name=="drain":a.add_argument("--limit",type=int,default=MAX_EVENTS)
    a=p.parse_args()
    if a.action=="contract":r=specification(a.scenario)
    elif a.action=="create":r=create(a.database,a.scenario,a.pin)
    elif a.action=="show":r=snapshot(a.database,a.pin)
    elif a.action=="drain":r=drain(a.database,a.pin,a.limit)
    else:r=advance(a.database,a.pin,a.head,cancel=a.action=="cancel")
    print(canonical(r))

if __name__=="__main__":main()
