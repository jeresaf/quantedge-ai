"""Durable multi-task design-only orchestration using the reviewed offline specialists.

One trusted local SQLite queue, bounded fixed tasks, no provider network,
market data, economic evaluation, trading, or admission.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
from tempfile import TemporaryDirectory

from .experiment_registry import canonical,digest
from .intelligence_architecture import rehearse,SCENARIOS,BY_NAME
from .intelligence_checkpoint import connect,view,validate
from .intelligence_portability import publish_file
from .intelligence_providers import prepare,validate_response,MAX_BYTES
from .intelligence_invocations import execute,MODES,FAILURES
from .agent_profiles import routing,selected,POLICIES

CLASS="PHASE14_OFFLINE_TASK_QUEUE_ONLY"
CAPACITY=32
MAX_ACTIVE=4
TERMINAL=("COMPLETE","VETOED","FAILED","CANCELLED","INTERRUPTED")
POLICY={"classification":CLASS,"capacity":CAPACITY,"max_steps_per_task":10,
        "automatic_retry":False,"automatic_fallback":False,"external_calls":0,
        "actual_api_spend":0,"economic_evaluations":0,"real_orders":0,
        "holdout_release_authorized":False,"research_admission":False,
        "production_admission":False,"release_authorized":False,"promotion":"BLOCKED"}

def require(ok,message):
    if not ok:raise ValueError(message)

def hex64(v):
    return type(v) is str and re.fullmatch("[0-9a-f]{64}",v) is not None

def task_spec(task,scenario,fault_role=None,fault_mode="normal",routing_policy=None):
    require(type(task) is str and re.fullmatch("[A-Za-z0-9_-]{1,64}",task) is not None,"invalid task ID")
    require(type(scenario) is str and scenario in SCENARIOS,"unknown fixed scenario")
    require(type(fault_mode) is str and fault_mode in MODES,"unknown fixture mode")
    require((fault_role is None and fault_mode=="normal") or
            (type(fault_role) is str and fault_role in BY_NAME and fault_mode!="normal"),
            "fixed fault role and mode required")
    body={"task":task,"scenario":scenario,"fault_role":fault_role,"fault_mode":fault_mode,
          "policy_sha256":digest(POLICY)}
    if routing_policy is not None:
        plan=routing(routing_policy)
        body.update(routing_policy=plan["name"],routing_sha256=plan["sha256"])
    return body

def context(spec,cursor):
    plan=rehearse(spec["scenario"])
    prefix=plan["events"][:cursor+1]
    require(len(prefix)==cursor+1,"route exhausted")
    event=prefix[-1]
    state=view(plan,prefix,validate(plan,prefix))
    return plan,event,state

def configuration(spec,cursor):
    _,event,state=context(spec,cursor)
    request,_,_=prepare(state,event["role"])
    mode=spec["fault_mode"] if event["role"]==spec["fault_role"] else "normal"
    cfg={"request":request,"fault_mode":mode,"deadline_ms":200 if mode=="timeout" else 3000}
    if "routing_policy" in spec:
        cfg["profile"]=selected(spec["routing_policy"],event["role"])
    return cfg

def profile_fields(spec,cfg):
    return {"profile":cfg["profile"],"routing_sha256":spec["routing_sha256"]} if "routing_policy" in spec else {}

def receipt(head,seq,kind,**values):
    body={"seq":seq,"previous":head,"kind":kind,**values}
    return dict(body,sha256=digest(body))

def replay(spec,rows):
    require(canonical(spec)==canonical(task_spec(spec["task"],spec["scenario"],spec["fault_role"],spec["fault_mode"],spec.get("routing_policy"))),
            "task specification mismatch")
    plan=rehearse(spec["scenario"])
    cursor=0;head=digest(spec);active=None;status="QUEUED";completed=[];claims=0
    for i,(seq,raw) in enumerate(rows,1):
        require(seq==i and type(raw) is str and len(raw)<=MAX_BYTES*2,"invalid event inventory")
        r=json.loads(raw);kind=r["kind"]
        require(status not in TERMINAL,"event after terminal task")
        _,event,state=context(spec,cursor)
        role=event["role"]
        if kind=="CLAIM":
            require(active is None and event["status"]!="NOT_ROUTED" and hex64(r.get("token_sha256")),"invalid claim")
            cfg=configuration(spec,cursor)
            expected=receipt(head,i,kind,role=role,step=cursor+1,token_sha256=r["token_sha256"],
                             request_sha256=cfg["request"]["sha256"],**profile_fields(spec,cfg))
            active=expected;claims+=1;status="RUNNING"
        elif kind=="SKIP":
            require(active is None and event["status"]=="NOT_ROUTED","invalid skipped role")
            expected=receipt(head,i,kind,role=role,step=cursor+1,route_sha256=event["sha256"])
            completed.append({"role":role,"status":"NOT_ROUTED","response_sha256":None})
            cursor+=1;status="QUEUED"
        elif kind=="FINISH":
            require(active is not None,"completion without claim")
            outcome=r.get("outcome");response=r.get("response")
            require(outcome in ("SUCCEEDED",*FAILURES),"invalid outcome")
            if outcome=="SUCCEEDED":
                require(type(response) is str and len(response.encode())<=MAX_BYTES,"bounded response required")
                cfg=configuration(spec,cursor)
                require(cfg["fault_mode"]=="normal","fault fixture cannot succeed")
                product=validate_response(state,role,cfg["request"],response.encode())
                completed.append({"role":role,"status":event["status"],"response_sha256":product["sha256"],**profile_fields(spec,cfg)})
                cursor+=1;status="QUEUED"
            else:
                require(response is None,"failed step retained response")
                status="FAILED"
            expected=receipt(head,i,kind,role=role,step=active["step"],
                             claim_sha256=active["sha256"],outcome=outcome,response=response)
            active=None
        elif kind in ("CANCEL","INTERRUPT"):
            require(kind=="CANCEL" or active is not None,"interruption without claim")
            expected=receipt(head,i,kind,role=role,step=cursor+1,
                             claim_sha256=active["sha256"] if active else None)
            active=None;status="CANCELLED" if kind=="CANCEL" else "INTERRUPTED"
        else:raise ValueError("unknown task event")
        require(raw==canonical(expected),"event receipt mismatch")
        head=expected["sha256"]
        if cursor==len(plan["events"]):
            require(active is None,"completed task has active claim")
            status="COMPLETE" if plan["outcome"]=="DESIGN_ROUTE_COMPLETE" else "VETOED"
    result={"task":spec["task"],"scenario":spec["scenario"],"status":status,"cursor":cursor,
            "head":head,"events":len(rows),"claims":claims,"active":active,"completed":completed}
    if "routing_policy" in spec:
        result.update(routing_policy=spec["routing_policy"],routing_sha256=spec["routing_sha256"])
    return result

def read_task(db,task):
    row=db.execute("SELECT spec FROM queue_task WHERE task=?",(task,)).fetchone()
    if row is None:raise ValueError("unknown task")
    require(type(row[0]) is str and len(row[0])<=4096,"invalid stored spec")
    spec=json.loads(row[0])
    require(spec["task"]==task and row[0]==canonical(spec),"stored task mismatch")
    rows=db.execute("SELECT seq,receipt FROM queue_event WHERE task=? ORDER BY seq LIMIT 22",(task,)).fetchall()
    require(len(rows)<=21,"event bound exceeded")
    return spec,replay(spec,rows)

def check(db):
    row=db.execute("SELECT policy FROM queue_meta LIMIT 2").fetchall()
    require(row==[(canonical(POLICY),)],"queue policy mismatch")
    require(db.execute("SELECT count(*) FROM queue_task").fetchone()[0]<=CAPACITY,"queue capacity exceeded")

def create(path):
    path=Path(path)
    with TemporaryDirectory(dir=path.parent,prefix=".qe-queue-") as tmp:
        p=Path(tmp)/"queue.db";fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.close(fd)
        with closing(connect(p)) as db,db:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE queue_meta(policy TEXT NOT NULL)")
            db.execute("CREATE TABLE queue_task(task TEXT PRIMARY KEY,spec TEXT NOT NULL)")
            db.execute("CREATE TABLE queue_event(task TEXT NOT NULL REFERENCES queue_task(task),seq INTEGER NOT NULL,receipt TEXT NOT NULL,PRIMARY KEY(task,seq))")
            db.execute("INSERT INTO queue_meta VALUES(?)",(canonical(POLICY),))
            check(db)
        publish_file(p,path)
    return snapshot(path)

def submit(path,task,scenario,fault_role=None,fault_mode="normal",routing_policy=None):
    spec=task_spec(task,scenario,fault_role,fault_mode,routing_policy)
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE");check(db)
        if db.execute("SELECT 1 FROM queue_task WHERE task=?",(task,)).fetchone() or db.execute("SELECT count(*) FROM queue_task").fetchone()[0]>=CAPACITY:
            raise PermissionError("duplicate task or queue capacity exhausted")
        db.execute("INSERT INTO queue_task VALUES(?,?)",(task,canonical(spec)))
        return read_task(db,task)[1]

def append(db,task,row):
    db.execute("INSERT INTO queue_event VALUES(?,?,?)",(task,row["seq"],canonical(row)))
    return read_task(db,task)[1]

def states(db):
    return [read_task(db,t)[1] for (t,) in db.execute("SELECT task FROM queue_task ORDER BY task")]

def claim_locked(db,spec,s):
    task=s["task"]
    _,event,_=context(spec,s["cursor"]);n=s["events"]+1
    if event["status"]=="NOT_ROUTED":
        row=receipt(s["head"],n,"SKIP",role=event["role"],step=s["cursor"]+1,route_sha256=event["sha256"])
        return {"state":append(db,task,row),"token":None,"configuration":None}
    token=secrets.token_hex(32);cfg=configuration(spec,s["cursor"])
    row=receipt(s["head"],n,"CLAIM",role=event["role"],step=s["cursor"]+1,
                token_sha256=hashlib.sha256(token.encode()).hexdigest(),request_sha256=cfg["request"]["sha256"],**profile_fields(spec,cfg))
    return {"state":append(db,task,row),"token":token,"configuration":cfg}

def claim(path,task,expected_head):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE");check(db);spec,s=read_task(db,task)
        if s["status"]!="QUEUED" or s["head"]!=expected_head:
            raise PermissionError("task not claimable or stale head")
        if sum(t["status"]=="RUNNING" for t in states(db))>=MAX_ACTIVE:
            raise PermissionError("shared active claim limit")
        return claim_locked(db,spec,s)

def claim_next(path):
    # Select and reserve under one transaction. Cursor is persisted, not an
    # in-memory scheduling pointer; lexical tie-break is deterministic.
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE");check(db);tasks=states(db)
        if sum(t["status"]=="RUNNING" for t in tasks)>=MAX_ACTIVE:
            return None
        ready=[t for t in tasks if t["status"]=="QUEUED"]
        if not ready:return None
        s=min(ready,key=lambda t:(t["cursor"],t["task"]))
        spec,_=read_task(db,s["task"])
        return claim_locked(db,spec,s)

def finish(path,task,expected_head,token,outcome,response=None):
    require(hex64(token),"claim token required")
    require(outcome in ("SUCCEEDED",*FAILURES),"invalid worker status")
    require(response is None or (type(response) is bytes and 0<len(response)<=MAX_BYTES),"bounded response required")
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE");check(db);_,s=read_task(db,task)
        a=s["active"]
        if s["status"]!="RUNNING" or s["head"]!=expected_head or a["token_sha256"]!=hashlib.sha256(token.encode()).hexdigest():
            raise PermissionError("stale or foreign worker completion")
        row=receipt(s["head"],s["events"]+1,"FINISH",role=a["role"],step=a["step"],
                    claim_sha256=a["sha256"],outcome=outcome,response=response.decode() if response is not None else None)
        return append(db,task,row)

def stop(path,task,expected_head,*,interrupted=False):
    require(type(interrupted) is bool,"boolean recovery flag required")
    with closing(connect(path)) as db,db:
        db.execute("BEGIN IMMEDIATE");check(db);spec,s=read_task(db,task)
        if s["status"] in TERMINAL or s["head"]!=expected_head or (interrupted and s["status"]!="RUNNING"):
            raise PermissionError("task not stoppable or stale head")
        _,event,_=context(spec,s["cursor"])
        row=receipt(s["head"],s["events"]+1,"INTERRUPT" if interrupted else "CANCEL",
                    role=event["role"],step=s["cursor"]+1,
                    claim_sha256=s["active"]["sha256"] if s["active"] else None)
        return append(db,task,row)

def snapshot(path):
    with closing(connect(path)) as db,db:
        db.execute("BEGIN");check(db)
        rows=states(db)
        return dict(POLICY,tasks=rows)

def step(path,task,expected_head):
    return execute_claim(path,claim(path,task,expected_head))

def execute_claim(path,c):
    task=c["state"]["task"]
    if c["token"] is None:return c["state"]
    # Trusted worker dispatch must match the persisted claim and routing policy.
    with closing(connect(path)) as db,db:
        db.execute("BEGIN");check(db);spec,s=read_task(db,task)
        if (s["status"]!="RUNNING" or s["head"]!=c["state"]["head"]
                or not hex64(c["token"])
                or s["active"]["token_sha256"]!=hashlib.sha256(c["token"].encode()).hexdigest()
                or canonical(c["configuration"])!=canonical(configuration(spec,s["cursor"]))):
            raise PermissionError("worker dispatch differs from persisted claim")
    status,raw=execute(c["configuration"])
    if status=="SUCCEEDED":
        # Validate before attempting completion. The same validation is repeated
        # inside the transaction; unknown worker death leaves a fenced claim.
        try:
            cfg=c["configuration"]
            with closing(connect(path)) as db,db:
                db.execute("BEGIN");spec,s=read_task(db,task)
                _,event,state=context(spec,c["state"]["cursor"])
                validate_response(state,event["role"],cfg["request"],raw)
        except (ValueError,PermissionError,KeyError,TypeError):
            status,raw="INVALID_RESPONSE",None
    return finish(path,task,c["state"]["head"],c["token"],status,raw if status=="SUCCEEDED" else None)

def drain(path,limit=10):
    require(type(limit) is int and 1<=limit<=320,"bounded scheduler limit required")
    for _ in range(limit):
        tasks=snapshot(path)["tasks"]
        s=next((t for t in tasks if t["status"]=="QUEUED"),None)
        if s is None:break
        step(path,s["task"],s["head"])
    return snapshot(path)

def run_parallel(path,limit=10,workers=MAX_ACTIVE):
    """Bounded waves. No retry, automatic requeue or new admission."""
    require(type(limit) is int and 1<=limit<=320,"bounded scheduler limit required")
    require(type(workers) is int and 1<=workers<=MAX_ACTIVE,"bounded worker count required")
    dispatched=0;waves=0;peak=0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        while dispatched<limit:
            batch=[]
            for _ in range(min(workers,limit-dispatched)):
                c=claim_next(path)
                if c is None:break
                batch.append(c)
            if not batch:break
            waves+=1;dispatched+=len(batch)
            peak=max(peak,sum(c["token"] is not None for c in batch))
            futures=[pool.submit(execute_claim,path,c) for c in batch]
            # Wait for every dispatched worker; exceptions are surfaced, not retried.
            for f in futures:f.result()
    return {"classification":"BOUNDED_PARALLEL_FIXTURE_SCHEDULER_ONLY",
            "steps_dispatched":dispatched,"waves":waves,"peak_wave_claims":peak,
            "shared_active_claim_limit":MAX_ACTIVE,"queue":snapshot(path)}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    for name in ("create","show","submit","drain","parallel","cancel","interrupt"):
        a=sub.add_parser(name);a.add_argument("database",type=Path)
        if name=="submit":
            a.add_argument("task");a.add_argument("--scenario",choices=SCENARIOS,required=True)
            a.add_argument("--routing-policy",choices=POLICIES)
        if name in ("drain","parallel"):a.add_argument("--limit",type=int,default=10)
        if name=="parallel":a.add_argument("--workers",type=int,default=MAX_ACTIVE)
        if name in ("cancel","interrupt"):
            a.add_argument("task");a.add_argument("--head",required=True)
    a=p.parse_args()
    if a.action=="create":result=create(a.database)
    elif a.action=="show":result=snapshot(a.database)
    elif a.action=="submit":result=submit(a.database,a.task,a.scenario,routing_policy=a.routing_policy)
    elif a.action=="drain":result=drain(a.database,a.limit)
    elif a.action=="parallel":result=run_parallel(a.database,a.limit,a.workers)
    else:result=stop(a.database,a.task,a.head,interrupted=a.action=="interrupt")
    print(canonical(result))

if __name__=="__main__":main()
