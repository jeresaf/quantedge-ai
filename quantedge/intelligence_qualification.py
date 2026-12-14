"""Retain end-to-end evidence for offline synthetic intelligence only."""
import argparse
import hashlib
from pathlib import Path
import platform
import re
import sqlite3
from contextlib import closing

from .experiment_registry import canonical,digest
from .intelligence_provider_guarded import create,snapshot,advance,reserve,recover,finish
from .intelligence_budget import DEFAULT_LIMITS,usage,zero
from .intelligence_providers import encode,MAX_BYTES

CLASSIFICATION="SYNTHETIC_INTELLIGENCE_E2E_QUALIFICATION_ONLY"
ROUTES=(("nominal",10,"FIXTURE_AGREEMENT_ONLY",0),("data_gap",2,"BLOCKED",1),
        ("validation_veto",4,"BLOCKED",2),("risk_veto",6,"BLOCKED",1))

def require(value,message):
    if not value:
        raise RuntimeError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def step(path,state,**kwargs):
    return advance(path,state["policy"]["sha256"],state["cursor"],state["head"],**kwargs)

def denied(fn):
    try:
        fn()
    except PermissionError:
        return
    raise RuntimeError("expected operation denial")

def inspect(path,state):
    require(snapshot(path,state["policy"]["sha256"])==state,"reopen mismatch")
    for k in ("model_calls","actual_api_spend","economic_evaluations","real_orders"):
        require(type(state[k]) is int and state[k]==0,"nonzero forbidden activity")
    for k in ("holdout_accessed","research_admission","production_admission"):
        require(state[k] is False,"unexpected authority")
    require(state["promotion"]=="BLOCKED","unexpected promotion")
    previous=state["policy"]["sha256"]
    total=zero()
    for i,event in enumerate(state["events"],1):
        require(event["sequence"]==i and event["previous"]==previous,"event chain mismatch")
        require(event["sha256"]==digest({k:v for k,v in event.items() if k!="sha256"}),"event digest mismatch")
        if event["kind"]=="RESERVATION":
            charge=usage(len(encode(event["request"])),MAX_BYTES)
            require(charge==event["charge"],"charge mismatch")
            for k,v in charge.items():
                total[k]+=v
    # Every cumulative reservation must match the independently summed charges.
        previous=event["sha256"]
    require(total==state["charged"],"aggregate accounting mismatch")
    require(previous==state["provider_event_head"],"event head mismatch")
    require(all(state["remaining"][k]==state["policy"]["limits"][k]-v>=0 for k,v in total.items()),"budget mismatch")
    require(state["head"]==digest({k:v for k,v in state.items() if k!="head"}),"state head mismatch")
    return state

def run(output,revision):
    if type(revision) is not str or not re.fullmatch("[0-9a-f]{40}",revision):
        raise ValueError("exact source revision required")
    output=Path(output)
    output.mkdir(mode=0o700,parents=False,exist_ok=False)
    cases=[]
    def record(name,path,state):
        inspect(path,state)
        evidence=(canonical(state)+"\n").encode()
        (output/(name+".json")).write_bytes(evidence)
        cases.append({"name":name,"status":state["status"],"cursor":state["cursor"],
                      "attempts":state["charged"]["attempts"],"head":state["head"],
                      "evidence_sha256":sha(evidence),"failure":state["failure"]})
    for scenario,count,status,reviews in ROUTES:
        finals=[]
        for repeat in (1,2):
            name=scenario+"-"+str(repeat)
            path=output/(name+".db")
            state=create(path,scenario)
            for _ in range(count):
                state=step(path,state)
                inspect(path,state)
            require(state["status"]==status and state["cursor"]==count,"route result mismatch")
            require(state["guarded"]["outstanding_reviews"]==reviews,"review inventory mismatch")
            require(state["charged"]["attempts"]==count,"attempt count mismatch")
            denied(lambda:step(path,state))
            record(name,path,state)
            finals.append(state)
        require(finals[0]==finals[1],"independent logical evidence differs")
    for mode,expected in (("timeout","TIMED_OUT"),("failure","PROCESS_FAILED"),
                          ("invalid","INVALID_RESPONSE"),("oversized","OUTPUT_LIMIT")):
        path=output/(mode+".db")
        state=step(path,create(path,"nominal",deadline_ms=200 if mode=="timeout" else 3000,mode=mode))
        require(state["status"]=="PROVIDER_FAILED" and state["failure"]==expected,"fault classification mismatch")
        require(state["cursor"]==0 and state["charged"]["attempts"]==1,"failed attempt advanced or refunded")
        denied(lambda:step(path,state))
        record(mode,path,state)
    path=output/"budget.db"
    state=step(path,create(path,"nominal",{**DEFAULT_LIMITS,"attempts":1}))
    denied(lambda:step(path,state))
    record("budget",path,state)
    path=output/"interrupted.db"
    state=create(path,"nominal")
    policy=state["policy"]["sha256"]
    _,row,reserved=reserve(path,policy,0,state["head"])
    state=recover(path,policy,row["sha256"])
    require(state["failure"]=="INTERRUPTED" and state["charged"]==reserved["charged"],"interruption accounting mismatch")
    denied(lambda:finish(path,policy,row["sha256"],"PROCESS_FAILED"))
    record("interrupted",path,state)
    path=output/"cancelled.db"
    state=step(path,create(path,"nominal"),cancel=True)
    require(state["status"]=="CANCELLED" and state["cursor"]==1,"cancel mismatch")
    record("cancelled",path,state)
    # Fault-injected transaction rolls back completion, retaining prior reservation.
    path=output/"rollback.db"
    state=create(path,"nominal")
    policy=state["policy"]["sha256"]
    _,row,reserved=reserve(path,policy,0,state["head"])
    with closing(sqlite3.connect(path)) as db,db:
        db.execute("CREATE TRIGGER fail_completion AFTER INSERT ON provider_event BEGIN SELECT RAISE(ABORT,'qualification fault'); END")
    try:
        recover(path,policy,row["sha256"])
    except sqlite3.IntegrityError:
        pass
    else:
        raise RuntimeError("completion failure not injected")
    require(snapshot(path,policy)==reserved,"reservation lost on rollback")
    with closing(sqlite3.connect(path)) as db,db:
        db.execute("DROP TRIGGER fail_completion")
    state=recover(path,policy,row["sha256"])
    record("rollback",path,state)
    result={"classification":CLASSIFICATION,"source_revision":revision,"python":platform.python_version(),
            "cases":cases,"case_count":len(cases),"independent_route_pairs":4,
            "attempts_reserved":sum(c["attempts"] for c in cases),"status":"PASS",
            "external_model_calls":0,"actual_api_spend":0,"economic_evaluations":0,"real_orders":0,
            "research_admission":False,"production_admission":False,"promotion":"BLOCKED"}
    result=dict(result,sha256=digest(result))
    (output/"qualification.json").write_text(canonical(result)+"\n",encoding="utf-8")
    files=sorted(p for p in output.iterdir() if p.is_file())
    (output/"SHA256SUMS").write_text("".join(sha(p.read_bytes())+"  "+p.name+"\n" for p in files),encoding="utf-8")
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("output",type=Path)
    p.add_argument("--revision",required=True)
    a=p.parse_args()
    print(canonical(run(a.output,a.revision)))

if __name__=="__main__":
    main()
