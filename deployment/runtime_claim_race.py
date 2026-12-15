"""Disposable same-host cross-runtime claim race, with a file barrier."""
import json
import sys
from pathlib import Path
from time import monotonic, monotonic_ns, sleep
from quantedge.research_queue import Queue
from quantedge.research_service import load_policy
from quantedge.scheduler_evidence import reconcile
from quantedge.signed_budget import timestamp
from quantedge.experiment_registry import digest

def contender(q,control,worker):
    if worker not in ("debian-0","debian-1","scratch-0","scratch-1"):
        raise ValueError("unknown contender")
    (control/(worker+".ready")).touch(exist_ok=False)
    until=monotonic()+40
    while not (control/"go").exists():
        if monotonic()>=until:
            raise TimeoutError("start barrier")
        sleep(.005)
    began=monotonic_ns()
    claim=q.claim()
    ended=monotonic_ns()
    return {"worker":worker,"won":claim is not None,
            "job_id":claim["job_id"] if claim else None,
            "deadline":claim["deadline"] if claim else None,
            "began_ns":began,"ended_ns":ended}

def inspect(q,deadline=None):
    if deadline is not None:
        q.recover(at=deadline)
    state=reconcile(q,at=deadline) if deadline is not None else reconcile(q)
    if len(state["jobs"])!=1 or state["reserved"]!=7 or state["started"]!=0:
        raise ValueError("race accounting mismatch")
    job=state["jobs"][0]
    expected="INTERRUPTED" if deadline is not None else "CLAIMED"
    if job["status"]!=expected or job["trials"] or job["worker_started"] is not None:
        raise ValueError("unexpected execution or terminal state")
    if q.claim(at=deadline) is not None:
        raise ValueError("duplicate claim")
    after=reconcile(q,at=deadline) if deadline is not None else reconcile(q)
    if after!=state:
        raise ValueError("claim check changed ledger")
    return {"status":expected,"job_id":job["job_id"],"deadline":job["deadline"],
            "reserved":7,"started":0,"state_sha256":digest(state),
            "real_orders":0,"production_admission":False}

if __name__=="__main__":
    q=Queue(Path("/state"),load_policy(Path("/policy.json")))
    if len(sys.argv)==3 and sys.argv[1]=="contend":
        result=contender(q,Path("/control"),sys.argv[2])
    elif sys.argv[1:]==["inspect"]:
        result=inspect(q)
    elif len(sys.argv)==3 and sys.argv[1]=="recover":
        result=inspect(q,timestamp(sys.argv[2]))
    else:
        raise SystemExit("invalid fixture command")
    print(json.dumps(result,sort_keys=True))
