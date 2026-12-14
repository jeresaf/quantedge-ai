"""Read-only reconciliation of a disposable unexecuted signed fixture."""
import json
import sys
from pathlib import Path
from quantedge.research_queue import Queue
from quantedge.research_service import load_policy
from quantedge.scheduler_evidence import reconcile
from quantedge.experiment_registry import digest

def pending(root,policy):
    q=Queue(root,load_policy(policy))
    state=reconcile(q)
    if len(state["jobs"])!=1 or state["reserved"]!=7 or state["started"]!=0:
        raise ValueError("expected one unexecuted disposable job")
    job=state["jobs"][0]
    return {"job_id":job["job_id"],"state_sha256":digest(state),
            "reserved":state["reserved"],"started":state["started"],
            "status":job["status"],"production_admission":False,"real_orders":0}

if __name__=="__main__":
    if len(sys.argv)!=4 or sys.argv[1]!="pending":
        raise SystemExit("invalid fixture command")
    print(json.dumps(pending(Path(sys.argv[2]),Path(sys.argv[3])),sort_keys=True))
