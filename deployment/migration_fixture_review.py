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
    return review_pending(state)

def review_pending(state):
    if (len(state["jobs"])!=1 or state["reserved"]!=0
            or state["started"]!=0 or state["unallocated"]!=7
            or state["production_admission"] is not False):
        raise ValueError("expected one unclaimed disposable job with intact budget")
    job=state["jobs"][0]
    if (job["status"]!="QUEUED" or job["reserved"]!=0
            or job["claimed_at"] is not None or job["worker_started"] is not None
            or job["needs_recovery"] is not False or job["trials"]):
        raise ValueError("expected active queued fixture without claims or trials")
    return {"job_id":job["job_id"],"state_sha256":digest(state),
            "reserved":state["reserved"],"started":state["started"],
            "unallocated":state["unallocated"],
            "status":job["status"],"production_admission":False,"real_orders":0}

if __name__=="__main__":
    if len(sys.argv)!=4 or sys.argv[1]!="pending":
        raise SystemExit("invalid fixture command")
    print(json.dumps(pending(Path(sys.argv[2]),Path(sys.argv[3])),sort_keys=True))
