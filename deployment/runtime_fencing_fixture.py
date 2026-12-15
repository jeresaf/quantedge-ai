"""Disposable cross-runtime claim fencing fixture; never use existing state."""
import json
import os
import sys
from datetime import timedelta
from pathlib import Path
from time import sleep
from quantedge.research_queue import Queue
from quantedge.research_service import load_policy
from quantedge.scheduler_evidence import reconcile
from quantedge.signed_budget import current,timestamp
from quantedge.signed_pipeline import STAGES
from quantedge.experiment_registry import digest

def hold(q,control):
    claim=q.claim()
    if claim is None:
        raise ValueError("holder did not claim fixture")
    jid,token=claim["job_id"],claim["token"]
    q.start_worker(jid,token)
    q.budget._begin(jid,STAGES[0],"a"*64,guard=q.guard(jid,token))
    secret=control/"claim.json"
    fd=os.open(secret,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"w") as stream:
        json.dump({"job_id":jid,"token":token,"deadline":claim["deadline"]},stream)
    print(json.dumps({"status":"HOLDER_READY","job_id":jid,"deadline":claim["deadline"]}),flush=True)
    sleep(180)
    raise RuntimeError("holder was not terminated")

def check(q,control,action):
    claim=json.loads((control/"claim.json").read_text())
    jid,token=claim["job_id"],claim["token"]
    deadline=timestamp(claim["deadline"])
    if action=="contend":
        if current()>=deadline or q.claim() is not None:
            raise ValueError("competing writer obtained claim or lease expired")
        state=reconcile(q)
        if len(state["jobs"])!=1 or state["jobs"][0]["status"]!="CLAIMED" or state["reserved"]!=7 or state["started"]!=1:
            raise ValueError("invalid live claim accounting")
        return {"status":"LIVE_CLAIM_EXCLUDED","job_id":jid,"reserved":7,"started":1,
                "state_sha256":digest(state),"real_orders":0,"production_admission":False}
    if action=="recover":
        if current()>=deadline:
            raise ValueError("fixture expired before controlled recovery")
        q.recover()
        if q.claim() is not None:
            raise ValueError("dead worker claim reused before expiry")
        q.recover(at=deadline)
        state=reconcile(q,at=deadline)
        # Use a timestamp inside the former lease to distinguish terminal fencing
        # from mere clock expiry. The second stage must not be admitted.
        stale=deadline-timedelta(seconds=1)
        actions=(("heartbeat",lambda:q.heartbeat(jid,token,at=stale)),
                 ("worker_start",lambda:q.start_worker(jid,token,at=stale)),
                 ("stage_begin",lambda:q.budget._begin(jid,STAGES[1],"b"*64,at=stale,guard=q.guard(jid,token))),
                 ("finish",lambda:q.finish(jid,token,"FAILED",{},at=stale)))
        rejected=[]
        for name,attempt in actions:
            try:
                attempt()
            except PermissionError:
                rejected.append(name)
            else:
                raise ValueError("stale authority accepted: "+name)
        if reconcile(q,at=deadline)!=state:
            raise ValueError("stale attempt changed ledger")
    elif action=="verify":
        state=reconcile(q,at=deadline)
        rejected=None
    else:
        raise ValueError("unsupported fixture action")
    if len(state["jobs"])!=1 or state["reserved"]!=7 or state["started"]!=1:
        raise ValueError("interrupted accounting mismatch")
    job=state["jobs"][0]
    if job["job_id"]!=jid or job["status"]!="INTERRUPTED" or len(job["trials"])!=1 or job["trials"][0]["status"]!="UNRESOLVED":
        raise ValueError("interrupted evidence mismatch")
    if q.claim(at=deadline) is not None or reconcile(q,at=deadline)!=state:
        raise ValueError("interrupted job retried")
    return {"status":"INTERRUPTED_NO_RETRY","job_id":jid,"reserved":7,"started":1,
            "terminal":"INTERRUPTED","trial":"UNRESOLVED","state_sha256":digest(state),
            "stale_rejections":rejected,"lease_clock":"INJECTED_DEADLINE",
            "real_orders":0,"production_admission":False}

if __name__=="__main__":
    action=sys.argv[1]
    q=Queue(Path("/state"),load_policy(Path("/policy.json")))
    control=Path("/control")
    if action=="hold":
        hold(q,control)
    else:
        print(json.dumps(check(q,control,action),sort_keys=True))
