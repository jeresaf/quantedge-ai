"""Disposable process-death fixture with injected or observed lease expiry."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import sleep,monotonic
from signed_smoke import prepare
from quantedge.research_queue import Queue
from quantedge.research_service import load_policy
from quantedge.scheduler_evidence import reconcile
from quantedge.signed_budget import timestamp,current
from quantedge.signed_pipeline import STAGES

def claim_holder(root,policy):
    q=Queue(root,load_policy(policy))
    claim=q.claim()
    jid,token=claim["job_id"],claim["token"]
    q.start_worker(jid,token)
    q.budget._begin(jid,STAGES[0],"a"*64,guard=q.guard(jid,token))
    print(json.dumps({"job_id":jid,"deadline":claim["deadline"]}),flush=True)
    sleep(180)

def main(real_clock=False):
    began=monotonic()
    with TemporaryDirectory() as tmp:
        root=Path(tmp)
        state=root/"state"
        state.mkdir(mode=0o700)
        policy=root/"policy.json"
        prepare(state,policy)
        with subprocess.Popen([sys.executable,__file__,"holder",str(state),str(policy)],
                              stdout=subprocess.PIPE,text=True,start_new_session=True) as child:
            try:
                import select
                if not select.select([child.stdout],[],[],30)[0]:
                    raise TimeoutError("claim holder did not report durable stage")
                event=json.loads(child.stdout.readline())
                q=Queue(state,load_policy(policy))
                before=reconcile(q)
                assert before["reserved"]==7 and before["started"]==1
                assert before["jobs"][0]["status"]=="CLAIMED"
                os.killpg(child.pid,signal.SIGKILL)
                assert child.wait(timeout=10)==-signal.SIGKILL
            finally:
                if child.poll() is None:
                    os.killpg(child.pid,signal.SIGKILL)
                    child.wait(timeout=10)
        q=Queue(state,load_policy(policy))
        deadline=timestamp(event["deadline"])
        if real_clock:
            # Verify a dead claim holder cannot be retried during its live lease.
            q.recover()
            assert q.claim() is None
            assert q.inspect()["jobs"][0]["status"]=="CLAIMED"
            limit=monotonic()+150
            while current()<deadline:
                if monotonic()>=limit:
                    raise TimeoutError("lease did not expire within bound")
                sleep(0.25)
            q.recover()
            observed=current()
        else:
            q.recover(at=deadline)
            observed=deadline
        after=reconcile(q,at=observed)
        assert after["reserved"]==7 and after["started"]==1
        job=after["jobs"][0]
        assert job["status"]=="INTERRUPTED" and job["trials"][0]["status"]=="UNRESOLVED"
        assert q.claim(at=observed) is None
        assert reconcile(q,at=observed)==after
        print(json.dumps({"classification":"DISPOSABLE_CLAIM_HOLDER_DEATH_REHEARSAL",
                          "signal":"SIGKILL","lease_clock":"OBSERVED_UTC" if real_clock else "INJECTED_DEADLINE",
                          "elapsed_seconds":round(monotonic()-began,3),
                          "status":"PASS","reserved":7,"started":1,
                          "terminal":"INTERRUPTED","trial":"UNRESOLVED",
                          "retry":False,"real_orders":0,"production_admission":False},sort_keys=True))

if __name__=="__main__":
    if len(sys.argv)==4 and sys.argv[1]=="holder":
        claim_holder(Path(sys.argv[2]),Path(sys.argv[3]))
    elif len(sys.argv)==1 or sys.argv[1:]==["--real-clock"]:
        main(real_clock=len(sys.argv)==2)
    else:
        raise SystemExit("invalid fixture arguments")
