"""Hosted synthetic workload only. No existing ledgers or market inputs."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
import argparse
import json
import resource
from signed_smoke import prepare
from quantedge.research_queue import Queue
from quantedge.research_service import load_policy
from quantedge.research_scheduler import run,health
from quantedge.scheduler_evidence import reconcile,payload
from quantedge.experiment_registry import digest

JOBS=8
CONCURRENCY=4

def trial(root,index):
    start=monotonic()
    state=root/str(index)
    state.mkdir(mode=0o700)
    policy=root/(str(index)+".json")
    prepare(state,policy)
    q=Queue(state,load_policy(policy))
    first=run(q,cycles=1)
    assert first["outcomes"]=={"COMPLETE":1} and first["real_orders"]==0
    ledger=reconcile(q)
    assert len(ledger["jobs"])==1 and ledger["reserved"]==ledger["started"]==7
    jid=ledger["jobs"][0]["job_id"]
    before=digest(payload(q,jid))
    q=Queue(state,load_policy(policy))
    second=run(q,cycles=3,interval=1)
    assert second["outcomes"]=={"IDLE":3} and second["production_admission"] is False
    assert reconcile(q)==ledger and digest(payload(q,jid))==before
    assert health(q)["counts"]=={"COMPLETE":1,"IDLE":3}
    return {"fixture":index,"seconds":round(monotonic()-start,3),"operations":7,
            "idle_cycles":3,"evidence_sha256":before,"real_orders":0}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs",type=int,default=JOBS,choices=range(1,33))
    parser.add_argument("--concurrency",type=int,default=CONCURRENCY,choices=range(1,9))
    args=parser.parse_args()
    if args.concurrency>args.jobs:
        parser.error("concurrency must not exceed jobs")
    start=monotonic()
    with TemporaryDirectory() as tmp, ThreadPoolExecutor(max_workers=args.concurrency) as pool:
        rows=list(pool.map(lambda i:trial(Path(tmp),i),range(args.jobs)))
    print(json.dumps({"classification":"INDEPENDENT_DISPOSABLE_SYNTHETIC_WORKLOAD",
                      "jobs":len(rows),"concurrency":args.concurrency,
                      "operations":sum(r["operations"] for r in rows),
                      "idle_cycles":sum(r["idle_cycles"] for r in rows),
                      "elapsed_seconds":round(monotonic()-start,3),
                      "parent_peak_rss_kib":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                      "child_peak_rss_kib":resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
                      "trials":rows,"production_admission":False,"real_orders":0},sort_keys=True))

if __name__=="__main__":
    main()
