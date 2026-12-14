"""Fail closed on incomplete synthetic scratch workload evidence."""
import hashlib
import json
import sys
from pathlib import Path

def assess(data):
    for key,jobs,concurrency in (("baseline",8,4),("extended",24,6)):
        r=data[key]
        if (r["classification"]!="INDEPENDENT_DISPOSABLE_SYNTHETIC_WORKLOAD"
                or r["jobs"]!=jobs or r["concurrency"]!=concurrency
                or r["operations"]!=jobs*7 or r["idle_cycles"]!=jobs*3
                or r["real_orders"]!=0 or r["production_admission"] is not False):
            raise ValueError("invalid workload totals: "+key)
        trials=r["trials"]
        if len(trials)!=jobs or {t["fixture"] for t in trials}!=set(range(jobs)):
            raise ValueError("incomplete fixture accounting: "+key)
        if any(t["operations"]!=7 or t["idle_cycles"]!=3 or t["real_orders"]!=0
               or len(t["evidence_sha256"])!=64 for t in trials):
            raise ValueError("invalid trial evidence: "+key)
    for key,clock in (("interruption","INJECTED_DEADLINE"),
                      ("real-clock-interruption","OBSERVED_UTC")):
        r=data[key]
        if (r["classification"]!="DISPOSABLE_CLAIM_HOLDER_DEATH_REHEARSAL"
                or r["signal"]!="SIGKILL" or r["lease_clock"]!=clock
                or r["status"]!="PASS" or r["reserved"]!=7 or r["started"]!=1
                or r["terminal"]!="INTERRUPTED" or r["trial"]!="UNRESOLVED"
                or r["retry"] is not False or r["real_orders"]!=0
                or r["production_admission"] is not False):
            raise ValueError("invalid interruption evidence: "+key)
    return {"classification":"SCRATCH_SYNTHETIC_WORKLOAD_ONLY","status":"PASS",
            "completed_disposable_jobs":32,"operations":224,"idle_cycles":96,
            "interruption_trials":2,"real_orders":0,"production_admission":False,
            "release_authorized":False,"source_blockers_inherited":True,
            "elapsed_seconds":{k:v["elapsed_seconds"] for k,v in data.items()}}

def main(directory,image,commit):
    p=Path(directory)
    names=("baseline","extended","interruption","real-clock-interruption")
    raw={n:(p/(n+".json")).read_bytes() for n in names}
    result=assess({n:json.loads(v) for n,v in raw.items()})
    result.update(image_id=image,source_commit=commit,
                  evidence_sha256={n:hashlib.sha256(v).hexdigest() for n,v in raw.items()})
    (p/"review.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    main(*sys.argv[1:])
