"""Verify atomic reservation, contender accounting and interrupted state."""
import hashlib
import json
import sys
from pathlib import Path

WORKERS=("debian-0","scratch-0","debian-1","scratch-1")

def assess(trials):
    if len(trials)!=4:
        raise ValueError("four races required")
    summaries=[]
    for index,rows in enumerate(trials):
        contenders=[rows[w] for w in WORKERS]
        if any(r["worker"]!=w or type(r["won"]) is not bool or
               not 0<r["began_ns"]<=r["ended_ns"] for w,r in zip(WORKERS,contenders)):
            raise ValueError("invalid contender evidence")
        winners=[r for r in contenders if r["won"]]
        if len(winners)!=1:
            raise ValueError("expected one atomic claim")
        winner=winners[0]
        if any(r["job_id"] is not None or r["deadline"] is not None for r in contenders if not r["won"]):
            raise ValueError("loser received claim")
        for stage,status in (("claimed","CLAIMED"),("recovered","INTERRUPTED")):
            a,b=[rows[k+"-"+stage] for k in ("debian","scratch")]
            if a!=b or a["status"]!=status or a["job_id"]!=winner["job_id"] or a["deadline"]!=winner["deadline"]:
                raise ValueError("cross-runtime ledger mismatch")
            if a["reserved"]!=7 or a["started"]!=0 or a["real_orders"]!=0 or a["production_admission"] is not False:
                raise ValueError("invalid reservation or execution")
        starts=[r["began_ns"] for r in contenders]
        summaries.append({"trial":index,"winner":winner["worker"],
                          "start_spread_ns":max(starts)-min(starts),
                          "all_call_intervals_overlap":max(starts)<=min(r["ended_ns"] for r in contenders)})
    return {"classification":"DISPOSABLE_SYNCHRONIZED_CLAIM_RACES","status":"PASS",
            "races":4,"contenders":16,"winning_claims":4,"excluded_claims":12,
            "reserved_operations":28,"started_operations":0,"interrupted_jobs":4,
            "trials":summaries,"same_host_only":True,"lease_clock":"INJECTED_DEADLINE",
            "release_authorized":False,"production_admission":False,"real_orders":0,
            "source_blockers_inherited":True}

def main(out,baseline,scratch,commit):
    p=Path(out)
    names=WORKERS+("debian-claimed","scratch-claimed","debian-recovered","scratch-recovered")
    raw={f"{i}-{n}":(p/f"{i}-{n}.json").read_bytes() for i in range(4) for n in names}
    result=assess([{n:json.loads(raw[f"{i}-{n}"]) for n in names} for i in range(4)])
    result.update(baseline_image_id=baseline,scratch_image_id=scratch,source_commit=commit,
                  evidence_sha256={k:hashlib.sha256(v).hexdigest() for k,v in raw.items()})
    (p/"review.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    main(*sys.argv[1:])
