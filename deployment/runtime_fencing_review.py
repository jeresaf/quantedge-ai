"""Validate cross-runtime interrupted claim evidence."""
import hashlib
import json
import re
import sys
from pathlib import Path

def assess(rows):
    for direction in ("forward","reverse"):
        h,c,r,v=[rows[direction+"-"+n] for n in ("holder","contend","recover","verify")]
        if h["status"]!="HOLDER_READY" or c["status"]!="LIVE_CLAIM_EXCLUDED":
            raise ValueError("missing overlap evidence")
        if any(x["job_id"]!=h["job_id"] for x in (c,r,v)):
            raise ValueError("job identity mismatch")
        for x in (c,r,v):
            if x["reserved"]!=7 or x["started"]!=1 or x["real_orders"]!=0 or x["production_admission"] is not False:
                raise ValueError("fencing accounting mismatch")
            if not re.fullmatch(r"[0-9a-f]{64}",x["state_sha256"]):
                raise ValueError("invalid state fingerprint")
        if r["stale_rejections"]!=["heartbeat","worker_start","stage_begin","finish"] or v["stale_rejections"] is not None:
            raise ValueError("missing stale authority rejection")
        for x in (r,v):
            if (x["status"],x["terminal"],x["trial"],x["lease_clock"])!=("INTERRUPTED_NO_RETRY","INTERRUPTED","UNRESOLVED","INJECTED_DEADLINE"):
                raise ValueError("invalid recovery evidence")
        if r["state_sha256"]!=v["state_sha256"]:
            raise ValueError("runtime reconciliation mismatch")
    return {"classification":"DISPOSABLE_CROSS_RUNTIME_CLAIM_FENCING","status":"PASS",
            "directions":2,"live_claim_exclusions":2,"interrupted_jobs":2,"stale_authority_rejections":8,
            "reserved_operations":14,"started_operations":2,"lease_clock":"INJECTED_DEADLINE",
            "same_host_only":True,"real_orders":0,"production_admission":False,
            "release_authorized":False,"source_blockers_inherited":True}

def main(out,baseline,scratch,commit):
    p=Path(out)
    raw={d+"-"+n:(p/(d+"-"+n+".json")).read_bytes() for d in ("forward","reverse") for n in ("holder","contend","recover","verify")}
    result=assess({k:json.loads(v) for k,v in raw.items()})
    result.update(baseline_image_id=baseline,scratch_image_id=scratch,source_commit=commit,
                  evidence_sha256={k:hashlib.sha256(v).hexdigest() for k,v in raw.items()})
    (p/"review.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    main(*sys.argv[1:])
