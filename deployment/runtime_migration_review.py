"""Require identical signed evidence across sequential runtime transitions."""
import hashlib
import json
import re
import sys
from pathlib import Path

def assess(data):
    for direction in ("forward","reverse"):
        def row(name):
            return data[direction+"-"+name]
        p=row("pending-source")
        if (p!=row("pending-target") or p["reserved"]!=0 or p["started"]!=0
                or p["unallocated"]!=7 or p["status"]!="QUEUED"
                or not re.fullmatch(r"[0-9a-f]{64}",p["state_sha256"])):
            raise ValueError("pending state mismatch: "+direction)
        if p["production_admission"] is not False or p["real_orders"]!=0:
            raise ValueError("invalid pending restrictions")
        for name,expected in (("complete",{"COMPLETE":1}),("rollback",{"IDLE":1}),("return",{"IDLE":1})):
            r=row(name)
            if r["outcomes"]!=expected or r["real_orders"]!=0 or r["production_admission"] is not False:
                raise ValueError("unexpected service outcome: "+direction+" "+name)
        v=row("verified-target")
        if (v["job_id"]!=p["job_id"] or v["reserved"]!=7 or v["started"]!=7
                or v["real_orders"]!=0 or v["production_admission"] is not False
                or not re.fullmatch(r"[0-9a-f]{64}",v["evidence_sha256"])):
            raise ValueError("invalid terminal evidence")
        if any(row(n)!=v for n in ("verified-source","verified-rollback","verified-return")):
            raise ValueError("terminal evidence changed: "+direction)
    return {"classification":"DISPOSABLE_SEQUENTIAL_RUNTIME_MIGRATION",
            "status":"PASS","directions":2,"completed_jobs":2,"started_operations":14,
            "idle_cycles":4,"same_host_only":True,"shared_live_writers_tested":False,
            "production_admission":False,"real_orders":0,"release_authorized":False,
            "source_blockers_inherited":True}

def main(out,baseline,scratch,commit):
    p=Path(out)
    names=("pending-source","pending-target","complete","verified-target","verified-source",
           "rollback","verified-rollback","return","verified-return")
    raw={d+"-"+n:(p/(d+"-"+n+".json")).read_bytes() for d in ("forward","reverse") for n in names}
    result=assess({k:json.loads(v) for k,v in raw.items()})
    result.update(baseline_image_id=baseline,scratch_image_id=scratch,source_commit=commit,
                  evidence_sha256={k:hashlib.sha256(v).hexdigest() for k,v in raw.items()})
    (p/"review.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    main(*sys.argv[1:])
