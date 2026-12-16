"""Bounded concurrent actual TLS requests inside the isolated container."""
from concurrent.futures import ThreadPoolExecutor
import json
import time
from deployment.phase18_private_probe import call,environment,require
from quantedge.experiment_registry import canonical

CASES=(("viewer","/",200),("viewer","/research",403),("auditor","/research",200),
       ("administrator","/administration",200),("viewer","/healthz",200),("auditor","/metrics",200))
def main():
    environment(10002)
    status,body=call("approved","auditor","/metrics")
    require(status==200,"pre-workload metrics unavailable")
    before=json.loads(body)
    def request(case):
        role,path,expected=case
        start=time.monotonic()
        status,_=call("approved",role,path)
        elapsed=round((time.monotonic()-start)*1000,3)
        require(status==expected,"unexpected workload response")
        return {"role":role,"route":path,"status":status,"elapsed_ms":elapsed}
    with ThreadPoolExecutor(max_workers=4) as pool:
        results=list(pool.map(request,CASES*4))
    status,body=call("approved","auditor","/metrics")
    require(status==200,"post-workload metrics unavailable")
    after=json.loads(body)
    require(after["audit_count"]-before["audit_count"]==25,"audit workload count mismatch")
    counts={str(k):sum(r["status"]==k for r in results) for k in (200,403)}
    require(counts=={"200":20,"403":4},"workload outcome mismatch")
    ordered=sorted(r["elapsed_ms"] for r in results)
    print(canonical({"classification":"PRIVATE_FIXTURE_CONCURRENT_WORKLOAD_ONLY","requests":24,
          "workers":4,"counts":counts,"audit_delta":25,"p95_ms":ordered[22],"max_ms":ordered[-1],
          "timing_disposition":"DESCRIPTIVE_ONLY","results":results,"production_admission":False}))

if __name__=="__main__":main()
