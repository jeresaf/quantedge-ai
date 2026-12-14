"""Measured offline fixture workload and synchronized reservation exclusion."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from math import ceil
from pathlib import Path
import platform
import re
import resource
from threading import Barrier
from time import perf_counter_ns

from .experiment_registry import canonical,digest
from .intelligence_qualification import ROUTES,require,inspect,sha,denied
from .intelligence_provider_guarded import create,snapshot,reserve,finish,recover
from .intelligence_invocations import execute

CLASSIFICATION="SYNTHETIC_INTELLIGENCE_PERFORMANCE_BASELINE_ONLY"

def timed(fn,*args,**kwargs):
    start=perf_counter_ns()
    result=fn(*args,**kwargs)
    return result,perf_counter_ns()-start

def distribution(samples):
    if not samples or any(type(x) is not int or x<0 for x in samples):
        raise ValueError("nonempty nonnegative integer timing samples required")
    ordered=sorted(samples)
    return {"count":len(ordered),"min_ns":ordered[0],"max_ns":ordered[-1],
            **{"p"+str(p)+"_ns":ordered[ceil(len(ordered)*p/100)-1] for p in (50,95,99)}}

def write_json(path,value):
    path.write_text(canonical(value)+"\n",encoding="utf-8")

def route(output,group,spec):
    scenario,count,expected,reviews=spec
    path=output/(group+"-"+scenario+".db")
    state,create_ns=timed(create,path,scenario)
    policy=state["policy"]["sha256"]
    timings=[]
    for cursor in range(count):
        start=perf_counter_ns()
        (_,row,reserved),reservation_ns=timed(reserve,path,policy,state["cursor"],state["head"])
        config=reserved["policy"]
        (status,raw),worker_ns=timed(execute,{"request":row["request"],
            "deadline_ms":config["deadline_ms"],"fault_mode":config["fault_mode"]})
        require(status=="SUCCEEDED","offline subprocess failed")
        state,completion_ns=timed(finish,path,policy,row["sha256"],status,raw)
        total_ns=perf_counter_ns()-start
        reopened,reopen_ns=timed(snapshot,path,policy)
        require(reopened==state and state["cursor"]==cursor+1,"transition replay mismatch")
        inspect(path,state)
        timings.append({"cursor":cursor+1,"role":row["request"]["role"],
                        "reservation_ns":reservation_ns,"worker_ns":worker_ns,
                        "completion_ns":completion_ns,"transition_ns":total_ns,"reopen_ns":reopen_ns})
    require(state["status"]==expected and state["charged"]["attempts"]==count,"unexpected route outcome")
    require(state["guarded"]["outstanding_reviews"]==reviews,"unexpected review count")
    denied(lambda:reserve(path,policy,state["cursor"],state["head"]))
    write_json(output/(group+"-"+scenario+".json"),state)
    return {"scenario":scenario,"group":group,"status":expected,"head":state["head"],
            "create_ns":create_ns,"database_bytes":path.stat().st_size,"samples":timings,
            "attempts":count}

def contend(output,trial):
    path=output/("race-"+str(trial)+".db")
    initial=create(path,"nominal")
    policy=initial["policy"]["sha256"]
    barrier=Barrier(4,timeout=15)
    def contender(index):
        barrier.wait()
        start=perf_counter_ns()
        try:
            _,row,_=reserve(path,policy,0,initial["head"])
            return {"index":index,"result":"RESERVED","reservation":row["sha256"],
                    "elapsed_ns":perf_counter_ns()-start}
        except PermissionError:
            return {"index":index,"result":"DENIED","elapsed_ns":perf_counter_ns()-start}
    with ThreadPoolExecutor(max_workers=4) as pool:
        results=list(pool.map(contender,range(4)))
    winners=[r for r in results if r["result"]=="RESERVED"]
    require(len(winners)==1,"reservation exclusion failed")
    pending=snapshot(path,policy)
    require(pending["status"]=="STARTED" and pending["charged"]["attempts"]==1,"unexpected reservation count")
    token=winners[0]["reservation"]
    final=recover(path,policy,token)
    denied(lambda:finish(path,policy,token,"PROCESS_FAILED"))
    require(final["failure"]=="INTERRUPTED" and final["charged"]==pending["charged"],"recovery mismatch")
    inspect(path,final)
    write_json(output/("race-"+str(trial)+".json"),final)
    return {"trial":trial,"contenders":results,"head":final["head"]}

def run(output,revision):
    if type(revision) is not str or not re.fullmatch("[0-9a-f]{40}",revision):
        raise ValueError("exact source revision required")
    output=Path(output)
    output.mkdir(mode=0o700,exist_ok=False)
    start=perf_counter_ns()
    sequential=[route(output,"sequential",spec) for spec in ROUTES]
    sequential_ns=perf_counter_ns()-start
    start=perf_counter_ns()
    with ThreadPoolExecutor(max_workers=4) as pool:
        parallel=list(pool.map(lambda spec:route(output,"parallel",spec),ROUTES))
    parallel_ns=perf_counter_ns()-start
    for a,b in zip(sequential,parallel,strict=True):
        require(a["head"]==b["head"],"parallel logical evidence differs")
    races=[contend(output,i) for i in range(1,5)]
    groups={}
    for name,rows,elapsed in (("sequential",sequential,sequential_ns),("parallel",parallel,parallel_ns)):
        samples=[s for row in rows for s in row["samples"]]
        groups[name]={"wall_ns":elapsed,"transitions":len(samples),
                      "latency":{key:distribution([s[key] for s in samples]) for key in
                                  ("reservation_ns","worker_ns","completion_ns","transition_ns","reopen_ns")},
                      "routes":rows}
    body={"classification":CLASSIFICATION,"source_revision":revision,"python":platform.python_version(),
          "platform":platform.platform(),"machine":platform.machine(),"status":"PASS_CORRECTNESS_BASELINE_ONLY",
          "performance_thresholds_enforced":False,"groups":groups,
          "race_trials":races,"race_contenders":16,"race_winners":4,"race_denied":12,
          "successful_transitions":44,"abandoned_reservations":4,
          "self_maxrss_kib_linux":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
          "child_maxrss_kib_linux":resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
          "model_calls":0,"actual_api_spend":0,"economic_evaluations":0,"real_orders":0,
          "holdout_accessed":False,"research_admission":False,"production_admission":False,"promotion":"BLOCKED"}
    result=dict(body,sha256=digest(body))
    write_json(output/"performance.json",result)
    files=sorted(p for p in output.iterdir() if p.is_file())
    (output/"SHA256SUMS").write_text("".join(sha(p.read_bytes())+"  "+p.name+"\n" for p in files),encoding="utf-8")
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("output",type=Path)
    p.add_argument("--revision",required=True)
    a=p.parse_args()
    print(canonical(run(a.output,a.revision)))

if __name__=="__main__":
    main()
