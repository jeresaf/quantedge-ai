"""Read-only adjacent workflow inventory, not additional research executions."""
import argparse
from collections import Counter
import json
from pathlib import Path
from deployment.history_inventory import ADJACENT,pages,api
from quantedge.experiment_registry import canonical,digest
from quantedge.phase20_register import require,candidate
from quantedge.point_in_time_fixture import AUTHORITY

CLASS="PHASE20_ADJACENT_HISTORY_METADATA_ONLY"
def collect(get=api):
    workflows=pages(get,"workflows","workflows")
    paths={w["path"]:w for w in workflows}
    groups=[]
    for name in ADJACENT:
        wf=paths.get(".github/workflows/"+name)
        if wf is None:
            groups.append({"workflow":name,"workflow_id":None,"status":"MISSING","runs":[]})
            continue
        rows=[]
        for run in pages(get,f"workflows/{wf['id']}/runs","workflow_runs"):
            rid=run["id"];attempt=run["run_attempt"]
            require(type(rid) is int and rid>0 and type(attempt) is int and 1<=attempt<=50,"invalid run identity")
            artifacts=pages(get,f"runs/{rid}/artifacts","artifacts")
            rows.append({"run":rid,"latest_attempt":attempt,"head_sha":run["head_sha"],"event":run["event"],
                         "status":run["status"],"conclusion":run["conclusion"],
                         "artifacts":[{k:a.get(k) for k in ("id","name","expired","size_in_bytes","digest")} for a in artifacts],
                         "economic_evaluation_count":None,"review":"MANUAL_SCOPE_REVIEW_REQUIRED"})
        groups.append({"workflow":name,"workflow_id":wf["id"],"status":"METADATA_COLLECTED","runs":rows})
    body={"classification":CLASS,"groups":groups,"runs_observed":sum(len(g["runs"]) for g in groups),
          "missing_workflows":[g["workflow"] for g in groups if g["status"]=="MISSING"],
          "latest_conclusions":dict(Counter(str(r["conclusion"]) for g in groups for r in g["runs"])),
          "failed_predictive_runs":[{"run":r,"attempt":1,"status":"UNRESOLVED_NO_ARTIFACT_OR_EXPLICIT_ATTEMPT_COUNT"}
                                   for r in (46932569413,46932628820)],
          "historical_completeness":"INCOMPLETE","effective_independent_trials":None,
          "adjacent_trials_added":0,"raw_logs_or_artifacts_read":False,**AUTHORITY}
    return dict(body,sha256=digest(body))
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("output",type=Path);a=p.parse_args()
    r=collect()
    with a.output.open("x") as f:f.write(canonical(r)+"\n")
    print(canonical({k:v for k,v in r.items() if k!="groups"}))
if __name__=="__main__":main()
