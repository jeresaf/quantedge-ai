"""Read-only GitHub Actions metadata reconciliation, never an admission authority."""
import argparse
from datetime import datetime,timezone
import json
from pathlib import Path
import subprocess
from quantedge.workflow_inventory import load,summarize
from quantedge.research_program import catalog
from quantedge.experiment_registry import digest

REPO="jeresaf/quantedge-ai"
WORKFLOWS={"research-campaign.yml":"historical_smoke",
           "economic-research.yml":"economic","rotation.yml":"rotation",
           "flow-research.yml":"funding_flow","multi-year.yml":"predictive"}
ADJACENT=("positioning.yml","source-expansion.yml","research-evidence.yml",
          "custody-export.yml","synthetic-pipeline.yml")

def api(path):
    # No mutation, no dispatch, no raw log or artifact bytes.
    raw=subprocess.check_output(["gh","api","--method","GET",f"repos/{REPO}/actions/{path}"],
                                timeout=60)
    if len(raw)>16*1024*1024:
        raise ValueError("API response limit")
    return json.loads(raw)

def pages(get,path,key):
    rows=[]
    total=None
    for page in range(1,21):
        separator="&" if "?" in path else "?"
        data=get(f"{path}{separator}per_page=100&page={page}")
        n=data["total_count"]
        chunk=data[key]
        if type(n) is not int or not 0<=n<=2000 or not isinstance(chunk,list) or len(chunk)>100:
            raise ValueError("invalid or oversized inventory")
        if total is None:total=n
        if n!=total:raise ValueError("inventory changed during pagination")
        rows.extend(chunk)
        if len(rows)>=total:
            if len(rows)!=total or len({r["id"] for r in rows})!=total:
                raise ValueError("inconsistent inventory pagination")
            return rows
        if not chunk:raise ValueError("incomplete pagination")
    raise ValueError("inventory page limit")

def reconcile_metadata(inventory,programme,get=api):
    retained=summarize(inventory,programme)
    observations={(r["run"],r["run_attempt"]):r for r in inventory["runs"]}
    workflows=pages(get,"workflows","workflows")
    paths={w["path"]:w for w in workflows}
    rows=[];seen=set();missing=[];adjacent=[]
    for name,kind in WORKFLOWS.items():
        path=".github/workflows/"+name
        wf=paths.get(path)
        if wf is None:
            missing.append(path)
            continue
        for run in pages(get,f"workflows/{wf['id']}/runs","workflow_runs"):
            rid=run["id"];count=run["run_attempt"]
            if type(rid) is not int or rid<=0 or type(count) is not int or not 1<=count<=50:
                raise ValueError("invalid execution identity")
            artifacts=pages(get,f"runs/{rid}/artifacts","artifacts")
            # Artifacts are exposed by run ID, not reliably by attempt.
            ar=[{k:a.get(k) for k in ("id","name","expired","size_in_bytes","digest","expires_at")} for a in artifacts]
            for attempt in range(1,count+1):
                key=(rid,attempt)
                if key in seen:raise ValueError("duplicate run attempt")
                seen.add(key)
                meta=run if attempt==count else get(f"runs/{rid}/attempts/{attempt}")
                if meta["id"]!=rid or meta["run_attempt"]!=attempt:
                    raise ValueError("attempt identity mismatch")
                jobs=pages(get,f"runs/{rid}/attempts/{attempt}/jobs","jobs")
                old=observations.get(key)
                match=old is not None and old["kind"]==kind and old["conclusion"]==meta["conclusion"] and old["job"] in {j["id"] for j in jobs}
                # For PR runs the executed merge SHA may differ from the head SHA.
                if old is not None and meta["event"]!="pull_request":
                    match=match and old["commit"]==meta["head_sha"]
                rows.append({"run":rid,"attempt":attempt,"kind":kind,
                             "head_sha":meta["head_sha"],"event":meta["event"],
                             "status":meta["status"],"conclusion":meta["conclusion"],
                             "created_at":meta.get("created_at"),
                             "jobs":[{k:j.get(k) for k in ("id","name","status","conclusion")} for j in jobs],
                             "retained_log_observation":"MATCHED" if match else ("CONFLICT" if old else "MISSING"),
                             "explicit_logged_evaluations":sum(r["attempts"] or 0 for r in old["reports"]) if match and all(r["attempts"] is not None for r in old["reports"]) and old["reports"] else None,
                             "run_level_artifacts":ar})
    for name in ADJACENT:
        wf=paths.get(".github/workflows/"+name)
        adjacent.append({"path":name,"workflow_id":wf["id"] if wf else None,
                         "classification":"ADJACENT_REQUIRES_MANUAL_REVIEW"})
    rows.sort(key=lambda r:(r["run"],r["attempt"]))
    counts={s:sum(r["retained_log_observation"]==s for r in rows) for s in ("MATCHED","CONFLICT","MISSING")}
    result={"classification":"HOSTED_METADATA_RECONCILIATION_ONLY","repository":REPO,
            "captured_at":datetime.now(timezone.utc).isoformat(),
            "workflow_paths_listed":sorted(paths),"missing_target_workflows":missing,
            "adjacent_workflows":adjacent,"run_attempts":rows,"counts":counts,
            "retained_not_listed":[list(k) for k in sorted(set(observations)-seen)],
            "retained_summary":retained,"historical_completeness":"INCOMPLETE",
            "effective_independent_trials":None,"new_attempts_authorized":0,
            "holdout_release_authorized":False,"promotion":"BLOCKED"}
    return dict(result,sha256=digest(result))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("output",type=Path)
    a=p.parse_args()
    result=reconcile_metadata(load("evidence/workflow-inventory-v1.json"),
                              catalog("evidence/research-program-v1.json"))
    with a.output.open("x",encoding="utf-8") as f:
        json.dump(result,f,indent=2,sort_keys=True)
        f.write("\n")
    print(json.dumps({k:result[k] for k in ("classification","counts","missing_target_workflows",
          "retained_not_listed","historical_completeness","new_attempts_authorized","sha256")},sort_keys=True))

if __name__=="__main__":main()
