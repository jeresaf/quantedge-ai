"""Read-only historical metadata and exact original archive verification."""
import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from deployment.history_inventory import api,pages,ADJACENT,REPO
from quantedge.artifact_review import run
from quantedge.experiment_registry import digest

def adjacent_inventory(get=api):
    paths={w["path"]:w for w in pages(get,"workflows","workflows")}
    rows=[]
    for name in ADJACENT:
        w=paths.get(".github/workflows/"+name)
        record={"path":name,"workflow_id":None,"runs":[],"classification":"HISTORICAL_REVISION_REVIEW_REQUIRED"}
        if w:
            record["workflow_id"]=w["id"]
            for r in pages(get,f"workflows/{w['id']}/runs","workflow_runs"):
                count=r["run_attempt"]
                if type(count) is not int or not 1<=count<=50:
                    raise ValueError("invalid attempt count")
                for attempt in range(1,count+1):
                    m=r if attempt==count else get(f"runs/{r['id']}/attempts/{attempt}")
                    if m["id"]!=r["id"] or m["run_attempt"]!=attempt:
                        raise ValueError("attempt identity mismatch")
                    record["runs"].append({k:m[k] for k in ("id","run_attempt","head_sha","event","status","conclusion")})
        rows.append(record)
    return rows

def verify_metadata(expected,artifacts):
    matches=[a for a in artifacts if a["id"]==expected["id"]]
    if len(matches)!=1:
        raise ValueError("original artifact missing or ambiguous")
    a=matches[0]
    if a.get("expired") is not False or a.get("digest")!="sha256:"+expected["sha256"]:
        raise ValueError("expired or mismatched original artifact")
    if a.get("workflow_run",{}).get("id")!=expected["run"]:
        raise ValueError("artifact run identity mismatch")
    return {k:a.get(k) for k in ("id","name","digest","size_in_bytes","expires_at","expired")}

def main(output):
    output=Path(output)
    output.mkdir(mode=0o700)
    adjacent=adjacent_inventory()
    (output/"adjacent-workflows.json").write_text(json.dumps(adjacent,indent=2,sort_keys=True)+"\n")
    expected=json.loads(Path("evidence/research-artifacts-v1.json").read_bytes())
    records=[]
    with TemporaryDirectory() as tmp:
        root=Path(tmp)
        for e in expected:
            record=verify_metadata(e,pages(api,f"runs/{e['run']}/artifacts","artifacts"))
            records.append(record)
            with (root/f"{e['id']}.zip").open("xb") as stream:
                subprocess.run(["gh","api","--method","GET",f"repos/{REPO}/actions/artifacts/{e['id']}/zip"],
                               stdout=stream,check=True,timeout=120)
        review=run(root,Path("evidence/research-program-v1.json"),Path("evidence/research-artifacts-v1.json"))
    result={"classification":"HISTORICAL_CUSTODY_REVIEW_ONLY","metadata":records,"review":review,
            "adjacent_attempts":sum(len(r["runs"]) for r in adjacent),
            "historical_completeness":"INCOMPLETE","external_custody":"NOT_ESTABLISHED",
            "new_attempts_authorized":0,"holdout_release_authorized":False,"promotion":"BLOCKED"}
    result["sha256"]=digest(result)
    (output/"review.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print(json.dumps({"classification":result["classification"],"verified_original_attempts":review["reviewed_attempts"],
                      "adjacent_attempts":result["adjacent_attempts"],"sha256":result["sha256"],
                      "promotion":"BLOCKED"},sort_keys=True))

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("output",type=Path)
    main(p.parse_args().output)
