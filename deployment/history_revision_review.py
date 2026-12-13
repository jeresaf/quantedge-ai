"""Capture historical adjacent workflow source at recorded head revisions.

Read-only evidence capture. Never execute retrieved workflow definitions or
infer evaluation counts from filenames, source text, or job names.
"""
import argparse
from base64 import b64decode
from hashlib import sha1,sha256
import json
from pathlib import Path
import re
import subprocess
from deployment.history_inventory import api,pages,ADJACENT,REPO
from deployment.history_custody_review import adjacent_inventory
from quantedge.experiment_registry import digest

MAX_SOURCE=256*1024
MAX_REVISIONS=256
MAX_ATTEMPTS=512

def hex_id(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{40}",value) is not None

def fetch_source(path,ref):
    if path not in {".github/workflows/"+n for n in ADJACENT} or not hex_id(ref):
        raise ValueError("unexpected workflow source scope")
    # Bounded output capture; a nonzero exit is unresolved evidence, never absence.
    r=subprocess.run(["gh","api","--method","GET",f"repos/{REPO}/contents/{path}?ref={ref}"],
                     capture_output=True,timeout=60,check=False)
    if r.returncode:
        return None
    if len(r.stdout)>2*MAX_SOURCE:
        raise ValueError("source response too large")
    return json.loads(r.stdout)

def decode_source(record,path):
    if (type(record) is not dict or record.get("type")!="file" or record.get("path")!=path or
        record.get("encoding")!="base64" or not hex_id(record.get("sha")) or
        type(record.get("size")) is not int or not 0<record["size"]<=MAX_SOURCE or
        type(record.get("content")) is not str or len(record["content"])>2*MAX_SOURCE):
        raise ValueError("invalid source metadata")
    raw=b64decode("".join(record["content"].splitlines()),validate=True)
    if len(raw)!=record["size"] or sha1(b"blob "+str(len(raw)).encode()+b"\x00"+raw).hexdigest()!=record["sha"]:
        raise ValueError("Git blob identity mismatch")
    raw.decode("utf-8")
    return raw

def capture(output,inventory,get=api,source=fetch_source):
    output=Path(output)
    if type(inventory) is not list or len(inventory)!=len(ADJACENT) or {r["path"] for r in inventory}!=set(ADJACENT):
        raise ValueError("adjacent inventory scope mismatch")
    if sum(len(r["runs"]) for r in inventory)>MAX_ATTEMPTS:
        raise ValueError("attempt limit")
    output.mkdir(mode=0o700)
    blobs=output/"blobs";blobs.mkdir(mode=0o700)
    revisions={};attempts=[];seen=set()
    for group in sorted(inventory,key=lambda r:r["path"]):
        name=group["path"];path=".github/workflows/"+name
        for run in sorted(group["runs"],key=lambda r:(r["id"],r["run_attempt"])):
            rid,attempt,ref=run["id"],run["run_attempt"],run["head_sha"]
            if (type(rid) is not int or rid<=0 or type(attempt) is not int or not 1<=attempt<=50 or
                not hex_id(ref) or (rid,attempt) in seen):
                raise ValueError("invalid or duplicate run identity")
            seen.add((rid,attempt))
            key=(path,ref)
            if key not in revisions:
                if len(revisions)>=MAX_REVISIONS:raise ValueError("revision limit")
                record=source(path,ref)
                item={"path":path,"head_sha":ref,"source_status":"UNAVAILABLE_OR_REQUEST_FAILED",
                      "git_blob_sha":None,"sha256":None,"bytes":None}
                if record is not None:
                    raw=decode_source(record,path);h=sha256(raw).hexdigest()
                    dest=blobs/(h+".yml")
                    if not dest.exists():dest.write_bytes(raw)
                    item.update(source_status="HEAD_SOURCE_RETAINED",git_blob_sha=record["sha"],sha256=h,bytes=len(raw))
                revisions[key]=item
            jobs=pages(get,f"runs/{rid}/attempts/{attempt}/jobs","jobs")
            attempts.append({"workflow":name,"run":rid,"attempt":attempt,"head_sha":ref,
                             "event":run["event"],"status":run["status"],"conclusion":run["conclusion"],
                             "source_sha256":revisions[key]["sha256"],
                             "execution_revision":"UNVERIFIED",
                             "jobs":[{"id":j["id"],"name":j.get("name"),"status":j.get("status"),
                                      "conclusion":j.get("conclusion"),
                                      "steps":[{k:s.get(k) for k in ("number","name","status","conclusion")}
                                               for s in (j.get("steps") or [])]} for j in jobs],
                             "economic_evaluation_count":None,"classification":"MANUAL_LOG_AND_SOURCE_REVIEW_REQUIRED"})
    result={"classification":"HISTORICAL_HEAD_SOURCE_CAPTURE_ONLY",
            "attempts":attempts,"revisions":[revisions[k] for k in sorted(revisions)],
            "missing_workflows":[r["path"] for r in inventory if r["workflow_id"] is None],
            "source_revisions_retained":sum(r["sha256"] is not None for r in revisions.values()),
            "source_revisions_unresolved":sum(r["sha256"] is None for r in revisions.values()),
            "distinct_blobs":len({r["sha256"] for r in revisions.values() if r["sha256"] is not None}),
            "historical_completeness":"INCOMPLETE","effective_independent_trials":None,
            "new_attempts_authorized":0,"holdout_release_authorized":False,"promotion":"BLOCKED"}
    result["sha256"]=digest(result)
    (output/"revision-inventory.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("output",type=Path)
    a=p.parse_args()
    result=capture(a.output,adjacent_inventory())
    print(json.dumps({**{k:v for k,v in result.items() if k not in ("attempts","revisions")},
                      "attempt_count":len(result["attempts"]),"revision_count":len(result["revisions"])},sort_keys=True))
if __name__=="__main__":main()
