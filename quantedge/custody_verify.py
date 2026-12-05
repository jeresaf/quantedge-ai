"""Offline verification of a custody export against an independently retained manifest."""
from pathlib import Path
from hashlib import sha256
import argparse
import json
from .artifact_review import run
from .workflow_inventory import load,summarize
from .research_program import catalog
from .experiment_registry import canonical,digest
from .ledger_review import MAX_BYTES

MANIFESTS=("research-artifacts-v1.json","research-program-v1.json","workflow-inventory-v1.json")
REPORTS=("artifact-review.json","workflow-reconciliation.json")

def read(path,limit):
    if path.is_symlink() or not path.is_file() or path.stat().st_size>limit:
        raise ValueError("missing or unsafe custody file")
    with path.open("rb") as f: data=f.read(limit+1)
    if len(data)>limit: raise ValueError("custody file exceeds limit")
    return data

def verify_bundle(directory,trusted):
    directory,trusted=map(Path,(directory,trusted))
    if directory.is_symlink() or not directory.is_dir() or trusted.is_symlink() or not trusted.is_dir() or directory.resolve()==trusted.resolve():
        raise ValueError("separate trusted manifest directory required")
    for name in MANIFESTS:
        if read(directory/name,2*1024*1024)!=read(trusted/name,2*1024*1024):
            raise ValueError("trusted manifest mismatch: "+name)
    sources=json.loads(read(trusted/MANIFESTS[0],65536))
    if not isinstance(sources,list) or len(sources)!=3 or any(type(s["id"]) is not int or s["id"]<=0 for s in sources):
        raise ValueError("invalid trusted artifact inventory")
    names=set(MANIFESTS+REPORTS)|{str(s["id"])+".zip" for s in sources}
    if len(names)!=8 or {p.name for p in directory.iterdir()}!=names|{"bundle-index.json"}:
        raise ValueError("unexpected bundle member inventory")
    index=json.loads(read(directory/"bundle-index.json",65536))
    if type(index) is not dict or set(index)!={"schema","classification","files","verified_original_attempts","explicit_logged_evaluation_executions","historical_completeness","external_custody","promotion","sha256"}:
        raise ValueError("invalid bundle index fields")
    h=index.pop("sha256")
    if digest(index)!=h or index["schema"]!=1 or index["classification"]!="OWNER_EXPORT_CANDIDATE" or index["historical_completeness"]!="INCOMPLETE" or index["external_custody"]!="NOT_ESTABLISHED" or index["promotion"]!="BLOCKED":
        raise ValueError("invalid bundle index")
    entries=[]
    for name in sorted(names):
        data=read(directory/name,MAX_BYTES if name.endswith(".zip") else 2*1024*1024)
        entries.append({"name":name,"bytes":len(data),"sha256":sha256(data).hexdigest()})
    if index["files"]!=entries: raise ValueError("bundle file digest mismatch")
    review=run(directory,trusted/MANIFESTS[1],trusted/MANIFESTS[0])
    recon=summarize(load(trusted/MANIFESTS[2]),catalog(trusted/MANIFESTS[1]))
    if read(directory/REPORTS[0],2*1024*1024)!=(canonical(review)+"\n").encode() or read(directory/REPORTS[1],2*1024*1024)!=(canonical(recon)+"\n").encode():
        raise ValueError("retained review mismatch")
    if index["verified_original_attempts"]!=review["reviewed_attempts"] or index["explicit_logged_evaluation_executions"]!=recon["explicit_logged_evaluation_executions"]:
        raise ValueError("bundle count mismatch")
    return {"status":"OFFLINE_CUSTODY_VERIFICATION_ONLY","index_sha256":h,
            "verified_files":len(entries),"verified_original_attempts":review["reviewed_attempts"],
            "explicit_logged_evaluation_executions":recon["explicit_logged_evaluation_executions"],
            "external_authenticity":"UNVERIFIED","promotion":"BLOCKED"}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("bundle",type=Path)
    p.add_argument("--trusted",type=Path,required=True)
    a=p.parse_args();print(canonical(verify_bundle(a.bundle,a.trusted)))
if __name__=="__main__":main()
