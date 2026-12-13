"""Reconcile original economic ledgers from an already verified owner bundle."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile
from quantedge.custody_verify import verify_bundle
from quantedge.ledger_review import MAX_BYTES
from quantedge.experiment_registry import digest
from deployment.ledger_reconciliation import reconcile

def compare_originals(bundle,trusted):
    bundle,trusted=map(Path,(bundle,trusted))
    verified=verify_bundle(bundle,trusted)
    sources=json.loads((trusted/"research-artifacts-v1.json").read_bytes())
    with TemporaryDirectory() as tmp:
        paths=[]
        for source in sources:
            archive=bundle/(str(source["id"])+".zip")
            if archive.is_symlink() or archive.stat().st_size>MAX_BYTES:
                raise ValueError("unsafe archive")
            raw=archive.read_bytes()
            if len(raw)>MAX_BYTES or sha256(raw).hexdigest()!=source["sha256"]:
                raise ValueError("source archive changed")
            from io import BytesIO
            with ZipFile(BytesIO(raw)) as z:
                member=z.getinfo("experiment.sqlite3")
                if member.file_size>MAX_BYTES:
                    raise ValueError("ledger exceeds bounds")
                path=Path(tmp)/(str(source["id"])+".sqlite3")
                with z.open(member) as f,path.open("xb") as o:
                    remaining=MAX_BYTES
                    while block:=f.read(65536):
                        remaining-=len(block)
                        if remaining<0:raise ValueError("ledger expansion exceeds bounds")
                        o.write(block)
                paths.append(path)
        ledger=reconcile(paths)
    if ledger["ledger_attempt_occurrences"]!=verified["verified_original_attempts"]:
        raise ValueError("original attempt occurrence mismatch")
    result={"classification":"ORIGINAL_LEDGER_RECONCILIATION_ONLY",
            "bundle_index_sha256":verified["index_sha256"],"source_artifact_ids":[s["id"] for s in sources],
            "ledger_reconciliation":ledger,"historical_completeness":"INCOMPLETE",
            "independent_custody":"NOT_ESTABLISHED","new_attempts_authorized":0,
            "holdout_release_authorized":False,"promotion":"BLOCKED"}
    return dict(result,sha256=digest(result))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("bundle",type=Path)
    p.add_argument("--trusted",required=True,type=Path)
    p.add_argument("--output",required=True,type=Path)
    a=p.parse_args()
    result=compare_originals(a.bundle,a.trusted)
    with a.output.open("x",encoding="utf-8") as stream:
        json.dump(result,stream,sort_keys=True,indent=2)
        stream.write("\n")
    r=result["ledger_reconciliation"]
    print(json.dumps({"classification":result["classification"],"sha256":result["sha256"],
          "ledger_attempt_occurrences":r["ledger_attempt_occurrences"],
          "unique_ledger_bytes":r["unique_ledger_bytes"],"distinct_campaign_ids":r["distinct_campaign_ids"],
          "matching_campaign_ids":r["matching_campaign_ids"],"divergent_campaign_ids":r["divergent_campaign_ids"],
          "promotion":"BLOCKED"},sort_keys=True))
if __name__=="__main__":main()
