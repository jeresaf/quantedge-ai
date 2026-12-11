"""Hosted fixture rehearsal only; never run against a real research ledger."""
import argparse
import json
from pathlib import Path
from deployment.custody_fixture import classic_key
from tempfile import TemporaryDirectory
from quantedge.encrypted_backup import encrypt,restore
from quantedge.research_backup import backup
from quantedge.research_queue import Queue
from quantedge.research_service import load_policy
from quantedge.scheduler_evidence import payload,reconcile
from quantedge.research_scheduler import run
from quantedge.experiment_registry import digest

def rehearse(root,policy_file):
    policy=load_policy(policy_file)
    q=Queue(root,policy)
    before=reconcile(q)
    if len(before["jobs"])!=1 or before["jobs"][0]["status"]!="COMPLETE":
        raise ValueError("completed disposable signed smoke fixture required")
    job=before["jobs"][0]
    original=digest(payload(q,job["job_id"]))
    with TemporaryDirectory() as tmp:
        p=Path(tmp)
        key=p/"identity.txt"
        recipient=classic_key(key)
        expected=backup(q,p/"snapshot")
        encrypt(p/"snapshot",p/"snapshot.age",recipient=recipient,expected_sha256=expected)
        restore(p/"snapshot.age",p/"restored",identity=key,expected_sha256=expected,policy=policy)
        copy=Queue(p/"restored",policy)
        if reconcile(copy)!=before or digest(payload(copy,job["job_id"]))!=original:
            raise ValueError("restored research state changed")
        try:
            run(copy)
        except PermissionError:
            pass
        else:
            raise ValueError("offline snapshot scheduler accepted")
        if reconcile(q)!=before:
            raise ValueError("original research state changed")
        print(json.dumps({"classification":"SYNTHETIC_RECOVERY_REHEARSAL_ONLY",
                          "status":"PASS","job_id":job["job_id"],
                          "evidence_sha256":original,"reserved":before["reserved"],
                          "started":before["started"],"snapshot_execution":"BLOCKED",
                          "real_orders":0,"production_admission":False},sort_keys=True))

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("root",type=Path)
    p.add_argument("policy",type=Path)
    a=p.parse_args()
    rehearse(a.root,a.policy)
