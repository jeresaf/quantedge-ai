"""Hosted CI fixture only: never use against an existing research ledger."""
import argparse
from datetime import timedelta
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from quantedge.experiment_registry import digest
from quantedge.research_queue import Queue
from quantedge.research_service import load_policy
from quantedge.scheduler_evidence import payload, reconcile
from quantedge.signed_budget import Policy, OPENSSL, DER_PREFIX, current, message
from quantedge.signed_pipeline import mandate, STAGES

def prepare(root, policy_file):
    if not root.is_dir() or any(root.iterdir()) or policy_file.exists():
        raise ValueError("fresh disposable fixture required")
    with TemporaryDirectory() as tmp:
        keys = {}
        for role in ("owner", "reviewer"):
            key = Path(tmp)/(role+".pem")
            subprocess.run([OPENSSL,"genpkey","-algorithm","ED25519","-out",str(key)],check=True)
            public = subprocess.check_output([OPENSSL,"pkey","-in",str(key),"-pubout","-outform","DER"])
            if not public.startswith(DER_PREFIX) or len(public)!=len(DER_PREFIX)+32:
                raise ValueError("unexpected key format")
            keys[role] = public[len(DER_PREFIX):].hex()
        policy = Policy(keys["owner"],keys["reviewer"],"a"*64,ceiling=len(STAGES))
        at = current()
        m = mandate()
        grant = {"schema":1,"mode":"SYNTHETIC_ONLY","policy_id":policy.identity,
                 "campaign_id":digest(m),"fixture_sha256":m["fixture_sha256"],
                 "evidence_sha256":policy.evidence_sha256,"nonce":"d"*64,
                 "not_before":at.isoformat(),"expires":(at+timedelta(hours=1)).isoformat(),
                 "start":m["start"],"end":m["end"],"attempts":len(STAGES)}
        msg = Path(tmp)/"message"
        msg.write_bytes(message(grant))
        signatures = {role:subprocess.check_output([OPENSSL,"pkeyutl","-sign","-inkey",
                      str(Path(tmp)/(role+".pem")),"-rawin","-in",str(msg)]).hex()
                      for role in keys}
        policy_file.write_text(json.dumps({k:getattr(policy,k) for k in
                               ("owner_key","reviewer_key","evidence_sha256","ceiling")}))
        Queue(root,policy).submit({"grant":grant,"signatures":signatures},at=at)

def verify(root, policy_file):
    q = Queue(root,load_policy(policy_file))
    state = reconcile(q)
    if len(state["jobs"])!=1 or state["reserved"]!=len(STAGES) or state["started"]!=len(STAGES):
        raise ValueError("unexpected signed smoke budget")
    job = state["jobs"][0]
    evidence = payload(q,job["job_id"])
    if job["status"]!="COMPLETE" or job["evidence"]["real_orders"]!=0:
        raise ValueError("unexpected signed smoke terminal state")
    print(json.dumps({"job_id":job["job_id"],"evidence_sha256":digest(evidence),
                      "reserved":state["reserved"],"started":state["started"],
                      "real_orders":0,"production_admission":False},sort_keys=True))

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("prepare","verify"))
    p.add_argument("root",type=Path)
    p.add_argument("policy",type=Path)
    a = p.parse_args()
    (prepare if a.action=="prepare" else verify)(a.root,a.policy)
