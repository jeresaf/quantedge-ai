"""Offline comparison of operator-supplied historical registry copies; never admission."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from quantedge.ledger_review import review, MAX_BYTES
from quantedge.experiment_registry import digest

MAX_LEDGERS=64

def fingerprint(path):
    path=Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size>MAX_BYTES:
        raise ValueError("bounded standalone ledger required")
    h=sha256()
    with path.open("rb") as stream:
        total=0
        for block in iter(lambda:stream.read(65536),b""):
            total+=len(block)
            if total>MAX_BYTES:
                raise ValueError("ledger exceeds size limit")
            h.update(block)
    return h.hexdigest()

def reconcile(paths):
    paths=list(paths)
    if not 1<=len(paths)<=MAX_LEDGERS:
        raise ValueError("bounded ledger list required")
    copies={}; campaigns={}
    for path in paths:
        before=fingerprint(path)
        result=review(path)
        if fingerprint(path)!=before:
            raise ValueError("source ledger changed during review")
        if before in copies:
            if copies[before]["review_sha256"]!=result["review_sha256"]:
                raise ValueError("inconsistent copy review")
            copies[before]["copies"]+=1
            continue
        copies[before]={"sha256":before,"copies":1,"review_sha256":result["review_sha256"],
                        "attempts":result["attempts"],"ok":result["ok"],
                        "failed":result["failed"],"unresolved":result["unresolved"],
                        "ceiling":result["ceiling"]}
        for c in result["campaigns"]:
            campaigns.setdefault(c["campaign_id"],[]).append({
                "ledger_sha256":before,"status":c["status"],"budget":c["budget"],
                "attempts":c["attempts"],"summary_sha256":c["summary_sha256"],
                "trials_sha256":c["trials_sha256"]})
    rows=[]
    for cid,observations in sorted(campaigns.items()):
        variants={digest({k:v for k,v in row.items() if k!="ledger_sha256"}) for row in observations}
        rows.append({"campaign_id":cid,"observations":sorted(observations,key=lambda r:r["ledger_sha256"]),
                     "classification":"SINGLE_LEDGER" if len(observations)==1 else
                     ("MATCHING_CAMPAIGN_RECORDS" if len(variants)==1 else "DIVERGENT_CAMPAIGN_RECORDS")})
    result={"classification":"OFFLINE_LEDGER_RECONCILIATION_ONLY",
            "submitted_copies":len(paths),"unique_ledger_bytes":len(copies),
            "ledger_records":sorted(copies.values(),key=lambda r:r["sha256"]),
            "campaigns":rows,"distinct_campaign_ids":len(rows),
            "ledger_attempt_occurrences":sum(r["attempts"] for r in copies.values()),
            "matching_campaign_ids":sum(r["classification"]=="MATCHING_CAMPAIGN_RECORDS" for r in rows),
            "divergent_campaign_ids":sum(r["classification"]=="DIVERGENT_CAMPAIGN_RECORDS" for r in rows),
            "historical_completeness":"INCOMPLETE","effective_independent_trials":None,
            "external_authenticity":"UNVERIFIED","new_attempts_authorized":0,
            "holdout_release_authorized":False,"promotion":"BLOCKED"}
    return dict(result,sha256=digest(result))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",required=True,type=Path)
    p.add_argument("ledgers",nargs="+",type=Path)
    a=p.parse_args()
    result=reconcile(a.ledgers)
    with a.output.open("x",encoding="utf-8") as stream:
        json.dump(result,stream,sort_keys=True,indent=2)
        stream.write("\n")
    print(json.dumps({k:v for k,v in result.items() if k not in ("campaigns","ledger_records")},sort_keys=True))

if __name__=="__main__":main()
