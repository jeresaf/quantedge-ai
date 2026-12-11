"""Cross-runner structural snapshot rehearsal: fabricated public fixtures only."""
import argparse
from datetime import date
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from quantedge import archive_backup,research_backup
from quantedge.bulk_data import collect
from quantedge.research_queue import Queue
from quantedge.research_service import load_policy
from quantedge.research_scheduler import run
from quantedge.scheduler_evidence import reconcile,payload
from quantedge.experiment_registry import digest
from deployment.signed_smoke import prepare
from test_market_data import fixture

DAY=date(2024,12,31)
END=date(2025,1,1)

def export(root):
    root.mkdir(mode=0o700)
    with TemporaryDirectory() as temp:
        source=Path(temp)
        state=source/"state"
        state.mkdir(mode=0o700)
        prepare(state,root/"policy.json")
        q=Queue(state,load_policy(root/"policy.json"))
        if run(q,cycles=1)["outcomes"]!={"COMPLETE":1}:
            raise ValueError("synthetic fixture failed")
        research=research_backup.backup(q,root/"research")
        data=source/"archive"
        for symbol in ("BTCUSDT","ETHUSDT"):
            report=collect(symbol,"1h",DAY,END,data,fetch=fixture,sleep=lambda _:None)
            if not report["complete"]:
                raise ValueError("archive fixture failed")
        archive=archive_backup.backup(data,root/"archive")
    result={"classification":"DISPOSABLE_STRUCTURAL_TRANSFER_ONLY",
            "research_manifest_sha256":research,"archive_manifest_sha256":archive,
            "production_admission":False,"real_orders":0}
    (root/"export.json").write_text(json.dumps(result,sort_keys=True)+"\n")
    print(json.dumps(result,sort_keys=True))

def recover(root,destination,research,archive):
    result=json.loads((root/"export.json").read_text())
    if result!={"classification":"DISPOSABLE_STRUCTURAL_TRANSFER_ONLY",
                "research_manifest_sha256":research,"archive_manifest_sha256":archive,
                "production_admission":False,"real_orders":0}:
        raise ValueError("transfer commitments mismatch")
    destination.mkdir(mode=0o700)
    policy=load_policy(root/"policy.json")
    rs=research_backup.restore(root/"research",destination/"research",policy,expected_sha256=research)
    ar=archive_backup.restore(root/"archive",destination/"archive",expected_sha256=archive)
    q=Queue(destination/"research",policy)
    state=reconcile(q)
    if len(state["jobs"])!=1 or state["jobs"][0]["status"]!="COMPLETE" or state["reserved"]!=7 or state["started"]!=7:
        raise ValueError("restored research budget mismatch")
    jid=state["jobs"][0]["job_id"]
    if rs["completed"]!={jid:digest(payload(q,jid))} or ar["pins"]!=4 or ar["datasets"]!=4:
        raise ValueError("restored evidence mismatch")
    for action in (lambda:run(q),lambda:collect("BTCUSDT","1h",DAY,END,destination/"archive",fetch=fixture)):
        try:action()
        except PermissionError:pass
        else:raise ValueError("restored snapshot was executable")
    if reconcile(q)!=state:
        raise ValueError("restored state changed")
    print(json.dumps({"classification":"DISPOSABLE_STRUCTURAL_TRANSFER_ONLY",
                      "status":"PASS","research":rs,"archive":ar,"offline_execution":"BLOCKED",
                      "production_admission":False,"real_orders":0},sort_keys=True))

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    e=sub.add_parser("export")
    e.add_argument("root",type=Path)
    r=sub.add_parser("recover")
    r.add_argument("root",type=Path)
    r.add_argument("destination",type=Path)
    r.add_argument("--research",required=True)
    r.add_argument("--archive",required=True)
    a=p.parse_args()
    if a.action=="export":export(a.root)
    else:recover(a.root,a.destination,a.research,a.archive)
