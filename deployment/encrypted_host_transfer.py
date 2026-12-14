"""Operator-run disposable encrypted transfer; no physical-host attestation."""
import argparse
from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic
from deployment.portable_recovery import export as structural_export, DAY, END
from quantedge.encrypted_backup import encrypt,restore,MAX_PACKAGE
from quantedge.research_backup import MANIFEST
from quantedge.research_queue import Queue
from quantedge.research_service import load_policy
from quantedge.scheduler_evidence import reconcile,payload
from quantedge.experiment_registry import digest
from quantedge.research_scheduler import run
from quantedge.bulk_data import collect
from test_market_data import fixture

CLASSIFICATION="DISPOSABLE_ENCRYPTED_HOST_TRANSFER_ONLY"
FILES=("research.age","archive.age","policy.json")

def fingerprint(path,limit=MAX_PACKAGE):
    if path.is_symlink() or not path.is_file() or path.stat().st_size>limit:
        raise ValueError("unsafe transfer file")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream,"sha256").hexdigest()

def fresh(path):
    path=Path(path)
    if path.exists() or path.is_symlink():
        raise FileExistsError("fresh destination required")
    if not path.parent.is_dir():
        raise ValueError("existing destination parent required")
    return path.resolve()

def revision():
    return subprocess.check_output(["git","rev-parse","HEAD"],text=True).strip()

def tools():
    return {n:fingerprint(Path(shutil.which(n) or "/nonexistent"))
            for n in ("age","age-keygen")}

def publish(stage,destination):
    if destination.exists() or destination.is_symlink():
        raise FileExistsError("destination appeared")
    os.rename(stage,destination)

def export_bundle(destination,recipient,commit):
    dest=fresh(destination)
    if not re.fullmatch("[0-9a-f]{40}",commit):
        raise ValueError("exact source commit required")
    with TemporaryDirectory(dir=dest.parent,prefix=".host-export-") as tmp:
        p=Path(tmp)
        with redirect_stdout(io.StringIO()):
            structural_export(p/"plain")
        src=p/"plain"
        transfer=json.loads((src/"export.json").read_text())
        stage=p/"bundle"
        stage.mkdir(mode=0o700)
        commitments={}
        for kind in ("research","archive"):
            expected=transfer[kind+"_manifest_sha256"]
            commitments[kind]={"manifest_sha256":expected,
                               "summary":json.loads((src/kind/MANIFEST).read_text())["summary"]}
            encrypt(src/kind,stage/(kind+".age"),recipient=recipient,expected_sha256=expected)
        shutil.copyfile(src/"policy.json",stage/"policy.json")
        (stage/"policy.json").chmod(0o600)
        receipt={"classification":CLASSIFICATION,"schema":1,"source_commit":commit,
                 "commitments":commitments,"files":{n:fingerprint(stage/n) for n in FILES},
                 "export_tool_sha256":tools(),"production_admission":False,"real_orders":0}
        (stage/"receipt.json").write_text(json.dumps(receipt,sort_keys=True)+"\n")
        (stage/"receipt.json").chmod(0o600)
        receipt_sha=fingerprint(stage/"receipt.json")
        publish(stage,dest)
    return {"classification":CLASSIFICATION,"receipt_sha256":receipt_sha,
            "source_commit":commit,"physical_independence":"UNVERIFIED","release_authorized":False}

def recover_bundle(bundle,destination,identity,expected_receipt,commit):
    start=monotonic()
    bundle=Path(bundle)
    if bundle.is_symlink() or not bundle.is_dir() or {p.name for p in bundle.iterdir()}!=set(FILES)|{"receipt.json"}:
        raise ValueError("invalid encrypted bundle inventory")
    dest=fresh(destination)
    if bundle.resolve() in dest.parents or dest in bundle.resolve().parents:
        raise ValueError("separate recovery destination required")
    if not re.fullmatch("[0-9a-f]{64}",expected_receipt) or fingerprint(bundle/"receipt.json",65536)!=expected_receipt:
        raise ValueError("independent receipt digest mismatch")
    receipt=json.loads((bundle/"receipt.json").read_text())
    if (receipt["classification"]!=CLASSIFICATION or receipt["schema"]!=1
            or receipt["source_commit"]!=commit or receipt["production_admission"] is not False
            or receipt["real_orders"]!=0 or receipt["files"]!={n:fingerprint(bundle/n) for n in FILES}):
        raise ValueError("transfer commitments mismatch")
    policy=load_policy(bundle/"policy.json")
    with TemporaryDirectory(dir=dest.parent,prefix=".host-recover-") as tmp:
        stage=Path(tmp)/"restored"
        stage.mkdir(mode=0o700)
        summaries={}
        for kind in ("research","archive"):
            expected=receipt["commitments"][kind]
            options={"policy":policy} if kind=="research" else {}
            summaries[kind]=restore(bundle/(kind+".age"),stage/kind,identity=identity,
                                    expected_sha256=expected["manifest_sha256"],**options)
            if summaries[kind]!=expected["summary"]:
                raise ValueError("restored summary mismatch")
        q=Queue(stage/"research",policy)
        state=reconcile(q)
        if len(state["jobs"])!=1 or state["jobs"][0]["status"]!="COMPLETE" or state["reserved"]!=7 or state["started"]!=7:
            raise ValueError("unexpected restored research state")
        jid=state["jobs"][0]["job_id"]
        if summaries["research"]["completed"]!={jid:digest(payload(q,jid))} or summaries["archive"]["pins"]!=4 or summaries["archive"]["datasets"]!=4:
            raise ValueError("restored evidence mismatch")
        for action in (lambda:run(q),lambda:collect("BTCUSDT","1h",DAY,END,stage/"archive",fetch=fixture)):
            try:
                action()
            except PermissionError:
                pass
            else:
                raise ValueError("offline execution permitted")
        if reconcile(q)!=state:
            raise ValueError("blocked execution changed ledger")
        if receipt["files"]!={n:fingerprint(bundle/n) for n in FILES} or fingerprint(bundle/"receipt.json",65536)!=expected_receipt:
            raise ValueError("bundle changed during recovery")
        result={"classification":CLASSIFICATION,"status":"PASS","receipt_sha256":expected_receipt,
                "source_commit":commit,"summaries":summaries,"offline_execution":"BLOCKED",
                "recover_tool_sha256":tools(),"elapsed_seconds":round(monotonic()-start,3),
                "physical_independence":"UNVERIFIED","production_admission":False,
                "real_orders":0,"release_authorized":False}
        (stage/"recovery.json").write_text(json.dumps(result,sort_keys=True)+"\n")
        (stage/"recovery.json").chmod(0o600)
        publish(stage,dest)
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    e=sub.add_parser("export"); e.add_argument("destination",type=Path); e.add_argument("--recipient",required=True)
    r=sub.add_parser("recover"); r.add_argument("bundle",type=Path); r.add_argument("destination",type=Path)
    r.add_argument("--identity",type=Path,required=True); r.add_argument("--receipt-sha256",required=True)
    a=p.parse_args()
    if subprocess.check_output(["git","status","--porcelain"],text=True).strip():
        raise ValueError("clean reviewed checkout required")
    commit=revision()
    result=(export_bundle(a.destination,a.recipient,commit) if a.action=="export" else
            recover_bundle(a.bundle,a.destination,a.identity,a.receipt_sha256,commit))
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    main()
