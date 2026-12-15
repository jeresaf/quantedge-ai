"""D4 operator preparation and pre-restore verification; never attests physical separation."""
import argparse
import hashlib
import json
from pathlib import Path
import secrets
import shutil
from . import r9_recovery_witness as witness
from .r7_advisory_scope_review import require, REVISION

def tool_hashes():
    result={}
    for name in witness.TOOLS:
        location=shutil.which(name)
        require(location is not None,"required tool missing: "+name)
        with Path(location).resolve(strict=True).open("rb") as stream:
            result[name]=hashlib.file_digest(stream,"sha256").hexdigest()
    return result

def registration(role,operator,host,pem):
    require(role in witness.ROLES and witness.label(operator) and witness.label(host),"invalid registration labels")
    return {"role":role,"operator_id":operator,"host_id":host,
            "signing_key_sha256":witness.sha(witness.public_der(pem)),"tool_sha256":tool_hashes()}

def make_plan(source,destination,source_pem,destination_pem,recipient,challenge):
    roles={}
    for role,row,pem in (("source",source,source_pem),("destination",destination,destination_pem)):
        require(set(row)=={"role","operator_id","host_id","signing_key_sha256","tool_sha256"}
                and row["role"]==role,"registration role mismatch")
        require(row["signing_key_sha256"]==witness.sha(witness.public_der(pem)),"registration key mismatch")
        roles[role]={k:v for k,v in row.items() if k!="role"}
    plan={"classification":witness.PLAN_CLASS,"schema":1,"source_commit":REVISION,
          "challenge":challenge,"age_recipient":recipient,"roles":roles}
    raw=(json.dumps(plan,sort_keys=True,indent=2)+"\n").encode()
    witness.validate_plan(raw,witness.sha(raw))
    return raw

def check_source(witness_root,bundle_root,plan_sha,receipt_sha):
    root=Path(witness_root)
    bundle=Path(bundle_root)
    require(bundle.is_dir() and not bundle.is_symlink()
            and {p.name for p in bundle.iterdir()}==set(witness.FILES)|{"receipt.json"},
            "unexpected encrypted bundle inventory")
    plan_raw=witness.read(root/"plan.json")
    plan=witness.validate_plan(plan_raw,plan_sha)
    receipt_raw=witness.read(bundle/"receipt.json")
    require(witness.hex64(receipt_sha) and witness.sha(receipt_raw)==receipt_sha
            and witness.read(root/"receipt.json")==receipt_raw,"receipt pin mismatch")
    receipt,_=witness.validate_reports(receipt_raw,None,plan)
    raw=witness.read(root/"source.json")
    require(witness.parse(raw)==witness.statement(plan_raw,plan_sha,receipt_raw,"source"),
            "source statement mismatch")
    witness.verify_signature(witness.read(root/"source.pub.pem"),raw,witness.read(root/"source.sig"),
                             plan["roles"]["source"]["signing_key_sha256"])
    for name in witness.FILES:
        p=bundle/name
        require(p.is_file() and not p.is_symlink() and p.stat().st_size<=600*1024*1024,
                "unsafe encrypted transfer file")
        with p.open("rb") as stream:
            require(hashlib.file_digest(stream,"sha256").hexdigest()==receipt["files"][name],
                    "encrypted transfer digest mismatch: "+name)
    require(tool_hashes()==plan["roles"]["destination"]["tool_sha256"],"destination tool hash mismatch")
    return {"classification":"PRE_RESTORE_SOURCE_SIGNATURE_AND_BUNDLE_CHECK_ONLY",
            "source_commit":REVISION,"plan_sha256":plan_sha,"receipt_sha256":receipt_sha,
            "challenge":plan["challenge"],"source_signature_verified":True,
            "physical_independence":"UNVERIFIED","key_custody":"UNVERIFIED",
            "release_authorized":False,"production_admission":False,"research_admission":False,
            "security_gate":"BLOCKED","promotion":"BLOCKED","real_orders":0}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    s=sub.add_parser("register")
    s.add_argument("--role",choices=witness.ROLES,required=True)
    s.add_argument("--operator",required=True); s.add_argument("--host",required=True)
    s.add_argument("--public-key",type=Path,required=True)
    s.add_argument("--output",type=Path,required=True)
    q=sub.add_parser("plan")
    for n in ("source","destination","source-key","destination-key","output"):
        q.add_argument("--"+n,type=Path,required=True)
    q.add_argument("--recipient",required=True)
    v=sub.add_parser("check-source")
    v.add_argument("--witness",type=Path,required=True); v.add_argument("--bundle",type=Path,required=True)
    v.add_argument("--plan-sha256",required=True); v.add_argument("--receipt-sha256",required=True)
    a=p.parse_args()
    if a.action=="register":
        row=registration(a.role,a.operator,a.host,witness.read(a.public_key))
        with a.output.open("x") as f: json.dump(row,f,sort_keys=True,indent=2);f.write("\n")
    elif a.action=="plan":
        raw=make_plan(witness.parse(witness.read(a.source)),witness.parse(witness.read(a.destination)),
                      witness.read(a.source_key),witness.read(a.destination_key),a.recipient,secrets.token_hex(32))
        with a.output.open("xb") as f: f.write(raw)
        print(witness.sha(raw))
    else:
        print(json.dumps(check_source(a.witness,a.bundle,a.plan_sha256,a.receipt_sha256),sort_keys=True))

if __name__=="__main__":
    main()
