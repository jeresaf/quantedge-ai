"""R9: verify two independently pinned signatures over disposable recovery evidence.
Signatures bind claims, not physical hardware, identity vetting or actual key custody.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from .r7_advisory_scope_review import REVISION, require

CLASSIFICATION = "DISPOSABLE_ENCRYPTED_HOST_TRANSFER_ONLY"
PLAN_CLASS = "INDEPENDENT_RECOVERY_WITNESS_PLAN_ONLY"
STATEMENT_CLASS = "RECOVERY_OPERATOR_STATEMENT_ONLY"
ROLES = ("source", "destination")
FILES = ("research.age", "archive.age", "policy.json")
TOOLS = ("age", "age-keygen")
CLAIMS = {
    "source": ["DISPOSABLE_FIXTURES_ONLY", "ENCRYPTED_BUNDLE_EXPORTED",
               "DESTINATION_DECRYPTION_KEY_NOT_HELD", "SOURCE_AND_DESTINATION_PHYSICALLY_DISTINCT"],
    "destination": ["DISPOSABLE_FIXTURES_ONLY", "DESTINATION_KEY_CUSTODY_ONLY",
                    "SOURCE_HOST_UNAVAILABLE_DURING_RESTORE", "RESTORED_EXECUTION_BLOCKED",
                    "SOURCE_AND_DESTINATION_PHYSICALLY_DISTINCT"],
}
ED25519_PREFIX = bytes.fromhex("302a300506032b6570032100")

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def hex64(value):
    return isinstance(value,str) and bool(re.fullmatch("[0-9a-f]{64}",value))

def label(value):
    return isinstance(value,str) and bool(re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,63}",value))

def read(path, limit=65536):
    p = Path(path)
    require(not p.is_symlink() and p.is_file(), "regular evidence file required")
    with p.open("rb") as stream:
        raw = stream.read(limit+1)
    require(len(raw)<=limit, "evidence exceeds bound")
    return raw

def parse(raw):
    def unique(pairs):
        out={}
        for k,v in pairs:
            require(k not in out,"duplicate JSON key")
            out[k]=v
        return out
    return json.loads(raw,object_pairs_hook=unique,
                      parse_constant=lambda x: (_ for _ in ()).throw(ValueError("invalid JSON constant")))

def digest_map(row,names):
    return type(row) is dict and set(row)==set(names) and all(hex64(v) for v in row.values())

def validate_plan(raw,expected):
    require(hex64(expected) and sha(raw)==expected,"independent plan digest mismatch")
    p=parse(raw)
    require(set(p)=={"classification","schema","source_commit","challenge","age_recipient","roles"}
            and p["classification"]==PLAN_CLASS and type(p["schema"]) is int and p["schema"]==1
            and p["source_commit"]==REVISION and hex64(p["challenge"])
            and p["challenge"]!="0"*64,"invalid recovery plan")
    require(isinstance(p["age_recipient"],str) and bool(re.fullmatch(
        r"age1[023456789acdefghjklmnpqrstuvwxyz]{58}",p["age_recipient"])),"invalid age recipient")
    require(type(p["roles"]) is dict and set(p["roles"])==set(ROLES),"role inventory mismatch")
    for role in ROLES:
        r=p["roles"][role]
        require(set(r)=={"operator_id","host_id","signing_key_sha256","tool_sha256"}
                and label(r["operator_id"]) and label(r["host_id"])
                and hex64(r["signing_key_sha256"]) and digest_map(r["tool_sha256"],TOOLS),
                "invalid role binding")
    for key in ("operator_id","host_id","signing_key_sha256"):
        require(p["roles"]["source"][key]!=p["roles"]["destination"][key],"role separation mismatch: "+key)
    return p

def validate_reports(receipt_raw,recovery_raw,plan):
    receipt=parse(receipt_raw)
    recovery=parse(recovery_raw) if recovery_raw is not None else None
    require(receipt["classification"]==CLASSIFICATION and type(receipt["schema"]) is int
            and receipt["schema"]==1 and receipt["source_commit"]==REVISION
            and receipt["production_admission"] is False and type(receipt["real_orders"]) is int
            and receipt["real_orders"]==0 and digest_map(receipt["files"],FILES)
            and receipt["export_tool_sha256"]==plan["roles"]["source"]["tool_sha256"],
            "receipt scope or tool binding mismatch")
    commits=receipt["commitments"]
    require(set(commits)=={"research","archive"} and all(
        set(c)=={"manifest_sha256","summary"} and hex64(c["manifest_sha256"]) for c in commits.values()),
        "snapshot commitment mismatch")
    summaries={k:v["summary"] for k,v in commits.items()}
    r,a=summaries["research"],summaries["archive"]
    require(r["reserved"]==r["started"]==7 and len(r["completed"])==1
            and hex64(r["state_sha256"]) and all(hex64(v) for v in r["completed"].values())
            and a["pins"]==a["datasets"]==4 and hex64(a["catalog_sha256"]),
            "disposable fixture summary mismatch")
    if recovery is not None:
        require(recovery["classification"]==CLASSIFICATION and recovery["status"]=="PASS"
                and recovery["source_commit"]==REVISION and recovery["receipt_sha256"]==sha(receipt_raw)
                and recovery["summaries"]==summaries and recovery["offline_execution"]=="BLOCKED"
                and recovery["physical_independence"]=="UNVERIFIED"
                and recovery["production_admission"] is False and recovery["release_authorized"] is False
                and type(recovery["real_orders"]) is int and recovery["real_orders"]==0
                and recovery["recover_tool_sha256"]==plan["roles"]["destination"]["tool_sha256"],
                "recovery report scope or commitment mismatch")
    return receipt,recovery

def statement(plan_raw,expected,receipt_raw,role,recovery_raw=None):
    p=validate_plan(plan_raw,expected)
    require(role in ROLES and (role=="destination")==(recovery_raw is not None),"wrong statement role")
    validate_reports(receipt_raw,recovery_raw,p)
    r=p["roles"][role]
    return {"classification":STATEMENT_CLASS,"schema":1,"source_commit":REVISION,
            "role":role,"operator_id":r["operator_id"],"host_id":r["host_id"],
            "plan_sha256":expected,"challenge":p["challenge"],"receipt_sha256":sha(receipt_raw),
            "recovery_sha256":sha(recovery_raw) if recovery_raw is not None else None,
            "claims":CLAIMS[role],"release_authorized":False}

def public_der(pem):
    with TemporaryDirectory() as tmp:
        p=Path(tmp)/"public.pem"
        p.write_bytes(pem)
        der=subprocess.check_output(["openssl","pkey","-pubin","-in",str(p),"-outform","DER"],
                                    timeout=10,stderr=subprocess.PIPE)
    require(len(der)==44 and der.startswith(ED25519_PREFIX),"Ed25519 public key required")
    return der

def verify_signature(pem,message,sig,expected_key):
    require(sha(public_der(pem))==expected_key and len(sig)==64,"signing key or signature mismatch")
    with TemporaryDirectory() as tmp:
        p=Path(tmp)
        for name,raw in (("key.pem",pem),("message",message),("signature",sig)):
            (p/name).write_bytes(raw)
        r=subprocess.run(["openssl","pkeyutl","-verify","-pubin","-inkey",str(p/"key.pem"),
            "-rawin","-in",str(p/"message"),"-sigfile",str(p/"signature")],
            capture_output=True,timeout=10)
        require(r.returncode==0,"operator signature invalid")

def verify_bundle(root,expected_plan):
    root=Path(root).resolve(strict=True)
    require(root.is_dir(),"evidence directory required")
    plan_raw=read(root/"plan.json")
    plan=validate_plan(plan_raw,expected_plan)
    receipt_raw=read(root/"receipt.json")
    recovery_raw=read(root/"recovery.json")
    receipt,_=validate_reports(receipt_raw,recovery_raw,plan)
    evidence={"plan.json":sha(plan_raw),"receipt.json":sha(receipt_raw),
              "recovery.json":sha(recovery_raw)}
    for name in FILES:
        p=root/name
        require(not p.is_symlink() and p.is_file(),"missing encrypted transfer file")
        with p.open("rb") as stream:
            require(os.fstat(stream.fileno()).st_size<=600*1024*1024,"transfer file exceeds bound")
            h=hashlib.file_digest(stream,"sha256").hexdigest()
        require(h==receipt["files"][name],"encrypted transfer digest mismatch")
        evidence[name]=h
    for role in ROLES:
        names=[role+".json",role+".pub.pem",role+".sig"]
        raw,pem,sig=(read(root/n) for n in names)
        expected=statement(plan_raw,expected_plan,receipt_raw,role,
                           recovery_raw if role=="destination" else None)
        require(parse(raw)==expected,"operator statement binding mismatch")
        verify_signature(pem,raw,sig,plan["roles"][role]["signing_key_sha256"])
        evidence.update({n:sha(v) for n,v in zip(names,(raw,pem,sig))})
    return {"classification":"SIGNED_RECOVERY_CLAIMS_RECONCILIATION_ONLY","source_commit":REVISION,
            "status":"SIGNATURES_AND_RECOVERY_REPORTS_RECONCILED",
            "plan_sha256":expected_plan,"challenge":plan["challenge"],
            "receipt_sha256":sha(receipt_raw),"verified_role_signatures":2,
            "physical_independence":"UNVERIFIED","operator_identity_vetting":"UNVERIFIED",
            "key_custody":"UNVERIFIED","independent_approval":"REQUIRED",
            "actual_api_spend":0,"model_calls":0,"real_orders":0,"research_admission":False,
            "production_admission":False,"release_authorized":False,
            "security_gate":"BLOCKED","promotion":"BLOCKED","evidence_sha256":evidence}

def record_once(ledger,result):
    """Exclusive challenge marker in one trusted local ledger; not global replay protection."""
    ledger=Path(ledger)
    require(ledger.is_dir() and not ledger.is_symlink(),"existing trusted ledger required")
    challenge=result["challenge"]
    require(hex64(challenge),"invalid challenge")
    # Exclusive creation, no replacement. A crash after creation burns the challenge.
    fd=os.open(ledger/(challenge+".json"),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"w") as stream:
        json.dump(result,stream,sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    s=sub.add_parser("statement")
    s.add_argument("directory",type=Path)
    s.add_argument("--role",choices=ROLES,required=True)
    s.add_argument("--plan-sha256",required=True)
    v=sub.add_parser("verify")
    v.add_argument("directory",type=Path)
    v.add_argument("--plan-sha256",required=True)
    v.add_argument("--ledger",type=Path,required=True)
    a=p.parse_args()
    if a.action=="statement":
        result=statement(read(a.directory/"plan.json"),a.plan_sha256,
            read(a.directory/"receipt.json"),a.role,
            read(a.directory/"recovery.json") if a.role=="destination" else None)
    else:
        result=record_once(a.ledger,verify_bundle(a.directory,a.plan_sha256))
    print(json.dumps(result,sort_keys=True,indent=2))

if __name__=="__main__":
    main()
