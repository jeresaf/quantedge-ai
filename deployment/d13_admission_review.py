"""D9 evidence reconciliation only. No admission or execution capability."""
import argparse
from datetime import timedelta
import json
from pathlib import Path
from quantedge.experiment_registry import canonical
from quantedge.signed_budget import hex_value,timestamp,current,clock,verify_signature
from .r9_recovery_witness import read,parse,sha,record_once
from .r7_advisory_scope_review import require
from .r10_consolidated_review import BLOCKERS

DOMAIN=b"QUANTEDGE-D9-REVIEW-ONLY-V1\x00"
GATES=dict(zip(BLOCKERS,("security","security","security","recovery","custody",
                        "protocol","security","budget","admission")))
ROLES=tuple(sorted(set(GATES.values())))
DISPOSITIONS=("SUPPORTED_CLAIM","BLOCKED")
LIMIT=256*1024

def fields(row,keys):
    require(type(row) is dict and set(row)==set(keys),"unexpected review inventory")

def validate_plan(raw,expected,at):
    clock(at)
    require(hex_value(expected,64) and sha(raw)==expected,"independent plan pin mismatch")
    p=parse(raw)
    fields(p,("schema","classification","challenge","candidate_commit","runtime_manifest_sha256",
              "protocol_sha256","not_before","expires","reviewer_keys","evidence_sha256"))
    require(type(p["schema"]) is int and p["schema"]==1
            and p["classification"]=="INDEPENDENT_REVIEW_PLAN_ONLY"
            and hex_value(p["challenge"],64) and p["challenge"]!="0"*64
            and hex_value(p["candidate_commit"],40)
            and all(hex_value(p[k],64) and p[k]!="0"*64 for k in
                    ("runtime_manifest_sha256","protocol_sha256")),"invalid review scope")
    first,last=timestamp(p["not_before"]),timestamp(p["expires"])
    require(timedelta(0)<last-first<=timedelta(days=7) and first<=at<last,"review plan inactive")
    fields(p["reviewer_keys"],ROLES)
    keys=list(p["reviewer_keys"].values())
    require(all(hex_value(k,64) and k!="0"*64 for k in keys)
            and len(set(keys))==len(keys),"distinct reviewer keys required")
    fields(p["evidence_sha256"],GATES)
    require(all(hex_value(h,64) and h!="0"*64 for h in p["evidence_sha256"].values())
            and len(set(p["evidence_sha256"].values()))==len(GATES),"distinct gate evidence commitments required")
    return p

def statement(p,pin,gate,disposition):
    require(gate in GATES and disposition in DISPOSITIONS,"invalid gate or disposition")
    return {"schema":1,"classification":"SIGNED_GATE_REVIEW_CLAIM_ONLY",
            "plan_sha256":pin,"challenge":p["challenge"],"candidate_commit":p["candidate_commit"],
            "runtime_manifest_sha256":p["runtime_manifest_sha256"],"protocol_sha256":p["protocol_sha256"],
            "gate":gate,"role":GATES[gate],"evidence_sha256":p["evidence_sha256"][gate],
            "disposition":disposition,"release_authorized":False}

def message(row):
    return DOMAIN+canonical(row).encode("utf-8")

def verify(root,pin,at):
    root=Path(root)
    require(root.is_dir() and not root.is_symlink(),"regular review directory required")
    expected={"plan.json","claims.json"}|{g+".json" for g in GATES}
    require({p.name for p in root.iterdir()}==expected,"unexpected review file inventory")
    p=validate_plan(read(root/"plan.json"),pin,at)
    claims=parse(read(root/"claims.json"))
    fields(claims,GATES)
    dispositions={}
    for gate in GATES:
        row=claims[gate]
        fields(row,("statement","signature"))
        s=row["statement"]
        require(type(s) is dict and s.get("disposition") in DISPOSITIONS,"invalid signed claim")
        # Compare canonical encodings to distinguish boolean/int substitutions.
        require(canonical(s)==canonical(statement(p,pin,gate,s["disposition"])),
                "gate, evidence or candidate scope mismatch")
        raw=read(root/(gate+".json"),LIMIT)
        require(sha(raw)==p["evidence_sha256"][gate],"gate evidence digest mismatch")
        # Only signed metadata reports are accepted. No market data or ledger extraction.
        evidence=parse(raw)
        fields(evidence,("classification","gate","candidate_commit","review_summary","release_authorized"))
        require(evidence["classification"]=="REVIEW_METADATA_ONLY" and evidence["gate"]==gate
                and evidence["candidate_commit"]==p["candidate_commit"]
                and type(evidence["review_summary"]) is str
                and 1<=len(evidence["review_summary"])<=4096
                and evidence["release_authorized"] is False,"gate metadata scope mismatch")
        verify_signature(p["reviewer_keys"][GATES[gate]],row["signature"],message(s))
        dispositions[gate]=s["disposition"]
    return {"classification":"SIGNED_INDEPENDENT_REVIEW_CLAIMS_RECONCILIATION_ONLY",
            "status":"SIGNED_CLAIMS_VERIFIED_ADMISSION_BLOCKED","plan_sha256":pin,
            "challenge":p["challenge"],"candidate_commit":p["candidate_commit"],
            "runtime_manifest_sha256":p["runtime_manifest_sha256"],"protocol_sha256":p["protocol_sha256"],
            "verified_signatures":len(dispositions),"distinct_reviewer_keys":len(ROLES),
            "gate_claims":dispositions,"blocked_claims":[g for g in GATES if dispositions[g]=="BLOCKED"],
            "actual_gate_closure":"NOT_ESTABLISHED","independent_role_identity":"UNVERIFIED",
            "evidence_truth_and_completeness":"UNVERIFIED","trusted_clock_and_global_replay":"UNVERIFIED",
            "outstanding_blockers":list(BLOCKERS),"provider_connected":False,"credential_loaded":False,
            "actual_api_spend":0,"model_calls":0,"economic_evaluations":0,"real_orders":0,
            "new_attempts_authorized":0,"holdout_release_authorized":False,
            "research_admission":False,"production_admission":False,"release_authorized":False,
            "security_gate":"BLOCKED","promotion":"BLOCKED"}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory",type=Path)
    p.add_argument("--plan-sha256",required=True)
    p.add_argument("--ledger",type=Path,required=True)
    a=p.parse_args()
    # A local exclusive challenge record prevents replay only within this
    # trusted ledger. Nothing produced by this command is an execution grant.
    result=record_once(a.ledger,verify(a.directory,a.plan_sha256,current()))
    print(json.dumps(result,sort_keys=True,indent=2))

if __name__=="__main__":
    main()
