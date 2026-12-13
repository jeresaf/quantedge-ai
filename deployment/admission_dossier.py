"""Consolidate independently supplied review inputs without opening research."""
import argparse
import json
from pathlib import Path
from quantedge.research_program import catalog
from quantedge.workflow_inventory import load as load_inventory,summarize
from quantedge.experiment_registry import digest
from deployment.protocol_review import load as load_protocol,inspect
from deployment.original_ledger_review import compare_originals
from deployment.security_evidence_review import review as security_review

def build(evidence,*,owner_bundle=None,security=None):
    evidence=Path(evidence)
    history=summarize(load_inventory(evidence/"workflow-inventory-v1.json"),
                      catalog(evidence/"research-program-v1.json"))
    protocol=inspect(load_protocol(evidence/"prospective-protocol-draft-v1.json"))
    original=compare_originals(owner_bundle,evidence) if owner_bundle is not None else None
    runtime=security_review(*security) if security is not None else None
    gates=[
        {"gate":"11A","status":"OPEN","evidence_sha256":history["sha256"],
         "missing":["complete historical revision classification","local attempt inventory","independent reconciliation"]},
        {"gate":"11B","status":"OPEN","evidence_sha256":original["sha256"] if original else None,
         "missing":(["original owner bundle verification"] if original is None else [])+
                   ["independent durable storage witness","local ledger reconciliation","independent budget review"]},
        {"gate":"11C","status":"OPEN","evidence_sha256":protocol["sha256"],
         "missing":protocol["missing_references"]+["independent protocol authentication","verified causal execution design"]},
        {"gate":"11D","status":"OPEN","evidence_sha256":None,
         "missing":["independent custodian identity","protected storage and actual access history","authenticated sealed checkpoint"]},
        {"gate":"11E","status":"OPEN","evidence_sha256":runtime["sha256"] if runtime else None,
         "missing":(["bound runtime evidence"] if runtime is None else
                    (["unresolved runtime security findings"] if runtime["blocking_occurrences"] else []))+
                   ["independent security disposition and exact-image attestation","separate physical-host recovery","independent key custody"]},
        {"gate":"11F","status":"BLOCKED","evidence_sha256":None,
         "missing":["independent admission authority","approved fixed candidate and budget","all predecessor gates"]}
    ]
    result={"classification":"BLOCKED_ADMISSION_DOSSIER_ONLY","gates":gates,
            "history":{"logged_evaluation_executions":history["explicit_logged_evaluation_executions"],
                       "economic_executions":history["economic_execution_count"],
                       "original_verified_lower_bound":history["original_verified_economic_evaluations"],
                       "effective_independent_trials":None,"historical_completeness":"INCOMPLETE"},
            "protocol":protocol,"original_ledger_review":original,"security_review":runtime,
            "independent_authority_verified":False,"new_attempts_authorized":0,
            "holdout_release_authorized":False,"release_authorized":False,
            "production_admission":False,"promotion":"BLOCKED"}
    return dict(result,sha256=digest(result))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--evidence",type=Path,default=Path("evidence"))
    p.add_argument("--owner-bundle",type=Path)
    p.add_argument("--runtime",type=Path)
    p.add_argument("--tracker",type=Path)
    p.add_argument("--security-commit")
    p.add_argument("--output",required=True,type=Path)
    a=p.parse_args()
    parts=(a.runtime,a.tracker,a.security_commit)
    if any(v is not None for v in parts) and not all(v is not None for v in parts):
        p.error("runtime, tracker and security-commit must be supplied together")
    result=build(a.evidence,owner_bundle=a.owner_bundle,security=parts if all(v is not None for v in parts) else None)
    with a.output.open("x",encoding="utf-8") as f:
        json.dump(result,f,indent=2,sort_keys=True)
        f.write("\n")
    print(json.dumps({k:result[k] for k in ("classification","history","gates","sha256","promotion","new_attempts_authorized")},sort_keys=True))
if __name__=="__main__":main()
