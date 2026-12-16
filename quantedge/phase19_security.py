"""Phase 19C candidate security and admission handoff, never release authority."""
import argparse
import hashlib
import json
from pathlib import Path
import re
from . import phase19_inventory as inventory,phase19_integration as integration
from . import phase18_report as deployment,operational_audit as audit
from . import prospective_acceptance as prospective
from .experiment_registry import canonical,digest
from .point_in_time_fixture import AUTHORITY
from deployment.d13_admission_review import GATES
from deployment.d13_research_handoff import REFERENCES
from deployment.protocol_review import inspect,load

CLASS="PHASE19_SECURITY_ADMISSION_HANDOFF_ONLY"
MAX_REPORT=4*1024*1024
ACTIONS=(
    "Independent disposition of every inherited and current runtime finding; exact candidate image scope.",
    "Authenticate source, build inputs, native binaries and final image provenance.",
    "Independent scanner coverage and applicability review of exact candidate runtime.",
    "Separate physical hosts/operators, witnessed restore, independent key custody and recovery objectives.",
    "Complete original attempt inventory and independent holdout custody; no reserved data release.",
    "Approve missing protocol references, resolve estimand conflict and approve statistical design.",
    "Approve production identities, credential custody, revocation, secure transport and network boundary.",
    "Approve actual provider/model/pricing and independently reconciled global billing limits.",
    "Independent signed release decision covering exact candidate; no automatic admission.",
)
def require(ok,message):
    if not ok:raise ValueError(message)

def authority(row):
    require(all(type(row.get(k)) is type(v) and row[k]==v for k,v in AUTHORITY.items()),
            "authority boundary mismatch")

def read(path,pin):
    path=Path(path)
    require(path.is_file() and not path.is_symlink() and path.stat().st_size<=MAX_REPORT,
            "bounded regular evidence required")
    with path.open("rb") as f:raw=f.read(MAX_REPORT+1)
    require(0<len(raw)<=MAX_REPORT and type(pin) is str and hashlib.sha256(raw).hexdigest()==pin,
            "evidence file pin mismatch")
    row=json.loads(raw)
    require(type(row) is dict and raw==(canonical(row)+"\n").encode(),"noncanonical evidence")
    require(row.get("sha256")==digest({k:v for k,v in row.items() if k!="sha256"}),"evidence digest mismatch")
    authority(row)
    return row

def gates():
    require(tuple(GATES)==inventory.BLOCKERS and len(ACTIONS)==len(GATES)==9,"gate inventory mismatch")
    return [{"gate":name,"review_role":GATES[name],"status":"BLOCKED",
             "required_evidence":action,"closure_established":False}
            for name,action in zip(GATES,ACTIONS,strict=True)]

def verify_integration(row):
    authority(row)
    require(row["classification"]==integration.CLASS and row["status"]=="PASS_OFFLINE_CROSS_COMPONENT_FIXTURES_ONLY"
            and row["actual_capital_allocated"] is False
            and row["research_to_portfolio_causal_execution"]=="NOT_IMPLEMENTED"
            and row["provider_to_portfolio_capital_link"]=="NOT_IMPLEMENTED","integration scope mismatch")
    require(row["guards"]=={k:True for k in ("research","holdout","external_adapter","wrong_paper_pin",
             "wrong_research_pin","wrong_audit_identity")} and all(x is True for x in row["guards"].values()),
            "guard inventory mismatch")
    config=row["audit_config"]
    require(config==audit.identity(row["paper_pin"],row["research_pin"],config["client_pin"]),"audit identity mismatch")
    a=deployment.audit_chain(row["audit"],config)
    require([(e["role"],e["route"],e["status"]) for e in a["events"]]==list(integration.CASES)
            and all(e["method"]=="GET" for e in a["events"]),"audit agenda mismatch")
    require([(r["role"],r["route"],r["status"]) for r in row["http_checks"]]==list(integration.CASES)
            and all(re.fullmatch("[0-9a-f]{64}",r["body_sha256"]) for r in row["http_checks"]),
            "HTTP evidence mismatch")
    require(row["monetary_cases"]==13 and row["simulated_fills"]==4
            and row["simulated_lifecycle_transitions"]==6 and row["verified_recoveries"]==4,
            "integration coverage mismatch")
    return a["head"]

def review(root,commit,inventory_file,inventory_pin,integration_file,integration_pin):
    i=read(inventory_file,inventory_pin);r=read(integration_file,integration_pin)
    require(canonical(i)==canonical(inventory.inventory(root,commit)),"candidate inventory mismatch")
    head=verify_integration(r)
    draft=inspect(load(prospective.PROTOCOL))
    require(draft["references_authenticated"] is False and draft["historical_completeness"]=="INCOMPLETE"
            and draft["effective_independent_trials"] is None and draft["new_attempts_authorized"]==0
            and draft["holdout_release_authorized"] is False
            and draft["promotion"]=="BLOCKED" and set(draft["missing_references"])==set(REFERENCES)
            and r["research_missing_references"]==draft["missing_references"],"protocol boundary mismatch")
    references=[{"reference":k,"owner":REFERENCES[k][0],"required_evidence":REFERENCES[k][1],"status":"MISSING"}
                for k in draft["missing_references"]]
    body={"schema":1,"classification":CLASS,"candidate_commit":commit,
          "status":"ENGINEERING_EVIDENCE_RECONCILED_ADMISSION_BLOCKED","inventory_file_sha256":inventory_pin,
          "integration_file_sha256":integration_pin,"integration_audit_head":head,
          "protocol_sha256":draft["protocol_sha256"],"external_gates":gates(),
          "missing_protocol_references":references,"historical_completeness":"INCOMPLETE",
          "effective_independent_trials":None,"holdout_release_authorized":False,
          "provider_connected":False,"credential_loaded":False,"actual_capital_allocated":False,
          "security_gate":"BLOCKED","current_candidate_independent_scan":"NOT_ESTABLISHED",
          "native_provenance":"NOT_ESTABLISHED","production_identity":"NOT_ESTABLISHED",
          "physical_recovery":"NOT_ESTABLISHED","independent_release":"NOT_ESTABLISHED",
          "operational_regressions":"SEPARATE_EXACT_COMMIT_WORKFLOWS_REQUIRED",
          "full_local_acceptance":"PENDING",**AUTHORITY}
    return dict(body,sha256=digest(body))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root",type=Path,default=Path("."));p.add_argument("--commit",required=True)
    for name in ("inventory","integration"):
        p.add_argument("--"+name,type=Path,required=True);p.add_argument("--"+name+"-pin",required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    r=review(a.root,a.commit,a.inventory,a.inventory_pin,a.integration,a.integration_pin)
    with a.output.open("x") as f:f.write(canonical(r)+"\n")
    print(canonical({"status":r["status"],"gates":len(r["external_gates"]),
                     "missing_references":len(r["missing_protocol_references"]),"sha256":r["sha256"]}))

if __name__=="__main__":main()
