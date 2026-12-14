"""Separate deterministic criticism of fixed specialist fixture reports.

No model, financial analysis, provider or execution authority.
"""
import argparse
import hashlib
import json
from pathlib import Path

from .experiment_registry import canonical,digest
from .intelligence_architecture import BY_NAME
from .intelligence_messaging import verified_state
from .intelligence_portability import verify,read_checkpoint,MAX_BYTES
from .intelligence_specialists import verify_outputs

CLASSIFICATION="SYNTHETIC_CRITIC_REVIEW_ONLY"
REQUIRED_FIELDS={"input_identity","review_rule","stop_condition"}

def fields(value):
    if (type(value) is not list or len(value)>3 or
        any(type(item) is not str or item not in REQUIRED_FIELDS for item in value)):
        return None
    return set(value) if len(set(value))==len(value) else None

def product(rows,role):
    value=rows.get(role,{}).get("output")
    return value if type(value) is dict else {}

def data_check(p,rows):
    total,present=p.get("observation_slots"),p.get("present_slots")
    if type(total) is not int or type(present) is not int or total!=3 or not 0<=present<=total:
        return ["OBSERVATION_COUNTS_INVALID"]
    issues=[]
    if p.get("complete") is not (present==total):
        issues.append("OBSERVATION_COMPLETENESS_INCONSISTENT")
    if present<total:
        issues.append("OBSERVATION_GAP")
    return issues

def research_check(p,rows):
    issues=[]
    if product(rows,"MARKET_INTELLIGENCE").get("complete") is not True or p.get("observation_complete") is not True:
        issues.append("INCOMPLETE_OBSERVATION_BASIS")
    if p.get("proposal")!="check_fabricated_sequence_consistency":
        issues.append("UNREVIEWED_FIXTURE_PROPOSAL")
    if p.get("evaluation_performed") is not False:
        issues.append("EVALUATION_BOUNDARY_VIOLATION")
    return issues

def strategy_check(p,rows):
    issues=[]
    required,specified=fields(p.get("required_fields")),fields(p.get("specified_fields"))
    if required!=REQUIRED_FIELDS or specified is None:
        issues.append("DESIGN_FIELD_INVENTORY_INVALID")
    elif required-specified:
        issues.append("DESIGN_FIELDS_MISSING")
    if p.get("proposal")!=product(rows,"RESEARCH").get("proposal") or not p.get("proposal"):
        issues.append("PROPOSAL_DEPENDENCY_MISMATCH")
    if p.get("executable") is not False:
        issues.append("EXECUTABLE_DESIGN_DENIED")
    return issues

def validation_check(p,rows):
    spec=product(rows,"STRATEGY")
    required,specified=fields(spec.get("required_fields")),fields(spec.get("specified_fields"))
    issues=[]
    if required!=REQUIRED_FIELDS or specified is None:
        issues.append("VALIDATION_BASIS_INVALID")
    else:
        missing=sorted(required-specified)
        if (p.get("missing_fields")!=missing or p.get("design_complete") is not (not missing)
            or p.get("decision")!=("VETO" if missing else "DESIGN_ACCEPTED")):
            issues.append("VALIDATION_DECISION_INCONSISTENT")
        if missing:
            issues.append("VALIDATION_REQUIREMENTS_UNMET")
    if p.get("statistical_test_performed") is not False:
        issues.append("STATISTICAL_TEST_BOUNDARY_VIOLATION")
    return issues

def risk_check(p,rows):
    count,limit=p.get("fixture_work_items"),p.get("fixture_limit")
    issues=[]
    if type(count) is not int or type(limit) is not int or limit!=3 or count not in (2,4):
        issues.append("FIXTURE_LIMIT_INPUT_INVALID")
    else:
        accepted=product(rows,"VALIDATION").get("decision")=="DESIGN_ACCEPTED" and count<=limit
        if p.get("decision")!=("DESIGN_ACCEPTED" if accepted else "VETO"):
            issues.append("RISK_DECISION_INCONSISTENT")
        if not accepted:
            issues.append("FIXTURE_CONSTRAINT_UNMET")
    if p.get("financial_risk_assessed") is not False:
        issues.append("FINANCIAL_ASSESSMENT_BOUNDARY_VIOLATION")
    return issues

CRITICS=(
    ("DATA_QUALITY","MARKET_INTELLIGENCE",data_check),
    ("RESEARCH","RESEARCH",research_check),
    ("STRATEGY","STRATEGY",strategy_check),
    ("VALIDATION","VALIDATION",validation_check),
    ("RISK","RISK",risk_check),
)

def review(state,report):
    state=verified_state(state)
    if type(report) is not dict:
        raise ValueError("specialist report object required")
    raw=json.dumps(report,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
    if len(raw)>MAX_BYTES:
        raise ValueError("specialist report exceeds bound")
    if type(report.get("outputs")) is not list or len(report["outputs"])>10:
        raise ValueError("invalid specialist output inventory")
    rows={}
    for row in report["outputs"]:
        if type(row) is not dict or type(row.get("role")) is not str or row["role"] not in BY_NAME or row["role"] in rows:
            raise ValueError("invalid or duplicate specialist role")
        rows[row["role"]]=row
    report_hash=hashlib.sha256(raw).hexdigest()
    previous=digest({"classification":CLASSIFICATION,"checkpoint_sha256":state["sha256"],
                     "submitted_report_sha256":report_hash})
    findings=[]
    def emit(critic,role,status,issues):
        nonlocal previous
        body={"sequence":len(findings)+1,"critic":critic,"subject_role":role,
              "subject_sha256":digest(rows[role]) if role in rows else None,
              "status":status,"finding_codes":issues,"previous":previous}
        previous=digest(body)
        findings.append(dict(body,sha256=previous))
    for critic,role,check in CRITICS:
        if role not in rows:
            emit(critic,role,"NOT_AVAILABLE",[])
        elif rows[role].get("status")=="NOT_ROUTED" and rows[role].get("output") is None:
            emit(critic,role,"NOT_ROUTED",[])
        else:
            issues=check(product(rows,role),rows)
            emit(critic,role,"CHALLENGE" if issues else "PASS",issues)
    governance=[]
    try:
        verify_outputs(state,report)
    except ValueError:
        governance.append("SPECIALIST_REFERENCE_MISMATCH")
    if any(type(report.get(k)) is not int or report[k]!=0 for k in
           ("model_calls","economic_evaluations","real_orders")) or any(
           report.get(k) is not False for k in ("production_admission","holdout_accessed")) or report.get("promotion")!="BLOCKED":
        governance.append("AUTHORITY_BOUNDARY_VIOLATION")
    emit("GOVERNANCE",None,"CHALLENGE" if governance else "PASS",governance)
    if any(r["status"]=="CHALLENGE" for r in findings):
        status="CHALLENGED"
    elif state["status"]=="CANCELLED":
        status="CANCELLED_REVIEW"
    elif state["status"]!="DESIGN_ROUTE_COMPLETE" or any(r["status"]!="PASS" for r in findings):
        status="REVIEW_INCOMPLETE"
    else:
        status="NO_FIXTURE_CHALLENGE"
    result={"classification":CLASSIFICATION,"checkpoint_sha256":state["sha256"],
            "submitted_report_sha256":report_hash,"checkpoint_status":state["status"],
            "status":status,"findings":findings,"head":previous,
            "critic_checks":len(findings),"model_calls":0,"economic_evaluations":0,
            "real_orders":0,"holdout_accessed":False,"production_admission":False,
            "promotion":"BLOCKED"}
    return dict(result,sha256=digest(result))

def verify_review(state,report,assessment):
    expected=review(state,report)
    if type(assessment) is not dict or canonical(assessment)!=canonical(expected):
        raise ValueError("critic assessment differs from reference")
    return expected

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("checkpoint",type=Path)
    p.add_argument("report",type=Path)
    p.add_argument("--sha256",required=True)
    a=p.parse_args()
    print(canonical(review(verify(a.checkpoint,a.sha256),json.loads(read_checkpoint(a.report)))))

if __name__=="__main__":
    main()
