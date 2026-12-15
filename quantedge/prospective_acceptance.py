"""Consolidated prospective fixture review, never research admission."""
import argparse
import json
from pathlib import Path
from datetime import date
from .experiment_registry import digest
from . import prospective_design as d, prospective_provider as p
from . import prospective_data as m, prospective_risk as r, prospective_execution as e
from .admission import AdmissionBlocked, require_open, protect_dates
from deployment.protocol_review import load, inspect

PROTOCOL=Path(__file__).resolve().parents[1]/"evidence/prospective-protocol-draft-v1.json"

def require(condition,message):
    if not condition:
        raise ValueError(message)

def checked(row):
    require(type(row) is dict and row.get("sha256")==digest({k:v for k,v in row.items() if k!="sha256"}),
            "report fingerprint mismatch")
    return row["sha256"]

def denied(call):
    try:
        call()
    except AdmissionBlocked:
        return True
    raise RuntimeError("admission guard did not deny")

def components():
    return ({"design":d.design(),"provider":p.policy(),"data":m.contract(),
             "risk":r.policy(),"execution":e.contract()},
            {"design":d.qualification(),"provider":p.qualification(),"data":m.qualification(),
             "risk":r.qualification(),"execution":e.qualification()})

def reconcile(protocol,contracts,reports):
    names=("design","provider","data","risk","execution")
    require(set(contracts)==set(reports)==set(names),"component inventory mismatch")
    hashes={n:checked(contracts[n]) for n in names}
    report_hashes={n:checked(reports[n]) for n in names}
    design,provider,data,risk,execution=(contracts[n] for n in names)
    c=design["candidate"]
    ch=checked(c)
    require(c["candidate_approved"] is False and c["parameter_search_allowed"] is False
            and c["execution_authorized"] is False,"candidate authority mismatch")
    require(c["development_window"] is None and c["evaluation_window"] is None,
            "candidate dates unexpectedly selected")
    require(provider["prospective_design_sha256"]==hashes["design"]
            and data["candidate_sha256"]==risk["candidate_sha256"]==execution["candidate_sha256"]==ch
            and risk["data_contract_sha256"]==execution["data_contract_sha256"]==hashes["data"]
            and execution["separate_portfolio_policy_sha256"]==hashes["risk"],"contract linkage mismatch")
    require(provider["external_provider_allowlist"]==[] and provider["approved_model"] is None
            and provider["approved_price_schedule"] is None and provider["actual_spend_ceiling"]==0
            and provider["actual_calls_ceiling"]==0 and provider["provider_connected"] is False,
            "provider authority mismatch")
    require(data["approved_real_sources"]==[] and data["real_data_acquisition_authorized"] is False
            and data["holdout_release_authorized"] is False,"data authority mismatch")
    require(risk["scope"]=="SEPARATE_PORTFOLIO_DESIGN_NOT_PER_ASSET_RESEARCH_EVALUATION"
            and execution["scope"]=="PER_ASSET_RESEARCH_DESIGN_NOT_COMBINED_PORTFOLIO"
            and risk["capital_allocated"] is False and risk["execution_authorized"] is False,
            "portfolio scope mismatch")
    require(execution["execution_authorized"] is False and execution["new_attempts_authorized"]==0,
            "execution authority mismatch")
    for n in names:
        for key in ("research_admission","production_admission","release_authorized"):
            require(contracts[n].get(key) is False and reports[n].get(key) is False,
                    n+" authority mismatch: "+key)
        for key in ("actual_api_spend","model_calls","economic_evaluations","real_orders"):
            require(type(reports[n].get(key)) is int and reports[n][key]==0,n+" activity mismatch: "+key)
        require(reports[n]["status"]=="PASS_DESIGN_FIXTURES_ONLY" and reports[n]["promotion"]=="BLOCKED",
                n+" fixture status mismatch")
        link={"design":"design_sha256","provider":"policy_sha256","data":"contract_sha256",
              "risk":"policy_sha256","execution":"contract_sha256"}[n]
        require(reports[n][link]==hashes[n],n+" report linkage mismatch")
    reviewed=inspect(protocol)
    require(len(reviewed["missing_references"])==12 and reviewed["references_authenticated"] is False
            and reviewed["new_attempts_authorized"]==0 and reviewed["holdout_release_authorized"] is False
            and reviewed["confirmatory_inference"] is False,"draft review boundary mismatch")
    require(protocol["candidate"]["identity"] is None and protocol["candidate"]["spec_sha256"] is None,
            "unapproved candidate populated into protocol")
    require(c["assets"]==data["assets"]==risk["assets"]==protocol["assets"]
            and c["interval"]==data["interval"]==protocol["interval"]
            and c["benchmarks"]==execution["benchmarks"]==protocol["benchmarks"]
            and c["cost_bps"]==execution["cost_bps"]==[x["one_way_bps"] for x in protocol["cost_scenarios"]],
            "research design drift")
    plan=execution["analysis_plan"]
    require(design["proposed_evaluation_slots"]==plan["economic_slots"]==reviewed["proposed_evaluation_slots"]==18
            and design["proposed_comparison_slots"]==plan["paired_diagnostics"]==reviewed["proposed_comparison_slots"]==24
            and all(plan[k]==protocol["analysis_plan"][k] for k in ("block_hours","draws","seed"))
            and plan["confirmatory_inference"] is False,"analysis plan drift")
    require(c["warmup_completed_bars"]==data["required_completed_bars"]==25,"warmup drift")
    specs=(
        ("timing",reports["design"]["timing_cases"],"status","FIXTURE_TIMING_ACCEPTED","BLOCKED",7,1),
        ("routing",reports["design"]["routes"],"outcome","DESIGN_ROUTE_COMPLETE","ROUTE_BLOCKED",4,1),
        ("provider",[x["result"] for x in reports["provider"]["cases"]],"status","FIXTURE_ARITHMETIC_ACCEPTED","BLOCKED",8,2),
        ("metadata",[x["result"] for x in reports["data"]["cases"]],"status","FIXTURE_METADATA_ACCEPTED","BLOCKED",13,2),
        ("risk",[x["result"] for x in reports["risk"]["cases"]],"status","FIXTURE_RISK_ARITHMETIC_ACCEPTED","BLOCKED",12,3),
        ("accounting",[x["result"] for x in reports["execution"]["accounting_cases"]],"status","FIXTURE_ACCOUNTING_ACCEPTED","BLOCKED",11,6),
        ("alignment",[x["result"] for x in reports["execution"]["alignment_cases"]],"status","FIXTURE_ALIGNMENT_ACCEPTED","BLOCKED",5,1))
    counts={}
    for name,rows,key,accepted,blocked,total,ok in specs:
        require(len(rows)==total and sum(x[key]==accepted for x in rows)==ok
                and sum(x[key]==blocked for x in rows)==total-ok,name+" fixture coverage mismatch")
        counts[name]={"cases":total,"accepted":ok,"blocked":total-ok}
    body={"classification":"CONSOLIDATED_PROSPECTIVE_DESIGN_REVIEW_ONLY",
          "contracts_sha256":hashes,"fixture_reports_sha256":report_hashes,
          "candidate_sha256":ch,"protocol_review_sha256":checked(reviewed),
          "missing_protocol_references":reviewed["missing_references"],
          "counts":counts,"fixture_cases":sum(x["cases"] for x in counts.values()),
          "accepted_cases":sum(x["accepted"] for x in counts.values()),
          "blocked_cases":sum(x["blocked"] for x in counts.values()),
          "admission_guard_denied":denied(require_open),
          "reserved_period_denied":denied(lambda:protect_dates(date(2025,2,1),date(2025,12,31))),
          "status":"PASS_CONSOLIDATED_DESIGN_FIXTURES_ONLY","new_attempts_authorized":0,
          "model_calls":0,"actual_api_spend":0,"economic_evaluations":0,"real_orders":0,
          "holdout_release_authorized":False,"research_admission":False,
          "production_admission":False,"release_authorized":False,"promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def qualification():
    return reconcile(load(PROTOCOL),*components())

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    print(json.dumps(qualification(),sort_keys=True))

if __name__=="__main__":
    main()
