"""Validate a proposed research design; deliberately no admission or execution path."""
import argparse
from datetime import date
import json
import re
from pathlib import Path
from quantedge.admission import protect_dates
from quantedge.experiment_registry import digest

MAX_BYTES=65536
EVIDENCE=("historical_reconciliation_sha256","independent_protocol_review_sha256",
          "independent_budget_authority_sha256","independent_holdout_custody_sha256",
          "security_disposition_sha256")

def fields(value,keys):
    if type(value) is not dict or set(value)!=set(keys):
        raise ValueError("unexpected protocol fields")

def exact(value,expected):
    if type(value) is not type(expected) or value!=expected:
        raise ValueError("fixed draft policy mismatch")

def reference(value,length=64):
    if value is not None and (type(value) is not str or re.fullmatch("[0-9a-f]{"+str(length)+"}",value) is None):
        raise ValueError("invalid evidence reference")

def window(value):
    if value is None:return None
    if type(value) is not list or len(value)!=2 or any(type(x) is not str for x in value):
        raise ValueError("invalid date window")
    start,end=map(date.fromisoformat,value)
    if [start.isoformat(),end.isoformat()]!=value or start>end:
        raise ValueError("invalid date window")
    protect_dates(start,end)
    return start,end

def inspect(p):
    fields(p,("schema","classification","research_question","assets","interval","candidate",
              "benchmarks","cost_scenarios","data","implementation_commit","analysis_plan",
              "budget","evidence","promotion"))
    exact(p["schema"],1)
    exact(p["classification"],"UNAPPROVED_PROSPECTIVE_PROTOCOL_DRAFT")
    exact(p["promotion"],"BLOCKED")
    if type(p["research_question"]) is not str or not 1<=len(p["research_question"])<=1000:
        raise ValueError("bounded research question required")
    exact(p["assets"],["BTCUSDT","ETHUSDT"])
    exact(p["interval"],"1h")
    exact(p["benchmarks"],["cash","buy_and_hold"])
    exact(p["cost_scenarios"],[{"name":"base","one_way_bps":10},{"name":"stress_1","one_way_bps":20},
                               {"name":"stress_2","one_way_bps":40}])
    for row in p["cost_scenarios"]:
        if type(row["one_way_bps"]) is not int:raise ValueError("integer costs required")
    c=p["candidate"];fields(c,("identity","spec_sha256","parameter_search_allowed"))
    if c["identity"] is not None and (type(c["identity"]) is not str or not 1<=len(c["identity"])<=100):
        raise ValueError("bounded candidate identity required")
    reference(c["spec_sha256"]);exact(c["parameter_search_allowed"],False)
    d=p["data"];fields(d,("development","evaluation","manifest_sha256","unseen_data_attestation_sha256"))
    dev,ev=window(d["development"]),window(d["evaluation"])
    if dev and ev and dev[1]>=ev[0]:raise ValueError("overlapping development and evaluation")
    if ev and (ev[1]-ev[0]).days+1<28:raise ValueError("evaluation window too short for declared blocks")
    reference(d["manifest_sha256"]);reference(d["unseen_data_attestation_sha256"])
    reference(p["implementation_commit"],40)
    plan=p["analysis_plan"]
    fields(plan,("unit","primary_cost","primary_benchmark","block_hours","draws","seed","multiplicity",
                 "confirmatory_claim_allowed"))
    exact(plan["unit"],"aligned UTC hourly net portfolio return")
    exact(plan["primary_cost"],"base");exact(plan["primary_benchmark"],"buy_and_hold")
    exact(plan["block_hours"],[24,168]);exact(plan["draws"],1999);exact(plan["seed"],17)
    exact(plan["multiplicity"],"Holm across all prespecified asset, benchmark, cost and block comparisons")
    exact(plan["confirmatory_claim_allowed"],False)
    b=p["budget"];fields(b,("economic_evaluation_slots","paired_comparison_slots","authorized_attempts","reruns_allowed"))
    slots=len(p["assets"])*len(p["cost_scenarios"])*(1+len(p["benchmarks"]))
    comparisons=len(p["assets"])*len(p["cost_scenarios"])*len(p["benchmarks"])*len(plan["block_hours"])
    exact(b["economic_evaluation_slots"],slots);exact(b["paired_comparison_slots"],comparisons)
    exact(b["authorized_attempts"],0);exact(b["reruns_allowed"],False)
    fields(p["evidence"],EVIDENCE)
    for value in p["evidence"].values():reference(value)
    missing=[name for name,value in (
        ("candidate.identity",c["identity"]),("candidate.spec_sha256",c["spec_sha256"]),
        ("data.development",dev),("data.evaluation",ev),("data.manifest_sha256",d["manifest_sha256"]),
        ("data.unseen_data_attestation_sha256",d["unseen_data_attestation_sha256"]),
        ("implementation_commit",p["implementation_commit"]),
        *((f"evidence.{k}",p["evidence"][k]) for k in EVIDENCE)) if value is None]
    result={"classification":"PROTOCOL_DRAFT_REVIEW_ONLY","protocol_sha256":digest(p),
            "missing_references":missing,"references_authenticated":False,
            "proposed_evaluation_slots":slots,"proposed_comparison_slots":comparisons,
            "historical_completeness":"INCOMPLETE","effective_independent_trials":None,
            "new_attempts_authorized":0,"holdout_release_authorized":False,
            "confirmatory_inference":False,"promotion":"BLOCKED"}
    return dict(result,sha256=digest(result))

def load(path):
    path=Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size>MAX_BYTES:
        raise ValueError("bounded protocol draft required")
    def unique(pairs):
        result={}
        for k,v in pairs:
            if k in result:raise ValueError("duplicate JSON key")
            result[k]=v
        return result
    raw=path.read_bytes()
    if len(raw)>MAX_BYTES:raise ValueError("protocol size limit")
    return json.loads(raw,object_pairs_hook=unique)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("draft",type=Path)
    a=p.parse_args()
    print(json.dumps(inspect(load(a.draft)),sort_keys=True))
if __name__=="__main__":main()
