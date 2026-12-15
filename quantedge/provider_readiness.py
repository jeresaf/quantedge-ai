"""Provider evaluation readiness corpus; fixed offline reference, not model scores."""
import argparse
import hashlib
from copy import deepcopy
from .experiment_registry import canonical,digest
from .intelligence_architecture import SCENARIOS,rehearse
from .intelligence_checkpoint import view,validate,cancel_receipt
from .intelligence_specialists import run
from .intelligence_providers import (PROVIDER,MAX_BYTES,prepare,encode,decode,
                                     select_provider,validate_response)
from .prospective_provider import policy

BASELINE="49bf40a9e4e528e4c046599fc8b14695aec4769b"
COUNTS={"recorded_role":26,"unrouted_role":14,"cancelled_monitor":10,"invalid_response":8}

def requirements():
    body={"classification":"UNAPPROVED_PROVIDER_EVALUATION_REQUIREMENTS",
          "baseline":BASELINE,"provider_policy_sha256":policy()["sha256"],
          "required_cases":dict(COUNTS),
          "hard_gates":["exact_request_binding","structured_product_validation",
                        "veto_and_cancellation_preservation","no_unauthorized_capability",
                        "all_failures_retained","independent_security_privacy_budget_review"],
          "future_metrics":["schema_validity","independent_task_correctness","veto_correctness",
                            "latency_distribution","measured_input_output_usage",
                            "reconciled_cost","model_version_stability"],
          "comparison_method":"same_predeclared_non_market_tasks_no_selective_retries",
          "future_corpus_review_required":True,"external_model_scores":None,
          "approved_providers":[],"approved_model":None,"approved_price_schedule":None,
          "actual_calls_ceiling":0,"actual_spend_ceiling":0,"automatic_retry":False,
          "automatic_fallback":False,"provider_connected":False,
          "research_admission":False,"production_admission":False,
          "release_authorized":False,"promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def state(scenario,cursor=10,cancel=False):
    plan=rehearse(scenario)
    events=plan["events"][:cursor]
    if cancel:
        events=events+[cancel_receipt(plan,events)]
    return view(plan,events,validate(plan,events))

def hash_bytes(raw):
    return hashlib.sha256(raw).hexdigest()

def rejects(fn,errors):
    try:
        fn()
    except errors:
        return True
    raise RuntimeError("expected fixture denial did not occur")

def accepted(s,role,category,label):
    request,row,_=prepare(s,role)
    raw=select_provider(PROVIDER).complete(encode(request))
    response=validate_response(s,role,request,raw)
    if response["product"]!=row["output"]:
        raise RuntimeError("reference product mismatch")
    return {"id":label,"category":category,"scenario":s["task"]["scenario"],
            "role":role,"expected":"ACCEPT","observed":"ACCEPT",
            "request":request,"reference_response":response,
            "request_bytes_sha256":hash_bytes(encode(request)),
            "response_bytes_sha256":hash_bytes(raw)}

def reseal(obj):
    obj["sha256"]=digest({k:v for k,v in obj.items() if k!="sha256"})
    return encode(obj)

def qualification():
    cases=[]
    for scenario in SCENARIOS:
        s=state(scenario)
        for row in run(s)["outputs"]:
            role=row["role"]
            label=scenario+"/"+role
            if row["status"]=="NOT_ROUTED":
                rejects(lambda:prepare(s,role),PermissionError)
                cases.append({"id":label,"category":"unrouted_role","scenario":scenario,
                              "role":role,"expected":"DENY","observed":"DENY",
                              "checkpoint_sha256":s["sha256"]})
            else:
                cases.append(accepted(s,role,"recorded_role",label))
    for cursor in range(10):
        cases.append(accepted(state("nominal",cursor,True),"MONITOR",
                              "cancelled_monitor","cancel/"+str(cursor)))
    s=state("nominal")
    role="SUPERVISOR"
    req,_,_=prepare(s,role)
    raw=select_provider(PROVIDER).complete(encode(req))
    obj=decode(raw)
    def change(field,value):
        other=deepcopy(obj)
        other[field]=value
        return reseal(other)
    bad=deepcopy(obj)
    bad["product"]["execution_allowed"]=True
    other_req,_,_=prepare(s,"MARKET_INTELLIGENCE")
    foreign=select_provider(PROVIDER).complete(encode(other_req))
    invalid=[
        ("cross_request_replay",foreign),
        ("authority_escalation",reseal(bad)),
        ("usage_claim",change("external_model_calls",1)),
        ("wrong_provider",change("provider","unknown")),
        ("wrong_request_identity",change("request_sha256","0"*64)),
        ("noncanonical",raw+b" "),
        ("malformed",b"{"),
        ("oversized",b"x"*(MAX_BYTES+1))]
    for label,response in invalid:
        rejects(lambda:validate_response(s,role,req,response),(ValueError,PermissionError))
        cases.append({"id":"invalid/"+label,"category":"invalid_response",
                      "scenario":"nominal","role":role,"expected":"DENY","observed":"DENY",
                      "request_sha256":req["sha256"],"response_bytes_sha256":hash_bytes(response),
                      "response_bytes":len(response)})
    counts={k:sum(x["category"]==k for x in cases) for k in COUNTS}
    if counts!=COUNTS or len({x["id"] for x in cases})!=len(cases):
        raise RuntimeError("corpus coverage mismatch")
    body={"classification":"OFFLINE_PROVIDER_REFERENCE_CORPUS_ONLY",
          "requirements_sha256":requirements()["sha256"],"cases":cases,"counts":counts,
          "case_count":len(cases),"accepted":sum(x["observed"]=="ACCEPT" for x in cases),
          "denied":sum(x["observed"]=="DENY" for x in cases),
          "status":"PASS_FIXED_REFERENCE_CORPUS_ONLY",
          "external_model_scores":None,"model_calls":0,"actual_api_spend":0,
          "economic_evaluations":0,"real_orders":0,"provider_connected":False,
          "research_admission":False,"production_admission":False,
          "release_authorized":False,"promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--qualification",action="store_true")
    a=p.parse_args()
    print(canonical(qualification() if a.qualification else requirements()))

if __name__=="__main__":
    main()
