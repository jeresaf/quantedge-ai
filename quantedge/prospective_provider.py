"""Offline review of provider cost-control design; never a transport or billing engine."""
import argparse
import json
from .experiment_registry import digest
from .intelligence_budget import DEFAULT_LIMITS, usage
from .intelligence_providers import MAX_BYTES, PROVIDER
from .intelligence_architecture import architecture
from .prospective_design import design

def policy():
    body={"classification":"UNAPPROVED_PROVIDER_CONTROL_DESIGN",
          "prospective_design_sha256":design()["sha256"],
          "allowed_fixture_provider":PROVIDER,
          "external_provider_allowlist":[],
          "approved_model":None,"approved_price_schedule":None,
          "actual_spend_ceiling":0,"actual_calls_ceiling":0,
          "currency":None,"fixture_limits":dict(DEFAULT_LIMITS),
          "fixture_response_allowance_bytes":MAX_BYTES,
          "fixture_accounting":"LIFETIME_RESERVATION_NO_REFUND",
          "required_future_controls":["independent_provider_and_model_approval",
             "pinned_model_and_price_schedule","data_classification_and_retention_review",
             "bounded_request_and_response","atomic_shared_budget_reservation",
             "verified_usage_and_invoice_reconciliation","explicit_failure_escalation",
             "credential_isolation_and_network_policy","independent_admission"],
          "forbidden_capabilities":["market_acquisition","holdout_access","order_submission",
             "arbitrary_tool_execution","credential_access","policy_override"],
          "role_count":len(architecture()["roles"]),
          "retry":False,"fallback":False,"provider_connected":False,
          "research_admission":False,"production_admission":False,"release_authorized":False}
    return dict(body,sha256=digest(body))

def review_fixture(provider,request_bytes,charged):
    """Pure hypothetical reservation arithmetic, not an actual reservation."""
    if type(provider) is not str or not 1<=len(provider)<=64:
        raise ValueError("bounded provider label required")
    if type(request_bytes) is not int or not 1<=request_bytes<=MAX_BYTES:
        raise ValueError("bounded request length required")
    limits=DEFAULT_LIMITS
    if type(charged) is not dict or set(charged)!=set(limits):
        raise ValueError("invalid fixture accounting inventory")
    for k,v in charged.items():
        if type(v) is not int or not 0<=v<=limits[k]:
            raise ValueError("invalid fixture charge")
    charge=usage(request_bytes,MAX_BYTES)
    exceeded=sorted(k for k in limits if charged[k]+charge[k]>limits[k])
    reasons=[]
    if provider!=PROVIDER:
        reasons.append("EXTERNAL_OR_UNKNOWN_PROVIDER_DENIED")
    if exceeded:
        reasons.append("FIXTURE_BUDGET_WOULD_EXCEED")
    body={"classification":"HYPOTHETICAL_PROVIDER_RESERVATION_REVIEW_ONLY",
          "policy_sha256":policy()["sha256"],"provider":provider,
          "request_bytes":request_bytes,"prior_fixture_charge":dict(charged),
          "hypothetical_charge":charge,"exceeded":exceeded,"reasons":reasons,
          "status":"BLOCKED" if reasons else "FIXTURE_ARITHMETIC_ACCEPTED",
          "reservation_created":False,"provider_invoked":False,"actual_api_spend":0,
          "model_calls":0,"economic_evaluations":0,"real_orders":0,
          "research_admission":False,"production_admission":False,"release_authorized":False}
    return dict(body,sha256=digest(body))

def qualification():
    zero=dict.fromkeys(DEFAULT_LIMITS,0)
    cases=[("nominal",PROVIDER,256,zero,"FIXTURE_ARITHMETIC_ACCEPTED"),
           ("external","external-disabled",256,zero,"BLOCKED"),
           ("unknown","unknown",256,zero,"BLOCKED")]
    for k,limit in DEFAULT_LIMITS.items():
        cases.append(("exhausted_"+k,PROVIDER,256,dict(zero,**{k:limit}),"BLOCKED"))
    exact={k:DEFAULT_LIMITS[k]-v for k,v in usage(256,MAX_BYTES).items()}
    cases.append(("exact_boundary",PROVIDER,256,exact,"FIXTURE_ARITHMETIC_ACCEPTED"))
    rows=[]
    for name,provider,n,charged,expected in cases:
        r=review_fixture(provider,n,charged)
        if r["status"]!=expected or r["reservation_created"] or r["provider_invoked"]:
            raise RuntimeError("provider design fixture mismatch")
        rows.append(dict(case=name,result=r))
    body={"classification":"PROVIDER_DESIGN_FIXTURE_QUALIFICATION_ONLY",
          "policy_sha256":policy()["sha256"],"cases":rows,
          "status":"PASS_DESIGN_FIXTURES_ONLY","actual_api_spend":0,"model_calls":0,
          "economic_evaluations":0,"real_orders":0,"research_admission":False,
          "production_admission":False,"release_authorized":False,"promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--qualification",action="store_true")
    a=p.parse_args()
    print(json.dumps(qualification() if a.qualification else policy(),sort_keys=True))

if __name__=="__main__":
    main()
