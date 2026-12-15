"""Consolidated offline provider readiness; no external admission or transport."""
import argparse
from datetime import date
from .experiment_registry import canonical,digest
from .prospective_acceptance import checked,require,denied,qualification as prospective_qualification
from .admission import require_open,protect_dates
from .prospective_provider import policy as prospective_provider_policy
from .intelligence_providers import PROVIDER,MAX_BYTES
from . import provider_readiness as r,provider_adapter as a,provider_credentials as c
from . import provider_expenditure as b,provider_response as v,provider_integration as i

NAMES=("readiness","adapter","credentials","expenditure","response","integration")
STATUSES=("PASS_FIXED_REFERENCE_CORPUS_ONLY","PASS_OFFLINE_ADAPTER_FIXTURES_ONLY",
          "PASS_METADATA_FIXTURES_ONLY","PASS_SHARED_FIXTURE_BUDGET_ONLY",
          "PASS_RESPONSE_BOUNDARY_FIXTURES_ONLY","PASS_INTEGRATED_PROVIDER_FIXTURES_ONLY")
LINKS=("requirements_sha256","configuration_sha256","policy_sha256","policy_sha256",
       "policy_sha256","policy_sha256")

def contracts():
    return dict(zip(NAMES,(r.requirements(),a.configuration(),c.policy(),b.policy(),v.policy(),i.policy())))

def components():
    return contracts(),{n:m.qualification() for n,m in zip(NAMES,(r,a,c,b,v,i))}

def counts(rows,key,accept,deny,total,ok):
    require(type(rows) is list and len(rows)==total
            and sum(x[key]==accept for x in rows)==ok
            and sum(x[key]==deny for x in rows)==total-ok,"fixture outcome mismatch")
    return {"cases":total,"accepted":ok,"denied":total-ok}

def reconcile(policies,reports,prospective):
    require(set(policies)==set(reports)==set(NAMES),"component inventory mismatch")
    hashes={n:checked(policies[n]) for n in NAMES}
    fingerprints={n:checked(reports[n]) for n in NAMES}
    # Policies must be exactly the current fixed references, not merely resealed.
    require(canonical(policies)==canonical(contracts()),"fixed policy drift")
    readiness,adapter,credentials,expenditure,response,integration=(policies[n] for n in NAMES)
    require(readiness["provider_policy_sha256"]==prospective_provider_policy()["sha256"]
            and adapter["requirements_sha256"]==hashes["readiness"]
            and credentials["adapter_configuration_sha256"]==hashes["adapter"]
            and expenditure["credential_policy_sha256"]==hashes["credentials"]
            and response["configuration_sha256"]==hashes["adapter"]
            and response["expenditure_policy_sha256"]==hashes["expenditure"]
            and integration["configuration_sha256"]==hashes["adapter"]
            and integration["credential_policy_sha256"]==hashes["credentials"]
            and integration["expenditure_policy_sha256"]==hashes["expenditure"]
            and integration["response_policy_sha256"]==hashes["response"],"policy linkage mismatch")
    for n,expected,link in zip(NAMES,STATUSES,LINKS):
        p,q=policies[n],reports[n]
        require(q["status"]==expected and q[link]==hashes[n],"qualification mismatch: "+n)
        for key in ("research_admission","production_admission","release_authorized"):
            require(p.get(key) is False and q.get(key) is False,"authority mismatch: "+n)
        for key in ("model_calls","actual_api_spend","economic_evaluations","real_orders"):
            require(type(q.get(key)) is int and q[key]==0,"activity mismatch: "+n)
        require(q["provider_connected"] is False and q["promotion"]=="BLOCKED","connection or promotion mismatch")
    require(readiness["approved_providers"]==[] and readiness["approved_model"] is None
            and readiness["external_model_scores"] is None and readiness["approved_price_schedule"] is None
            and adapter["provider"]==PROVIDER and adapter["endpoint"] is None
            and adapter["credential_reference"] is None and credentials["secret_resolution_enabled"] is False
            and credentials["external_network_enabled"] is False and credentials["secret_manager"] is None,
            "provider or credential authority mismatch")
    for n in ("readiness","adapter","expenditure","response","integration"):
        p=policies[n]
        require(p["actual_spend_ceiling"]==0 and p.get("actual_calls_ceiling",p.get("external_calls_ceiling"))==0
                and p["automatic_retry"] is False and p["automatic_fallback"] is False,"budget authority mismatch")
    require(adapter["request_limit_bytes"]==adapter["response_limit_bytes"]==response["response_limit_bytes"]==MAX_BYTES
            and expenditure["limits"]["attempts"]==2,"fixture limit mismatch")
    q=reports
    coverage={
        "readiness":counts(q["readiness"]["cases"],"observed","ACCEPT","DENY",58,36),
        "adapter":counts(q["adapter"]["cases"],"status","ACCEPT","DENY",25,3),
        "credentials":counts([dict(status="DENY" if x["status"]=="DENY" else "ACCEPT") for x in q["credentials"]["cases"]],
                             "status","ACCEPT","DENY",15,5),
        "expenditure_denials":counts(q["expenditure"]["serial_cases"],"status","ACCEPT","DENY_NO_MUTATION",7,0),
        "response":counts([x["result"] for x in q["response"]["cases"]],"status","ACCEPT_FIXTURE_PRODUCT","DENY",104,36)}
    for n in ("readiness","adapter","credentials","response"):
        require(q[n]["accepted"]==coverage[n]["accepted"] and q[n]["denied"]==coverage[n]["denied"],
                "declared count mismatch: "+n)
    require(q["readiness"]["counts"]==r.COUNTS and q["readiness"]["case_count"]==58
            and all(x["expected"]==x["observed"] for x in q["readiness"]["cases"])
            and q["readiness"]["external_model_scores"] is None,"reference corpus mismatch")
    for row in q["credentials"]["cases"]:
        require(row["audit"]["secret_resolved"] is False and row["audit"]["credential_loaded"] is False,
                "credential fixture authority mismatch")
    for row in q["response"]["cases"]:
        result=row["result"]
        require(result["workflow_advanced"] is False and result["execution_authorized"] is False
                and (result["status"]!="DENY" or result["accepted_product"] is None),
                "response authority mismatch")
    spend=q["expenditure"]
    require((spend["serial_reservations"],spend["serial_reconciled"],spend["serial_uncertain"])==(2,1,1)
            and spend["serial_charged"]["attempts"]==2 and spend["serial_remaining"]["attempts"]==0
            and spend["race_trials"]==[{"trial":n,"contenders":4,"winners":2,"denied":2} for n in range(1,4)]
            and (spend["race_winners"],spend["race_denied"])==(6,6),"shared ledger coverage mismatch")
    integrated=q["integration"]
    rows=integrated["cases"]
    reconciled=[x["result"] for x in rows if "result" in x and x["result"]["status"]=="RECONCILED_FIXTURE"]
    uncertain=[x["result"] for x in rows if "result" in x and x["result"]["status"]=="UNCERTAIN_CHARGE"]
    reject_count=sum(x.get("status")=="DENY_NO_MUTATION" for x in rows)
    require(len(rows)==10 and (len(reconciled),reject_count,len(uncertain))==(2,3,5)
            and (integrated["serial_successes"],integrated["serial_denials"],integrated["serial_uncertain"])==(2,3,5)
            and integrated["race"]=={"contenders":4,"winners":2,"denied":2},"integration coverage mismatch")
    require(reconciled[1]["response_review"]["route_status"]=="FIXTURE_VETO"
            and all(x["response_review"] is None for x in uncertain)
            and {x["worker_status"] for x in uncertain}=={"INVALID_RESPONSE","TIMED_OUT","PROCESS_FAILED","OUTPUT_LIMIT","INTERRUPTED"},
            "integration outcome mismatch")
    for x in reconciled+uncertain:
        require(x["workflow_advanced"] is False and x["credential_loaded"] is False,"integration authority mismatch")
    coverage["integration"]={"cases":10,"accepted":2,"denied":3,"uncertain":5}
    ph=checked(prospective)
    require(prospective["status"]=="PASS_CONSOLIDATED_DESIGN_FIXTURES_ONLY"
            and prospective["fixture_cases"]==60 and prospective["new_attempts_authorized"]==0
            and prospective["holdout_release_authorized"] is False
            and prospective["research_admission"] is False and prospective["promotion"]=="BLOCKED"
            and len(prospective["missing_protocol_references"])==12,"prospective baseline mismatch")
    body={"classification":"CONSOLIDATED_OFFLINE_PROVIDER_READINESS_ONLY",
          "policy_sha256":hashes,"qualification_sha256":fingerprints,
          "prospective_qualification_sha256":ph,"coverage":coverage,
          "named_fixture_cases":sum(x["cases"] for x in coverage.values()),
          "accepted_cases":sum(x["accepted"] for x in coverage.values()),
          "denied_cases":sum(x["denied"] for x in coverage.values()),
          "uncertain_cases":5,"additional_serial_budget_reservations":2,
          "additional_serial_budget_outcomes":2,
          "race_trials":4,"race_contenders":16,"race_winners":8,"race_denied":8,
          "missing_protocol_references":prospective["missing_protocol_references"],
          "admission_guard_denied":denied(require_open),
          "reserved_period_denied":denied(lambda:protect_dates(date(2025,2,1),date(2025,12,31))),
          "status":"PASS_CONSOLIDATED_OFFLINE_PROVIDER_FIXTURES_ONLY",
          "external_model_scores":None,"provider_connected":False,"credential_loaded":False,
          "actual_api_spend":0,"model_calls":0,"economic_evaluations":0,"real_orders":0,
          "new_attempts_authorized":0,"holdout_release_authorized":False,
          "research_admission":False,"production_admission":False,"release_authorized":False,"promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def qualification():
    return reconcile(*components(),prospective_qualification())

def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    print(canonical(qualification()))

if __name__=="__main__":
    main()
