"""Pure deterministic specialist reference adapters for fixed fabricated fixtures.

Outputs are design descriptions, not economic evaluations or execution instructions.
"""
import argparse
from pathlib import Path
from .experiment_registry import canonical,digest
from .intelligence_capabilities import authorize_inputs,validate_output
from .intelligence_messaging import verified_state
from .intelligence_portability import verify

CLASSIFICATION="SYNTHETIC_SPECIALIST_ADAPTER_REFERENCE_ONLY"

def scope(scenario,parents):
    return {"fixture":"fabricated-observation-v1","mode":"DESIGN_ONLY",
            "external_data_allowed":False,"execution_allowed":False}

def observe(scenario,parents):
    return {"fixture":"fabricated-observation-v1","observation_slots":3,
            "present_slots":2 if scenario=="data_gap" else 3,
            "complete":scenario!="data_gap"}

def research(scenario,parents):
    return {"proposal":"check_fabricated_sequence_consistency",
            "observation_complete":parents["MARKET_INTELLIGENCE"]["complete"],
            "evaluation_performed":False}

def strategy(scenario,parents):
    return {"design":"fixture_consistency_check",
            "proposal":parents["RESEARCH"]["proposal"],
            "required_fields":["input_identity","review_rule","stop_condition"],
            "specified_fields":["input_identity","review_rule"] if scenario=="validation_veto"
                               else ["input_identity","review_rule","stop_condition"],
            "executable":False}

def validation(scenario,parents):
    spec=parents["STRATEGY"]
    missing=sorted(set(spec["required_fields"])-set(spec["specified_fields"]))
    return {"missing_fields":missing,"design_complete":not missing,
            "decision":"VETO" if missing else "DESIGN_ACCEPTED",
            "statistical_test_performed":False}

def risk(scenario,parents):
    # Abstract work-item count, not a financial exposure or research budget.
    requested=4 if scenario=="risk_veto" else 2
    limit=3
    accepted=parents["VALIDATION"]["decision"]=="DESIGN_ACCEPTED" and requested<=limit
    return {"fixture_work_items":requested,"fixture_limit":limit,
            "decision":"DESIGN_ACCEPTED" if accepted else "VETO",
            "financial_risk_assessed":False}

def portfolio(scenario,parents):
    return {"design":"abstract_fixture_slots","slots":parents["RISK"]["fixture_work_items"],
            "capital_allocated":False}

def execution(scenario,parents):
    return {"design":"describe_only","slots":parents["PORTFOLIO"]["slots"],
            "simulation_performed":False,"orders_created":False}

def learning(scenario,parents):
    return {"followup":"review_fixture_design_completeness",
            "simulation_performed":parents["EXECUTION"]["simulation_performed"],
            "new_evaluation_authorized":False}

ADAPTERS={"SUPERVISOR":scope,"MARKET_INTELLIGENCE":observe,"RESEARCH":research,
          "STRATEGY":strategy,"VALIDATION":validation,"RISK":risk,
          "PORTFOLIO":portfolio,"EXECUTION":execution,"LEARNING":learning}

def run(state):
    """Process only the validated recorded prefix; never advance the supervisor."""
    state=verified_state(state)
    scenario=state["task"]["scenario"]
    task_id=digest(state["task"])
    outputs={}
    rows=[]
    invoked=0
    previous=digest({"classification":CLASSIFICATION,"task_sha256":task_id})
    for event in state["events"]:
        role=event["role"]
        parents={name:outputs[name] for name in event["input_receipts"]}
        contract=authorize_inputs(event,scenario,parents,rows,state["status"])
        if role=="MONITOR":
            product={"checkpoint_status":state["status"],
                     "recorded_roles":len(rows),
                     "veto_roles":[r["role"] for r in rows if r["status"]=="FIXTURE_VETO"],
                     "skipped_roles":[r["role"] for r in rows if r["status"]=="NOT_ROUTED"],
                     "cancelled":event["status"]=="FIXTURE_CANCELLED"}
            invoked+=1
        elif event["status"]=="NOT_ROUTED":
            product=None
        else:
            if any(parent["status"]!="DESIGN_ROUTED" for parent in parents.values()):
                raise ValueError("vetoed parent cannot invoke adapter")
            product=ADAPTERS[role](scenario,{name:row["output"] for name,row in parents.items()})
            invoked+=1
            veto=(role=="MARKET_INTELLIGENCE" and not product["complete"]
                  or role in ("VALIDATION","RISK") and product["decision"]=="VETO")
            if veto!=(event["status"]=="FIXTURE_VETO"):
                raise ValueError("adapter decision disagrees with route")
        validate_output(role,event["action"],scenario,event["status"],product,
                        prior=rows,checkpoint_status=state["status"])
        body={"sequence":event["seq"],"role":role,"action":contract.action,
              "product":contract.product,"status":event["status"],"task_sha256":task_id,
              "route_receipt_sha256":event["sha256"],
              "input_output_sha256":{name:row["sha256"] for name,row in parents.items()},
              "output":product,"previous":previous}
        previous=digest(body)
        row=dict(body,sha256=previous)
        rows.append(row)
        outputs[role]=row
    result={"classification":CLASSIFICATION,"task_sha256":task_id,
            "checkpoint_sha256":state["sha256"],"checkpoint_status":state["status"],
            "outputs":rows,"head":previous,"fixture_adapter_invocations":invoked,
            "model_calls":0,"economic_evaluations":0,"real_orders":0,
            "holdout_accessed":False,"production_admission":False,"promotion":"BLOCKED"}
    return dict(result,sha256=digest(result))

def verify_outputs(state,report):
    expected=run(state)
    if type(report) is not dict or canonical(report)!=canonical(expected):
        raise ValueError("adapter report differs from reference")
    return expected

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("checkpoint",type=Path)
    p.add_argument("--sha256",required=True)
    a=p.parse_args()
    print(canonical(run(verify(a.checkpoint,a.sha256))))

if __name__=="__main__":
    main()
