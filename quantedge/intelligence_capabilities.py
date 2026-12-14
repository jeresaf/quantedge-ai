"""Fail-closed value contracts for the fixed specialist fixture protocol.

These are application-level checks, not a sandbox for arbitrary Python code.
"""
from .intelligence_architecture import authorize_design,SCENARIOS,ROLES,STOP_AT

FIELDS=("input_identity","review_rule","stop_condition")
PROPOSAL="check_fabricated_sequence_consistency"
NAMES=tuple(r.name for r in ROLES)
VETO_ROLES=tuple(STOP_AT.values())

def exact(value,expected):
    if type(value) is not type(expected):
        return False
    if type(expected) is dict:
        return value.keys()==expected.keys() and all(exact(value[k],v) for k,v in expected.items())
    if type(expected) is list:
        return len(value)==len(expected) and all(exact(a,b) for a,b in zip(value,expected))
    return value==expected

def require(condition,message):
    if not condition:
        raise PermissionError(message)

def expected_product(role,scenario,prior=(),checkpoint_status=None):
    """Independent finite value allowlist for the reviewed fixture vocabulary."""
    require(type(scenario) is str and scenario in SCENARIOS,"unknown fixture scenario")
    incomplete=scenario=="validation_veto"
    gap=scenario=="data_gap"
    risk=scenario=="risk_veto"
    products={
        "SUPERVISOR":{"fixture":"fabricated-observation-v1","mode":"DESIGN_ONLY",
                      "external_data_allowed":False,"execution_allowed":False},
        "MARKET_INTELLIGENCE":{"fixture":"fabricated-observation-v1","observation_slots":3,
                               "present_slots":2 if gap else 3,"complete":not gap},
        "RESEARCH":{"proposal":PROPOSAL,"observation_complete":True,"evaluation_performed":False},
        "STRATEGY":{"design":"fixture_consistency_check","proposal":PROPOSAL,
                    "required_fields":list(FIELDS),"specified_fields":list(FIELDS[:2] if incomplete else FIELDS),
                    "executable":False},
        "VALIDATION":{"missing_fields":["stop_condition"] if incomplete else [],
                      "design_complete":not incomplete,"decision":"VETO" if incomplete else "DESIGN_ACCEPTED",
                      "statistical_test_performed":False},
        "RISK":{"fixture_work_items":4 if risk else 2,"fixture_limit":3,
                "decision":"VETO" if risk else "DESIGN_ACCEPTED","financial_risk_assessed":False},
        "PORTFOLIO":{"design":"abstract_fixture_slots","slots":2,"capital_allocated":False},
        "EXECUTION":{"design":"describe_only","slots":2,"simulation_performed":False,"orders_created":False},
        "LEARNING":{"followup":"review_fixture_design_completeness","simulation_performed":False,
                    "new_evaluation_authorized":False},
    }
    if role=="MONITOR":
        require(checkpoint_status in ("CANCELLED","ROUTE_BLOCKED","DESIGN_ROUTE_COMPLETE"),
                "monitor requires terminal fixture")
        return {"checkpoint_status":checkpoint_status,"recorded_roles":len(prior),
                "veto_roles":[r["role"] for r in prior if r["status"]=="FIXTURE_VETO"],
                "skipped_roles":[r["role"] for r in prior if r["status"]=="NOT_ROUTED"],
                "cancelled":checkpoint_status=="CANCELLED"}
    require(role in products,"unknown specialist role")
    return products[role]

def expected_status(role,scenario):
    stop=STOP_AT.get(scenario)
    if role==stop:
        return "FIXTURE_VETO"
    if stop and NAMES.index(role)>NAMES.index(stop):
        return "NOT_ROUTED"
    return "DESIGN_ROUTED"

def validate_output(role,action,scenario,status,product,*,prior=(),checkpoint_status=None):
    authorize_design(role,action)
    require(type(scenario) is str and scenario in SCENARIOS,"unknown fixture scenario")
    if role=="MONITOR":
        expected="FIXTURE_CANCELLED" if checkpoint_status=="CANCELLED" else "DESIGN_ROUTED"
        require(status==expected,"monitor status denied")
    else:
        require(status==expected_status(role,scenario),"role status denied")
    expected=None if status=="NOT_ROUTED" else expected_product(role,scenario,prior,checkpoint_status)
    require(exact(product,expected),"specialist output violates fixed capability contract: "+role)
    return product

def authorize_inputs(event,scenario,parents,prior,checkpoint_status):
    role=event["role"]
    contract=authorize_design(role,event["action"])
    require(type(scenario) is str and scenario in SCENARIOS,"unknown fixture scenario")
    require(event["product"]==contract.product,"product capability denied")
    require(type(parents) is dict,"invalid parent mapping")
    required=set(r["role"] for r in prior) if role=="MONITOR" else set(contract.requires)
    require(set(parents)==required and set(event["input_receipts"])==required,
            "dependency capability denied")
    seen={r["role"]:r for r in prior}
    for name,parent in parents.items():
        require(name in seen and exact(parent,seen[name]),"parent not in verified prefix")
        require(parent["role"]==name and parent["route_receipt_sha256"]==event["input_receipts"][name],
                "parent receipt mismatch")
        validate_output(name,parent["action"],scenario,parent["status"],parent["output"])
    if role=="MONITOR":
        require(checkpoint_status in ("CANCELLED","ROUTE_BLOCKED","DESIGN_ROUTE_COMPLETE"),
                "monitor requires terminal fixture")
        require(event["status"]==("FIXTURE_CANCELLED" if checkpoint_status=="CANCELLED" else "DESIGN_ROUTED"),
                "monitor status denied")
    else:
        require(event["status"]==expected_status(role,scenario),"role status denied")
        if event["status"]!="NOT_ROUTED":
            require(all(r["status"]=="DESIGN_ROUTED" for r in parents.values()),
                    "vetoed dependency cannot invoke adapter")
    return contract
