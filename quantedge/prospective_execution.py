"""Prospective execution accounting and alignment fixtures; no backtest engine."""
import argparse
import json
from .experiment_registry import digest
from .prospective_design import candidate
from .prospective_data import contract as data_contract
from .prospective_risk import policy as risk_policy

COSTS=(10,20,40)
POLICIES=("candidate","cash","buy_and_hold")
GRID=(25,26,27,28)
BASIS=10000
MAX_UNITS=1000000

def contract():
    body={"classification":"UNAPPROVED_CAUSAL_EXECUTION_DESIGN",
          "candidate_sha256":candidate()["sha256"],
          "data_contract_sha256":data_contract()["sha256"],
          "separate_portfolio_policy_sha256":risk_policy()["sha256"],
          "scope":"PER_ASSET_RESEARCH_DESIGN_NOT_COMBINED_PORTFOLIO",
          "decision":"completed_and_observed_inputs_by_boundary_t",
          "fill":"fixed_next_hour_open_t_plus_1_if_eligible",
          "entry":"affordable_quantity_including_all_in_cost",
          "exit":"same_predeclared_terminal_boundary_for_all_policies",
          "cost_bps":list(COSTS),
          "cost_accounting":"one_way_notional_cost_once_no_double_count",
          "cash_yield":"zero_assumption",
          "benchmarks":["cash","buy_and_hold"],
          "initial_equity":"identical_normalized_cash_per_policy",
          "valuation":"common_boundary_mark_after_applicable_costs",
          "return_definition":"V_t_over_V_previous_minus_one_positive_denominator",
          "missing_or_invalid_observation":"HALT_NO_RETRY_NO_IMPUTATION",
          "comparison":"exact_common_grid_no_selective_row_dropping",
          "analysis_plan":{"economic_slots":18,"paired_diagnostics":24,
                           "block_hours":[24,168],"draws":1999,"seed":17,
                           "multiplicity":"global_Holm_family",
                           "confirmatory_inference":False},
          "unresolved":["exact_fill_feasibility_and_actual_availability",
                        "asset_precision_and_affordable_quantity",
                        "terminal_boundary_and_window_approval",
                        "market_friction_and_liquidity",
                        "statistical_design_review",
                        "independent_admission"],
          "development_window":None,"evaluation_window":None,
          "real_data_acquired":False,"execution_authorized":False,
          "new_attempts_authorized":0,"research_admission":False,
          "production_admission":False,"release_authorized":False,"promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def integer(v,minimum=0,maximum=MAX_UNITS):
    if type(v) is not int or not minimum<=v<=maximum:
        raise ValueError("bounded abstract integer required")
    return v

def review_event(side,cash,held,quantity,unit_value,cost_bps,fill_hour,*,observation_ok=True):
    """One abstract accounting identity; no signal, price series or fill engine."""
    if type(side) is not str or side not in ("BUY","SELL","NONE"):
        raise ValueError("unknown fixture event")
    for v in (cash,held,quantity):
        integer(v)
    integer(unit_value,1,1000)
    if type(cost_bps) is not int or cost_bps not in COSTS:
        raise ValueError("unreviewed cost scenario")
    integer(fill_hour,0,100)
    if type(observation_ok) is not bool:
        raise ValueError("boolean observation fixture required")
    if (side=="NONE")!=(quantity==0):
        raise ValueError("invalid fixture quantity")
    notional=quantity*unit_value
    if notional>MAX_UNITS:
        raise ValueError("fixture notional exceeds bound")
    cost=(notional*cost_bps+BASIS-1)//BASIS
    reasons=[]
    if not observation_ok: reasons.append("OBSERVATION_VETO")
    if fill_hour!=26: reasons.append("EXECUTION_BOUNDARY_MISMATCH")
    if side=="BUY" and cash<notional+cost: reasons.append("INSUFFICIENT_FIXTURE_CASH")
    if side=="SELL" and quantity>held: reasons.append("INSUFFICIENT_FIXTURE_HOLDING")
    cash_after,held_after=cash,held
    if not reasons:
        if side=="BUY":
            cash_after-=notional+cost
            held_after+=quantity
        elif side=="SELL":
            cash_after+=notional-cost
            held_after-=quantity
    before=cash+held*unit_value
    after=cash_after+held_after*unit_value
    applied_cost=0 if reasons else cost
    if after!=before-applied_cost or cash_after<0 or held_after<0:
        raise RuntimeError("abstract accounting invariant failed")
    body={"classification":"SINGLE_ABSTRACT_ACCOUNTING_REVIEW_ONLY",
          "contract_sha256":contract()["sha256"],"side":side,
          "before":{"cash":cash,"holding":held,"marked_units":before},
          "after":{"cash":cash_after,"holding":held_after,"marked_units":after},
          "quantity":quantity,"unit_value":unit_value,"cost_bps":cost_bps,
          "notional":notional,"illustrative_cost":cost,"applied_fixture_cost":applied_cost,
          "fill_hour":fill_hour,"observation_ok":observation_ok,"reasons":reasons,
          "status":"BLOCKED" if reasons else "FIXTURE_ACCOUNTING_ACCEPTED",
          "fill_created":False,"execution_authorized":False,
          "economic_evaluations":0,"real_orders":0}
    return dict(body,sha256=digest(body))

def review_alignment(grids):
    """Compare only fixed relative-hour labels, never actual returns."""
    if type(grids) is not dict or set(grids)!=set(POLICIES):
        raise ValueError("exact policy inventory required")
    for grid in grids.values():
        if type(grid) is not tuple or len(grid)>len(GRID):
            raise ValueError("bounded fixture grid required")
        for value in grid:
            integer(value,0,100)
    mismatched=[p for p in POLICIES if grids[p]!=GRID]
    body={"classification":"FABRICATED_BENCHMARK_ALIGNMENT_ONLY",
          "contract_sha256":contract()["sha256"],
          "grids":{p:list(grids[p]) for p in POLICIES},
          "mismatched_policies":mismatched,
          "status":"BLOCKED" if mismatched else "FIXTURE_ALIGNMENT_ACCEPTED",
          "returns_computed":False,"economic_evaluations":0,"real_orders":0}
    return dict(body,sha256=digest(body))

def qualification():
    base=dict(side="BUY",cash=1004,held=0,quantity=10,unit_value=100,cost_bps=40,fill_hour=26)
    cases=[]
    for bps,cost in ((10,1),(20,2),(40,4)):
        cases.append(("buy_"+str(bps),dict(cost_bps=bps),None,cost))
    cases.extend([
        ("sell",dict(side="SELL",cash=0,held=10),None,4),
        ("cash_only",dict(side="NONE",quantity=0),None,0),
        ("rounded_cost",dict(quantity=1,unit_value=1,cost_bps=10),None,1),
        ("cash_short",dict(cash=1003),"INSUFFICIENT_FIXTURE_CASH",0),
        ("oversell",dict(side="SELL",held=9),"INSUFFICIENT_FIXTURE_HOLDING",0),
        ("same_boundary",dict(fill_hour=25),"EXECUTION_BOUNDARY_MISMATCH",0),
        ("late_boundary",dict(fill_hour=27),"EXECUTION_BOUNDARY_MISMATCH",0),
        ("missing_observation",dict(observation_ok=False),"OBSERVATION_VETO",0)])
    results=[]
    for name,changes,reason,cost in cases:
        r=review_event(**(base|changes))
        if (r["status"]!=("BLOCKED" if reason else "FIXTURE_ACCOUNTING_ACCEPTED")
                or (reason and reason not in r["reasons"]) or r["applied_fixture_cost"]!=cost
                or (reason and r["before"]!=r["after"])):
            raise RuntimeError("accounting fixture mismatch: "+name)
        results.append(dict(case=name,result=r))
    aligned=dict.fromkeys(POLICIES,GRID)
    align_cases=[("aligned",{},None),("missing",{"cash":GRID[:-1]},"cash"),
                 ("duplicate",{"candidate":(25,26,27,27)},"candidate"),
                 ("reordered",{"buy_and_hold":(25,27,26,28)},"buy_and_hold"),
                 ("shifted",{"cash":(26,27,28,29)},"cash")]
    alignment=[]
    for name,changes,expected in align_cases:
        r=review_alignment(aligned|changes)
        if r["mismatched_policies"]!=([expected] if expected else []):
            raise RuntimeError("alignment fixture mismatch: "+name)
        alignment.append(dict(case=name,result=r))
    body={"classification":"CAUSAL_EXECUTION_FIXTURE_QUALIFICATION_ONLY",
          "contract_sha256":contract()["sha256"],"accounting_cases":results,
          "alignment_cases":alignment,"status":"PASS_DESIGN_FIXTURES_ONLY",
          "model_calls":0,"actual_api_spend":0,"economic_evaluations":0,"real_orders":0,
          "research_admission":False,"production_admission":False,
          "release_authorized":False,"promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--qualification",action="store_true")
    a=p.parse_args()
    print(json.dumps(qualification() if a.qualification else contract(),sort_keys=True))

if __name__=="__main__":
    main()
