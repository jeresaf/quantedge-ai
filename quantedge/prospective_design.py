"""Prospective design contracts only; no strategy execution or admission."""
import argparse
import json
from .experiment_registry import digest
from .intelligence_architecture import architecture, rehearse

BASELINE="723e5e0c166212b593a8b9e8f1a1f4cc7c0cfe8b"

def candidate():
    # One unapproved hypothesis, chosen by design rather than a performance run.
    body={
        "classification":"UNAPPROVED_CANDIDATE_SPECIFICATION",
        "identity":"QE-P13-01-24H-DIRECTION-V1",
        "assets":["BTCUSDT","ETHUSDT"],
        "interval":"1h",
        "policy":"per_asset_long_or_cash",
        "feature":"close_of_bar_opening_t_minus_1_vs_close_of_bar_opening_t_minus_25",
        "rule":"positive_difference_long_otherwise_cash",
        "warmup_completed_bars":25,
        "decision":"hour_boundary_t_after_verified_input_availability",
        "execution":"no_earlier_than_next_hour_boundary_t_plus_1",
        "position":"unlevered_unit_fraction_or_zero",
        "missing_data":"halt_and_record_no_retry",
        "cost_bps":[10,20,40],
        "benchmarks":["cash","buy_and_hold"],
        "parameter_search_allowed":False,
        "development_window":None,
        "evaluation_window":None,
        "candidate_approved":False,
        "economic_evaluations":0,
        "execution_authorized":False
    }
    return dict(body,sha256=digest(body))

def design():
    a=architecture()
    c=candidate()
    roles=[
        ("SUPERVISOR","bound_scope_and_require_review"),
        ("MARKET_INTELLIGENCE","draft_input_availability_contract"),
        ("RESEARCH","document_fixed_hypothesis"),
        ("STRATEGY","record_candidate_specification"),
        ("VALIDATION","review_causality_benchmarks_and_budget"),
        ("RISK","review_unlevered_exposure_and_stop_conditions"),
        ("PORTFOLIO","describe_per_asset_allocation"),
        ("EXECUTION","describe_delayed_execution_and_costs"),
        ("LEARNING","record_future_review_questions_no_tuning"),
        ("MONITOR","record_missing_evidence_and_vetoes")
    ]
    if [r[0] for r in roles]!=[r["name"] for r in a["roles"]]:
        raise ValueError("role contract drift")
    body={
        "classification":"PROSPECTIVE_DESIGN_ONLY",
        "baseline":BASELINE,
        "architecture_sha256":a["sha256"],
        "candidate":c,
        "role_responsibilities":[{"role":r,"responsibility":d} for r,d in roles],
        "proposed_evaluation_slots":18,
        "proposed_comparison_slots":24,
        "review_required":["candidate_and_causal_design","unseen_data_and_provenance",
            "execution_cost_and_statistical_design","independent_budget","holdout_custody",
            "security_disposition","independent_admission"],
        "provider":{"mode":"offline_fixture_only","external_calls":0,"actual_api_spend":0},
        "research_admission":False,"production_admission":False,"release_authorized":False,
        "holdout_release_authorized":False,"new_attempts_authorized":0,
        "economic_evaluations":0,"real_orders":0,"promotion":"BLOCKED"
    }
    return dict(body,sha256=digest(body))

def timing_review(decision,closes,available,execution):
    """Relative fabricated integer hour boundaries, no data values or timestamps."""
    if type(decision) is not int or decision!=25 or type(execution) is not int:
        raise ValueError("fixed relative fixture required")
    if type(closes) is not tuple or type(available) is not tuple:
        raise ValueError("fixed tuple contract required")
    if len(closes)>25 or len(available)>25 or any(type(x) is not int or not 0<=x<=100
                                                  for x in closes+available):
        raise ValueError("bounded integer fixture required")
    reasons=[]
    # Fixture bars open at hours 0..24 and close at boundaries 1..25.
    if closes!=tuple(range(1,26)) or len(available)!=25:
        reasons.append("INCOMPLETE_OR_NONCONTIGUOUS_INPUT")
    elif any(a<c or a>decision for c,a in zip(closes,available)):
        reasons.append("INVALID_OR_LATE_AVAILABILITY")
    if execution!=decision+1:
        reasons.append("EXECUTION_BOUNDARY_MISMATCH")
    return {"classification":"FABRICATED_TIMING_CONTRACT_ONLY",
            "status":"BLOCKED" if reasons else "FIXTURE_TIMING_ACCEPTED",
            "reasons":reasons,"execution_authorized":False,
            "economic_evaluations":0,"real_orders":0}

def qualification():
    full=tuple(range(1,26))
    cases=[
        ("nominal",full,full,26,"FIXTURE_TIMING_ACCEPTED"),
        ("missing_bar",full[:-1],full[:-1],26,"BLOCKED"),
        ("duplicate_bar",full[:-1]+(24,),full,26,"BLOCKED"),
        ("late_input",full,full[:-1]+(26,),26,"BLOCKED"),
        ("early_availability",full,full[:-1]+(24,),26,"BLOCKED"),
        ("same_boundary_execution",full,full,25,"BLOCKED"),
        ("late_execution",full,full,27,"BLOCKED"),
    ]
    results=[]
    for name,c,a,e,expected in cases:
        row=timing_review(25,c,a,e)
        if row["status"]!=expected or row["execution_authorized"] is not False:
            raise RuntimeError("timing fixture mismatch")
        results.append(dict(row,case=name))
    routes=[]
    for scenario in ("nominal","data_gap","validation_veto","risk_veto"):
        r=rehearse(scenario)
        expected="DESIGN_ROUTE_COMPLETE" if scenario=="nominal" else "ROUTE_BLOCKED"
        if r["outcome"]!=expected or r["model_calls"] or r["economic_evaluations"] or r["real_orders"]:
            raise RuntimeError("routing fixture mismatch")
        routes.append({"scenario":scenario,"outcome":r["outcome"],"sha256":r["sha256"]})
    body={"classification":"PROSPECTIVE_DESIGN_FIXTURE_REVIEW_ONLY",
          "design_sha256":design()["sha256"],"timing_cases":results,"routes":routes,
          "status":"PASS_DESIGN_FIXTURES_ONLY","actual_api_spend":0,"model_calls":0,
          "economic_evaluations":0,"real_orders":0,"research_admission":False,
          "production_admission":False,"release_authorized":False,"promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--qualification",action="store_true")
    args=p.parse_args()
    print(json.dumps(qualification() if args.qualification else design(),sort_keys=True))

if __name__=="__main__":
    main()
