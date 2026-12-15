"""Prospective portfolio risk arithmetic, on abstract units only."""
import argparse
import json
from .experiment_registry import digest
from .prospective_design import candidate
from .prospective_data import ASSETS, contract

BASIS=10000
AGGREGATE=1000
CONCENTRATION=600
COST_BPS=40
LOSS_LIMITS={"daily":100,"weekly":300,"drawdown":1000}
MAX_UNITS=1000000

def policy():
    body={"classification":"UNAPPROVED_PORTFOLIO_RISK_DESIGN",
          "candidate_sha256":candidate()["sha256"],
          "data_contract_sha256":contract()["sha256"],
          "assets":list(ASSETS),"abstract_reference_units":BASIS,
          "aggregate_limit_bps":AGGREGATE,"asset_limit_bps":CONCENTRATION,
          "loss_limits_bps":dict(LOSS_LIMITS),"illustrative_cost_bps":COST_BPS,
          "scope":"SEPARATE_PORTFOLIO_DESIGN_NOT_PER_ASSET_RESEARCH_EVALUATION",
          "pending_buys_counted":True,"pending_sale_proceeds_counted":False,
          "shorting_allowed":False,"leverage_allowed":False,
          "auto_liquidation":False,"auto_resume":False,
          "future_requirements":["independent_limit_approval","marked_equity_and_loss_provenance",
             "liquidity_and_gap_risk","atomic_reservations_and_reconciliation",
             "approved_fill_and_cost_model","independent_admission"],
          "capital_allocated":False,"execution_authorized":False,
          "research_admission":False,"production_admission":False,
          "release_authorized":False,"promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def integer(value,maximum=MAX_UNITS):
    if type(value) is not int or not 0<=value<=maximum:
        raise ValueError("bounded nonnegative integer fixture required")
    return value

def quantities(values):
    if type(values) is not dict or set(values)!=set(ASSETS):
        raise ValueError("exact fixture asset inventory required")
    return {asset:integer(values[asset]) for asset in ASSETS}

def fee_allowance(units):
    return (units*COST_BPS+BASIS-1)//BASIS

def review(held,pending,proposed,cash,losses,*,data_ok=True,validation_ok=True,suspended=False):
    """Pure hypothetical buy-exposure review, not an allocation or order."""
    held,pending,proposed=map(quantities,(held,pending,proposed))
    cash=integer(cash)
    if type(losses) is not dict or set(losses)!=set(LOSS_LIMITS):
        raise ValueError("exact loss fixture inventory required")
    losses={k:integer(v,BASIS) for k,v in losses.items()}
    if any(type(v) is not bool for v in (data_ok,validation_ok,suspended)):
        raise ValueError("boolean fixture status required")
    projected={a:held[a]+pending[a]+proposed[a] for a in ASSETS}
    gross=sum(projected.values())
    # Ceiling-rounded illustrative allowance per asset and reservation bucket.
    reserve=sum(v+fee_allowance(v) for group in (pending,proposed) for v in group.values())
    reasons=[]
    if not data_ok: reasons.append("DATA_VETO")
    if not validation_ok: reasons.append("VALIDATION_VETO")
    if suspended: reasons.append("SUSPENDED")
    for k,limit in LOSS_LIMITS.items():
        if losses[k]>=limit: reasons.append(k.upper()+"_LOSS_LIMIT")
    if gross>AGGREGATE: reasons.append("AGGREGATE_EXPOSURE_LIMIT")
    if any(v>CONCENTRATION for v in projected.values()): reasons.append("ASSET_CONCENTRATION_LIMIT")
    if reserve>cash: reasons.append("INSUFFICIENT_FIXTURE_CASH")
    body={"classification":"HYPOTHETICAL_PORTFOLIO_RISK_REVIEW_ONLY",
          "policy_sha256":policy()["sha256"],"held":held,"pending":pending,"proposed":proposed,
          "cash":cash,"losses_bps":losses,"data_ok":data_ok,"validation_ok":validation_ok,
          "suspended":suspended,"projected_exposure_units":projected,"gross_units":gross,
          "cash_reservation_units":reserve,"reasons":sorted(reasons),
          "status":"BLOCKED" if reasons else "FIXTURE_RISK_ARITHMETIC_ACCEPTED",
          "reservation_created":False,"capital_allocated":False,"execution_authorized":False,
          "economic_evaluations":0,"real_orders":0,"research_admission":False,
          "production_admission":False,"release_authorized":False}
    return dict(body,sha256=digest(body))

def qualification():
    def pair(a,b): return dict(zip(ASSETS,(a,b)))
    zero=pair(0,0)
    losses=dict.fromkeys(LOSS_LIMITS,0)
    base=dict(held=pair(200,100),pending=pair(100,100),proposed=pair(300,200),
              cash=1000,losses=losses)
    cases=[("exact_exposure_boundary",{},None),
           ("cash_only",dict(held=zero,pending=zero,proposed=zero,cash=0),None),
           ("aggregate_over",dict(proposed=pair(300,201)),"AGGREGATE_EXPOSURE_LIMIT"),
           ("asset_over",dict(proposed=pair(301,199)),"ASSET_CONCENTRATION_LIMIT"),
           ("cash_short",dict(cash=702),"INSUFFICIENT_FIXTURE_CASH"),
           ("exact_cash",dict(cash=705),None),
           ("data_veto",dict(data_ok=False),"DATA_VETO"),
           ("validation_veto",dict(validation_ok=False),"VALIDATION_VETO"),
           ("suspended",dict(suspended=True),"SUSPENDED")]
    for k,v in LOSS_LIMITS.items():
        cases.append((k+"_boundary",dict(losses=dict(losses,**{k:v})),k.upper()+"_LOSS_LIMIT"))
    results=[]
    for name,changes,reason in cases:
        r=review(**(base|changes))
        if (r["status"]!=("BLOCKED" if reason else "FIXTURE_RISK_ARITHMETIC_ACCEPTED")
                or (reason and reason not in r["reasons"])):
            raise RuntimeError("risk fixture mismatch: "+name)
        results.append(dict(case=name,result=r))
    body={"classification":"PORTFOLIO_RISK_FIXTURE_QUALIFICATION_ONLY",
          "policy_sha256":policy()["sha256"],"cases":results,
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
