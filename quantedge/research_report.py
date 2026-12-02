"""Diagnostics derived from retained training/evaluation outcomes, not new backtests."""
from decimal import Decimal as D, Context, localcontext
from dataclasses import asdict
from math import isfinite
from .experiment_registry import digest
from .stat_diagnostics import deflated_sharpe,pbo,path_stress,sample,sharpe
from .qualification import assess

def returns(payload):
    with localcontext(Context(prec=40)):
        prev=D(payload["initial"]);out=[]
        for v in payload["equity_curve"]:
            x=D(v)
            if not prev.is_finite() or not x.is_finite() or prev<=0 or x<=0:
                raise ValueError("invalid retained equity")
            out.append(x/prev-1);prev=x
        return out

def optional(call):
    try:
        return call()
    except (ValueError,ArithmeticError) as exc:
        return {"status":"UNAVAILABLE","reason":str(exc)}

def describe(registry,identity):
    saved=registry.inspect(identity)
    if saved["status"]!="COMPLETE" or not saved["summary"] or any(t["status"]!="OK" for t in saved["trials"]):
        raise ValueError("complete retained campaign required")
    summary=saved["summary"]
    result=[]
    for fold in summary["folds"]:
        i=fold["fold"]; prefix=str(i)+":"
        train=[t for t in saved["trials"] if t["label"].startswith(prefix+"train:")]
        train.sort(key=lambda t:int(t["label"].split(":")[-1]))
        test=[t for t in saved["trials"] if t["label"]==prefix+"test"]
        stress=[t for t in saved["trials"] if t["label"]==prefix+"stress"]
        if len(test)!=1 or len(stress)!=1 or not train or [t["label"] for t in train]!=[prefix+"train:"+str(j) for j in range(len(train))] or not 0<=fold["winner_index"]<len(train):
            raise ValueError("incomplete fold evidence")
        winner=fold["winner_index"];series={t["label"]:returns(t["payload"]) for t in train}
        selected=train[winner]["label"]
        n=len(series[selected])
        blocks=next((b for b in (8,6,4) if n%b==0 and n//b>=4),None)
        def dsr():
            family=[sharpe(sample(x)) for x in series.values()]
            return deflated_sharpe(series[selected],family,effective_trials=len(family))
        # Compare already registered same-family neighboring lookbacks, not post-hoc new trials.
        h=train[winner]["input"]["hypothesis"];center=D(train[winner]["payload"]["equity_metrics"]["total_return"])
        neighbors=[]
        for j,t in enumerate(train):
            other=t["input"]["hypothesis"]
            if j!=winner and other["family"]==h["family"] and other["threshold"]==h["threshold"] and abs(other["window"]-h["window"])<=max(1,h["window"]//4):
                neighbors.append({"window":other["window"],"return":t["payload"]["equity_metrics"]["total_return"]})
        with localcontext(Context(prec=40)):
            robustness={"status":"DESCRIPTIVE_TRAINING_ONLY" if neighbors else "UNAVAILABLE",
                        "center_return":str(center),"neighbors":neighbors,
                        "worst_neighbor_return":str(min(D(x["return"]) for x in neighbors)) if neighbors else None}
        oos=returns(test[0]["payload"])
        result.append({"fold":i,"training_dsr":optional(dsr),
                       "training_pbo":optional(lambda:pbo(series,blocks)) if blocks else {"status":"UNAVAILABLE","reason":"no admissible equal blocks"},
                       "training_parameter_neighbors":robustness,
                       "oos_path_stress":optional(lambda:path_stress(oos, min(4,len(oos)//4),draws=200,seed=i)),
                       "oos_return":test[0]["payload"]["equity_metrics"]["total_return"],
                       "double_cost_return":stress[0]["payload"]["equity_metrics"]["total_return"]})
    out={"campaign_id":identity,"status":"EXPLORATORY_ONLY","folds":result,
         "attempts_reused":len(saved["trials"]),"additional_backtests":0,
         "dsr_assumption":"all supplied training trials treated as independent; unverified",
         "qualification":assess([]),"promotion":"BLOCKED"}
    out["report_sha256"]=digest(out)
    return out
