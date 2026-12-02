"""Fixed alternative-input ablation; exploratory, no trading authorization."""
from collections import deque
from datetime import date,timedelta
from decimal import Decimal as D,Context,localcontext
from pathlib import Path
from hashlib import sha256
from .funding_data import FundingMonth,features,verify
from .monthly_data import selection,replay,next_month
from .research_lab import Hypothesis,_evaluate
from .edge_study import COSTS,STRESS,compact
from .benchmarks import benchmark
from .validation import block_interval
from .experiment_registry import digest

FAMILY=("price_only","price_flow","price_funding","price_flow_funding","negative_funding_flow")
H=Hypothesis("trend",24)
BLOCKS=(24,168)
DRAWS=200
BUDGET=3*len(FAMILY)+2

def signals(bars,events,variant):
    """Price trend vs prior 24 closes; trailing six completed flow observations.
    Funding gates use settled rates only, with the adapter's assumed availability.
    A missing required input means a cash target, never imputation.
    """
    if variant not in FAMILY: raise ValueError("unknown ablation variant")
    history=deque(maxlen=24);flow=deque(maxlen=6)
    for b,row in zip(bars,features(bars,events),strict=True):
        flow.append(row["taker_base_imbalance"])
        with localcontext(Context(prec=40)):
            trend=len(history)==24 and b.close>sum(history)/24
            positive_flow=len(flow)==6 and all(v is not None for v in flow) and sum(flow)/6>D(".05")
            funding=row["funding_rate"]
            low_funding=funding is not None and funding<=D(".0001")
            negative_funding=funding is not None and funding<0
            if variant=="price_only": target=trend
            elif variant=="price_flow": target=trend and positive_flow
            elif variant=="price_funding": target=trend and low_funding
            elif variant=="price_flow_funding": target=trend and positive_flow and low_funding
            else: target=len(history)==24 and negative_funding and positive_flow
        history.append(b.close)
        yield bool(target)

def returns(r):
    with localcontext(Context(prec=40)):
        prev=r["initial"];out=[]
        for e in r["equity_curve"]:
            out.append(e/prev-1);prev=e
        return out

def paired(a,b):
    if len(a)!=len(b) or len(a)<672: raise ValueError("paired series inadequate or misaligned")
    with localcontext(Context(prec=40)):
        d=[x-y for x,y in zip(a,b)]
        return {"classification":"PAIRED_EXPLORATORY_NOT_MULTIPLICITY_ADJUSTED",
                "blocks":[block_interval(d,k,draws=DRAWS,seed=17) for k in BLOCKS],
                "difference_sha256":digest(d)}
    
def compare(spot,funding,reg,symbol,start,train_end,test_start,end,holdout_start,holdout_end,funding_pins):
    reg.require_admission()
    if not start<=train_end<test_start<=end<holdout_start<=holdout_end or next_month(train_end)!=test_start or next_month(end)>holdout_start:
        raise ValueError("invalid chronology")
    tr=selection(spot,symbol,"1h",start,train_end);te=selection(spot,symbol,"1h",test_start,end)
    if tuple(m for m,_ in funding_pins)!=tuple(m for m,_ in (*tr,*te)):
        raise ValueError("funding and spot coverage mismatch")
    plan={"kind":"funding-flow-ablation-v1","symbol":symbol,"training_pins":tr,"evaluation_pins":te,
          "funding_pins":funding_pins,"family":FAMILY,"thresholds":{"price_window":24,"flow_window":6,"flow_min":"0.05","funding_max":"0.0001"},
          "normal_costs":vars(COSTS),"stress_costs":vars(STRESS),"paired_blocks":BLOCKS,"draws":DRAWS,
          "selection":"training net marked-equity return only; fixed order tie-break",
          "classification":"PREVIOUSLY_EXAMINED_EXPLORATORY",
          "code_sha256":{p:sha256((Path(__file__).parent/p).read_bytes()).hexdigest() for p in
          ("flow_study.py","funding_data.py","monthly_data.py","market_data.py","research_lab.py","edge_study.py","quant_math.py","benchmarks.py","validation.py")}}
    cid=reg.register(plan,BUDGET,scope=(symbol,start,next_month(end)-timedelta(days=1),holdout_start,holdout_end))
    reg.claim(cid)
    def trial(label,metadata,call):
        seq=reg.begin(cid,label,metadata)
        try: result=call()
        except Exception as e:
            reg.finish(cid,seq,"FAILED",{"type":type(e).__name__});raise
        reg.finish(cid,seq,"OK",result);return result
    try:
        train=tuple(replay(spot,symbol,"1h",tr));test=tuple(replay(spot,symbol,"1h",te))
        events={m:verify(funding,FundingMonth(symbol,date.fromisoformat(m)),i) for m,i in funding_pins}
        train_events=tuple(e for m,_ in tr for e in events[m])
        test_events=tuple(e for m,_ in te for e in events[m])
        def coverage(bars,ev):
            rows=tuple(features(bars,ev))
            return {"bars":len(rows),"funding_available":sum(r["funding_rate"] is not None for r in rows),
                    "flow_available":sum(r["taker_base_imbalance"] is not None for r in rows)}
        cov={"train":coverage(train,train_events),"test":coverage(test,test_events)}
        def run(bars,ev,variant,cost):
            r=_evaluate(bars,H,cost,signal_factory=lambda bs,_:signals(bs,ev,variant))
            # Retain the actual aligned return vector for independent paired diagnostics.
            out=compact(r);out["bar_returns"]=returns(r)
            return out
        ts=[trial("train:"+v,{"variant":v},lambda v=v:run(train,train_events,v,COSTS)) for v in FAMILY]
        winner=max(range(len(FAMILY)),key=lambda j:(ts[j]["metrics"]["total_return"],-j))
        bench={tag:trial("benchmark:"+tag,vars(cost),lambda cost=cost:benchmark(test,cost)["metrics"]) for tag,cost in (("normal",COSTS),("stress",STRESS))}
        outcomes=[]
        for j,v in enumerate(FAMILY):
            row={"variant":v,"training":ts[j]}
            for tag,cost in (("normal",COSTS),("stress",STRESS)):
                row[tag]=trial("eval:"+v+":"+tag,{"variant":v,"costs":vars(cost)},lambda v=v,cost=cost:run(test,test_events,v,cost))
                if j: row[tag+"_paired_vs_price"]=paired(row[tag]["bar_returns"],outcomes[0][tag]["bar_returns"])
            row["descriptive_screen"]=(row["normal"]["metrics"]["total_return"]>max(D(0),bench["normal"]["total_return"])
                and row["stress"]["metrics"]["total_return"]>0 and row["normal"]["trades"]["trades"]>=100
                and row["normal"]["trades"]["net_expectancy"]>0)
            outcomes.append(row)
        # Full vectors reside in the trial ledger; avoid duplicating them in the summary.
        for row in outcomes:
            for tag in ("training","normal","stress"):
                row[tag]={k:v for k,v in row[tag].items() if k!="bar_returns"}
        result={"status":"EXPLORATORY_ONLY","campaign_id":cid,"symbol":symbol,"attempts":BUDGET,
                "coverage":cov,"training_selected":FAMILY[winner],"candidates":outcomes,"benchmarks":bench,
                "holdout_accessed":False,"promotion":"BLOCKED","qualification":"NO_CONFIRMATORY_INFERENCE",
                "limitations":"Assumed one-hour funding availability; funding rates per reported interval, not normalized. Cash reset at split, full modeled fills, no liquidation. Paired block percentiles are unadjusted exploratory diagnostics, not valid confirmatory p-values. All evaluation dates previously examined."}
        reg.close(cid,"COMPLETE",result);return result
    except Exception as e:
        reg.close(cid,"FAILED",{"type":type(e).__name__});raise
