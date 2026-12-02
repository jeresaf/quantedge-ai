"""Fixed exploratory economic research family. No deployment or holdout release."""
from dataclasses import asdict
from decimal import Decimal as D,Context,localcontext
from datetime import date,timedelta
from pathlib import Path
from hashlib import sha256
from random import Random
from .research_lab import Hypothesis,decisions,evaluate,_evaluate
from .quant_math import Costs
from .benchmarks import benchmark
from .validation import block_interval
from .monthly_data import selection,replay,next_month
from .experiment_registry import digest

CANDIDATES=tuple(Hypothesis(f,w) for f in ("trend","mean_reversion","breakout") for w in (24,72))+(Hypothesis("vol_reversion",24),Hypothesis("volume_breakout",24))
SEEDS=(17,43,89)
COSTS=Costs()
STRESS=Costs(**{k:v*2 for k,v in vars(COSTS).items()})
BUDGET=3*len(CANDIDATES)+2+2*len(SEEDS)

def markov_parameters(targets):
    """Fit transition frequencies on training decisions only."""
    xs=tuple(targets)
    if len(xs)<2 or any(type(x) is not bool for x in xs): raise ValueError("invalid training targets")
    result=[]
    for state in (False,True):
        pairs=[b for a,b in zip(xs,xs[1:]) if a==state]
        result.append((sum(b!=state for b in pairs),len(pairs)))
    return tuple(result)

def random_targets(n,params,seed,warmup):
    rng=Random(seed);state=False
    for i in range(n):
        if i>=warmup:
            changes,total=params[int(state)]
            if total and rng.randrange(total)<changes: state=not state
        yield state

def compact(r):
    with localcontext(Context(prec=40)):
        n=len(r["equity_curve"]);prev=r["initial"];returns=[]
        for x in r["equity_curve"]:
            returns.append(x/prev-1);prev=x
        return {"metrics":r["equity_metrics"],"trades":r["closed_trades"],"fees_paid":r["fees_paid"],
                "open_quantity":r["open_quantity"],"final_equity":r["final_equity"],
                "fills":len(r["fills"]),"bar_return_count":n,
                "bar_returns_sha256":digest(returns),"full_result_sha256":digest(r)}

def compare(root,symbol,train_start,train_end,test_start,test_end,holdout_start,holdout_end,reg,*,candidates=CANDIDATES,seeds=SEEDS):
    reg.require_admission()
    if next_month(train_end)!=test_start or next_month(test_end)>holdout_start or not train_start<=train_end<test_start<=test_end<holdout_start<=holdout_end:
        raise ValueError("invalid exploratory split")
    if tuple(candidates)!=CANDIDATES or tuple(seeds)!=SEEDS: raise ValueError("fixed family and control seeds required")
    tr=selection(root,symbol,"1h",train_start,train_end);te=selection(root,symbol,"1h",test_start,test_end)
    plan={"implementation":"edge-study-v1","symbol":symbol,"train_pins":tr,"evaluation_pins":te,
          "candidates":[asdict(h) for h in CANDIDATES],"control_seeds":SEEDS,"normal_costs":asdict(COSTS),
          "stress_costs":asdict(STRESS),"allocation":"0.10","selection":"highest training marked-equity return; stable order tie-break",
          "evaluation_classification":"PREVIOUSLY_EXAMINED_EXPLORATORY","holdout_accessed":False,
          "code_sha256":{p:sha256((Path(__file__).parent/p).read_bytes()).hexdigest() for p in
                         ("edge_study.py","research_lab.py","monthly_data.py","market_data.py","quant_math.py","benchmarks.py","validation.py")}}
    cid=reg.register(plan,BUDGET,scope=(symbol,train_start,next_month(test_end)-timedelta(days=1),holdout_start,holdout_end))
    reg.claim(cid)
    def trial(label,metadata,call):
        seq=reg.begin(cid,label,metadata)
        try: result=call()
        except Exception as exc:
            reg.finish(cid,seq,"FAILED",{"type":type(exc).__name__});raise
        reg.finish(cid,seq,"OK",result)
        return result
    try:
        train=tuple(replay(root,symbol,"1h",tr));test=tuple(replay(root,symbol,"1h",te))
        train_results=[]
        for j,h in enumerate(CANDIDATES):
            train_results.append(trial(f"train:{j}",asdict(h),lambda h=h:compact(evaluate(train,h,COSTS))))
        winner=max(range(len(CANDIDATES)),key=lambda j:(train_results[j]["metrics"]["total_return"],-j))
        params=markov_parameters(decisions(train,CANDIDATES[winner]))
        benchmarks={}
        for tag,cost in (("normal",COSTS),("stress",STRESS)):
            benchmarks[tag]=trial("benchmark:"+tag,asdict(cost),lambda cost=cost:benchmark(test,cost)["metrics"])
        outcomes=[]
        with localcontext(Context(prec=40)):
            for j,h in enumerate(CANDIDATES):
                row={"candidate":j,"hypothesis":asdict(h),"training":train_results[j]}
                for tag,cost in (("normal",COSTS),("stress",STRESS)):
                    def run(h=h,cost=cost,j=j,tag=tag):
                        r=evaluate(test,h,cost);out=compact(r)
                        if j==winner and tag=="normal":
                            prev=r["initial"];rs=[]
                            for x in r["equity_curve"]: rs.append(x/prev-1);prev=x
                            out["selected_block_interval"]=block_interval(rs,24,draws=200,seed=17)
                        return out
                    row[tag]=trial(f"eval:{j}:{tag}",{"hypothesis":asdict(h),"costs":asdict(cost)},run)
                    row[tag+"_minus_buy_hold"]=row[tag]["metrics"]["total_return"]-benchmarks[tag]["total_return"]
                row["descriptive_screen"]=(row["normal"]["metrics"]["total_return"]>max(D(0),benchmarks["normal"]["total_return"])
                    and row["stress"]["metrics"]["total_return"]>D(0) and row["normal"]["trades"]["trades"]>=100
                    and row["normal"]["trades"]["net_expectancy"]>D(0))
                outcomes.append(row)
            controls=[]
            for seed in SEEDS:
                row={"seed":seed}
                for tag,cost in (("normal",COSTS),("stress",STRESS)):
                    def run(seed=seed,cost=cost):
                        h=CANDIDATES[winner]
                        r=_evaluate(test,h,cost,signal_factory=lambda bars,_:random_targets(len(bars),params,seed,h.window))
                        return compact(r)
                    row[tag]=trial(f"random:{seed}:{tag}",{"seed":seed,"training_transition_counts":params,"costs":asdict(cost)},run)
                controls.append(row)
        report={"status":"EXPLORATORY_ONLY","campaign_id":cid,"symbol":symbol,"attempts":BUDGET,"train_bars":len(train),
                "evaluation_bars":len(test),"training_selected":winner,"candidates":outcomes,"benchmarks":benchmarks,
                "random_controls":controls,"control_parameters":params,"holdout_accessed":False,
                "promotion":"BLOCKED","qualification":"NO_CONFIRMATORY_INFERENCE",
                "limitations":"Fixed capital reset at boundary; marked open positions, closed-trade metrics only; random controls match training transition frequencies in expectation, not realized exposure. No depth, external execution parity or adjusted inference."}
        reg.close(cid,"COMPLETE",report)
        return report
    except Exception as exc:
        reg.close(cid,"FAILED",{"type":type(exc).__name__});raise
