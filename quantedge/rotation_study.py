"""Preregistered fixed cross-market comparison with compact evidence retention."""
from datetime import date,timedelta
from pathlib import Path
from hashlib import sha256
from decimal import Decimal as D
from .monthly_data import selection,replay,next_month
from .rotation import SYMBOLS,FAMILY,targets,simulate,transitions,randomized,basket
from .edge_study import COSTS,STRESS,SEEDS
from .experiment_registry import digest

BUDGET=len(FAMILY)*3+2+len(SEEDS)*2

def compare(root,reg,start,train_end,test_start,end,holdout_start,holdout_end):
    reg.require_admission()
    if not start<=train_end<test_start<=end<holdout_start<=holdout_end or next_month(train_end)!=test_start or next_month(end)>holdout_start:
        raise ValueError("invalid chronological scope")
    train={s:selection(root,s,"1h",start,train_end) for s in SYMBOLS}
    test={s:selection(root,s,"1h",test_start,end) for s in SYMBOLS}
    plan={"kind":"rotation-v1","training_pins":train,"evaluation_pins":test,"family":FAMILY,"seeds":SEEDS,
          "costs":vars(COSTS),"stress_costs":vars(STRESS),"classification":"PREVIOUSLY_EXAMINED_EXPLORATORY",
          "selection":"training total return only, fixed order ties",
          "code_sha256":{p:sha256((Path(__file__).parent/p).read_bytes()).hexdigest() for p in
                         ("rotation.py","rotation_study.py","monthly_data.py","market_data.py","quant_math.py","benchmarks.py","edge_study.py","experiment_registry.py")}}
    cid=reg.register(plan,BUDGET,scopes=tuple((s,start,next_month(end)-timedelta(days=1),holdout_start,holdout_end) for s in SYMBOLS))
    reg.claim(cid)
    def trial(label,metadata,call):
        seq=reg.begin(cid,label,metadata)
        try: r=call()
        except Exception as e:
            reg.finish(cid,seq,"FAILED",{"type":type(e).__name__});raise
        reg.finish(cid,seq,"OK",r);return r
    try:
        tr={s:tuple(replay(root,s,"1h",train[s])) for s in SYMBOLS}
        te={s:tuple(replay(root,s,"1h",test[s])) for s in SYMBOLS}
        ts=[trial(f"train:{i}",{"hypothesis":h},lambda h=h:simulate(tr,targets(tr,*h),COSTS)) for i,h in enumerate(FAMILY)]
        selected=max(range(len(FAMILY)),key=lambda i:(ts[i]["metrics"]["total_return"],-i))
        counts=transitions(targets(tr,*FAMILY[selected]))
        benchmarks={tag:trial("basket:"+tag,vars(cost),lambda cost=cost:basket(te,cost)) for tag,cost in (("normal",COSTS),("stress",STRESS))}
        rows=[]
        for i,h in enumerate(FAMILY):
            row={"hypothesis":h,"training":ts[i]}
            for tag,cost in (("normal",COSTS),("stress",STRESS)):
                row[tag]=trial(f"eval:{i}:{tag}",{"hypothesis":h,"costs":vars(cost)},lambda h=h,cost=cost:simulate(te,targets(te,*h),cost))
            row["descriptive_screen"]=(row["normal"]["metrics"]["total_return"]>max(D(0),benchmarks["normal"]["total_return"])
                and row["stress"]["metrics"]["total_return"]>0 and row["normal"]["trades"]["trades"]>=100 and row["normal"]["trades"]["net_expectancy"]>0)
            rows.append(row)
        controls=[]
        for seed in SEEDS:
            row={"seed":seed}
            for tag,cost in (("normal",COSTS),("stress",STRESS)):
                row[tag]=trial(f"random:{seed}:{tag}",{"seed":seed,"training_transitions":counts,"costs":vars(cost)},
                               lambda seed=seed,cost=cost:simulate(te,randomized(len(te[SYMBOLS[0]]),counts,seed,FAMILY[selected][1]),cost))
            controls.append(row)
        report={"status":"EXPLORATORY_ONLY","campaign_id":cid,"attempts":BUDGET,"training_frames":len(tr[SYMBOLS[0]]),
                "evaluation_frames":len(te[SYMBOLS[0]]),"selected":selected,"candidates":rows,"benchmarks":benchmarks,
                "random_controls":controls,"control_parameters":counts,"holdout_accessed":False,"promotion":"BLOCKED",
                "qualification":"NO_CONFIRMATORY_INFERENCE",
                "limitations":"Long-only spot rotation, not arbitrage. Fixed cash reset, modeled full fills, mark not liquidation. Regime attribution descriptive; controls match training transition law only. No portfolio admission authority."}
        reg.close(cid,"COMPLETE",report);return report
    except Exception as e:
        reg.close(cid,"FAILED",{"type":type(e).__name__});raise
