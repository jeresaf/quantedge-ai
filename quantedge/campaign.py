"""Preregistered exploratory strategy campaigns; no holdout access or promotion."""
from dataclasses import asdict,dataclass
from datetime import date
from decimal import Decimal as D,Context,localcontext
from hashlib import sha256
from pathlib import Path
import argparse
import json

from .research_lab import Hypothesis,evaluate
from .research_data import pins,replay
from .market_data import ASSETS,INTERVALS
from .quant_math import Costs
from .validation import folds,block_interval
from .experiment_registry import Registry,canonical,digest

IMPLEMENTATION="campaign-v1"

def _strict(obj,keys):
    if not isinstance(obj,dict) or set(obj)!=set(keys):
        raise ValueError("unknown or missing specification fields")
def _unique(pairs):
    result={}
    for k,v in pairs:
        if k in result: raise ValueError("duplicate JSON key")
        result[k]=v
    return result
def _decimal(x):
    if not isinstance(x,str) or len(x)>64: raise ValueError("decimal string required")
    try: d=D(x)
    except ArithmeticError as exc: raise ValueError("invalid decimal") from exc
    if not d.is_finite(): raise ValueError("nonfinite decimal")
    return d

@dataclass(frozen=True)
class Plan:
    symbol:str
    interval:str
    start:date
    end:date
    holdout_start:date
    holdout_end:date
    candidates:tuple
    train:int
    test:int
    embargo:int
    block:int
    draws:int
    seed:int
    costs:Costs
    budget:int
    def __post_init__(self):
        if self.symbol not in ASSETS or self.interval not in INTERVALS:
            raise ValueError("unsupported instrument")
        if any(type(x) is not date for x in (self.start,self.end,self.holdout_start,self.holdout_end)) or not self.start<=self.end<self.holdout_start<=self.holdout_end:
            raise ValueError("holdout must be separate and later")
        if not isinstance(self.candidates,tuple) or not 1<=len(self.candidates)<=50 or any(not isinstance(h,Hypothesis) for h in self.candidates):
            raise ValueError("invalid candidate family")
        keys=[(h.family,h.window,h.threshold if h.family=="mean_reversion" else None) for h in self.candidates]
        if len(set(keys))!=len(keys): raise ValueError("duplicate effective candidate")
        if any(type(x) is not int for x in (self.train,self.test,self.embargo,self.block,self.draws,self.seed,self.budget)):
            raise ValueError("integer policy required")
        if not isinstance(self.costs,Costs) or max(vars(self.costs).values())>D(500):
            raise ValueError("invalid costs or stress exceeds bounds")
        if min(self.train,self.test)<max(h.window for h in self.candidates)+3 or not 2<=self.block<=self.test//4 or not 200<=self.draws<=10000 or self.test*self.draws>10_000_000:
            raise ValueError("insufficient fold or bootstrap budget")
        if not 1<=self.budget<=2000: raise ValueError("invalid budget")
    @classmethod
    def load(cls,path):
        raw=json.loads(Path(path).read_text(encoding="utf-8"),object_pairs_hook=_unique)
        _strict(raw,("symbol","interval","start","end","holdout_start","holdout_end","candidates","train","test","embargo","block","draws","seed","costs","budget"))
        for key in ("start","end","holdout_start","holdout_end"): raw[key]=date.fromisoformat(raw[key])
        _strict(raw["costs"],("fee_bps","spread_bps","slippage_bps"))
        raw["costs"]=Costs(**{k:_decimal(v) for k,v in raw["costs"].items()})
        hs=[]
        for h in raw["candidates"]:
            _strict(h,("family","window","threshold"))
            hs.append(Hypothesis(h["family"],h["window"],_decimal(h["threshold"])))
        raw["candidates"]=tuple(hs)
        return cls(**raw)

def _implementation():
    files=("campaign.py","validation.py","experiment_registry.py","research_lab.py","research_data.py","market_data.py","bulk_data.py","quant_math.py")
    return {name:sha256((Path(__file__).parent/name).read_bytes()).hexdigest() for name in files}

def _trial(reg,identity,label,bars,h,costs,split):
    seq=reg.begin(identity,label,{"hypothesis":asdict(h),"costs":asdict(costs),"split":split})
    try:
        r=evaluate(bars,h,costs)
    except Exception as exc:
        reg.finish(identity,seq,"FAILED",{"type":type(exc).__name__,"error":str(exc)})
        raise
    # Retain all metrics and fills; not just the winning parameter setting.
    reg.finish(identity,seq,"OK",r)
    return r

def run(plan,root,registry):
    registry.require_admission()
    selection=pins(root,plan.symbol,plan.interval,plan.start,plan.end)
    n=len(selection)*86400//INTERVALS[plan.interval]
    splits=folds(n,plan.train,plan.test,plan.embargo)
    required=len(splits)*(len(plan.candidates)+2)
    if required>plan.budget: raise ValueError("preregistered trial budget too small")
    spec={"implementation":IMPLEMENTATION,"code_sha256":_implementation(),"plan":asdict(plan),
          "development_pins":selection,"splits":[asdict(f) for f in splits],"required_attempts":required,
          "holdout_policy":"RESERVED_IN_LOCAL_REGISTRY; NOT_SECURITY_ISOLATED"}
    reg=registry
    identity=reg.register(spec,plan.budget,scope=(plan.symbol,plan.start,plan.end,plan.holdout_start,plan.holdout_end))
    reg.claim(identity)
    try:
        bars=tuple(replay(root,plan.symbol,plan.interval,selection))
        if len(bars)!=n: raise ValueError("incomplete replay")
        results=[]
        with localcontext(Context(prec=40)):
            stress=Costs(**{k:v*2 for k,v in vars(plan.costs).items()})
            for i,f in enumerate(splits):
                scores=[]
                for j,h in enumerate(plan.candidates):
                    r=_trial(reg,identity,f"{i}:train:{j}",bars[f.train_start:f.train_end],h,plan.costs,[f.train_start,f.train_end])
                    scores.append(r["equity_metrics"]["total_return"])
                winner=max(range(len(scores)),key=lambda j:(scores[j],-j))
                h=plan.candidates[winner]
                testbars=bars[f.test_start:f.test_end]
                r=_trial(reg,identity,f"{i}:test",testbars,h,plan.costs,[f.test_start,f.test_end])
                stressed=_trial(reg,identity,f"{i}:stress",testbars,h,stress,[f.test_start,f.test_end])
                prev=r["initial"];returns=[]
                for v in r["equity_curve"]:
                    returns.append(v/prev-1);prev=v
                interval=block_interval(returns,plan.block,draws=plan.draws,seed=plan.seed+i)
                results.append({"fold":i,"winner_index":winner,"winner":asdict(h),"train_returns":scores,
                   "test_return":r["equity_metrics"]["total_return"],"stress_return":stressed["equity_metrics"]["total_return"],
                   "test_drawdown":r["equity_metrics"]["max_drawdown"],"closed_trades":r["closed_trades"]["trades"],
                   "bar_return_bootstrap":interval})
        summary={"campaign_id":identity,"status":"EXPLORATORY_ONLY","folds":results,"attempts":required,
                 "holdout_accessed":False,"promotion":"BLOCKED","multiple_testing":"NOT_APPLIED_TO_RETURNS",
                 "limitations":"Independent cash-reset folds including warmup; no pooled continuous portfolio or confirmatory inference."}
        reg.close(identity,"COMPLETE",summary)
        return summary
    except Exception as exc:
        reg.close(identity,"FAILED",{"type":type(exc).__name__,"error":str(exc)})
        raise

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("plan",type=Path);p.add_argument("--input",type=Path,default=Path("data/historical"))
    p.add_argument("--registry",type=Path,default=Path("data/experiments/registry.sqlite3"))
    a=p.parse_args()
    print(canonical(run(Plan.load(a.plan),a.input,Registry(a.registry))))
if __name__=="__main__":
    main()
