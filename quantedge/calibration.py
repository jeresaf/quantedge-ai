"""Fixed-bin calibration and conditional payoff diagnostics, not a trading grant."""
from decimal import Decimal as D,Context,localcontext
from math import isfinite
from .quant_math import Costs

MIN_BIN=20
def fit(probabilities,returns):
    p=tuple(probabilities);r=tuple(returns)
    if not 100<=len(p)==len(r)<=5000 or any(type(x) not in (int,float) or not isfinite(x) or not 0<=x<=1 for x in p):
        raise ValueError("invalid calibration sample")
    if any(not isinstance(x,D) or not x.is_finite() or not -1<x<=1 for x in r):
        raise ValueError("invalid payoff sample")
    gains=[x for x in r if x>0];losses=[x for x in r if x<=0]
    if min(len(gains),len(losses))<20: raise ValueError("insufficient conditional payoff observations")
    with localcontext(Context(prec=40)):
        bins=[]
        for j in range(5):
            subset=[x for v,x in zip(p,r,strict=True) if min(4,int(v*5))==j]
            n=len(subset);positive=sum(x>0 for x in subset)
            bins.append({"count":n,"positive":positive,"probability":D(positive+1)/D(n+2) if n>=MIN_BIN else None})
        return {"bins":bins,"gain_mean":sum(gains)/len(gains),"nonpositive_mean":sum(losses)/len(losses),
                "gain_count":len(gains),"nonpositive_count":len(losses),"observations":len(p),
                "classification":"CALIBRATION_SAMPLE_ESTIMATE_ONLY"}

def estimate(model,p,costs=Costs()):
    if type(p) not in (float,int) or not isfinite(p) or not 0<=p<=1 or not isinstance(costs,Costs):
        raise ValueError("invalid probability or costs")
    b=model["bins"][min(4,int(p*5))]
    calibrated=b["probability"]
    if calibrated is None:
        return {"probability":None,"expected_gross":None,"expected_net":None,"target":False,"reason":"INSUFFICIENT_BIN"}
    with localcontext(Context(prec=40)):
        gross=calibrated*model["gain_mean"]+(1-calibrated)*model["nonpositive_mean"]
        buy=costs.execution(D(1),"BUY");sell=costs.execution(D(1),"SELL")
        factor=(sell-costs.fee(sell))/(buy+costs.fee(buy))
        net=(1+gross)*factor-1
        return {"probability":calibrated,"expected_gross":gross,"expected_net":net,
                "target":net>0,"reason":"POSITIVE_MODELED_EV" if net>0 else "NONPOSITIVE_MODELED_EV"}
