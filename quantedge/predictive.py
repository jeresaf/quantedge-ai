"""Fixed ridge-regression diagnostic: no trading or strategy-selection authority."""
from dataclasses import dataclass,asdict
from datetime import date,datetime,timedelta,timezone
from decimal import Decimal as D,Context,localcontext
from math import fsum,sqrt,isfinite
from pathlib import Path
from hashlib import sha256
from .research_data import features
from .monthly_data import selection,replay,next_month
from .experiment_registry import digest

@dataclass(frozen=True)
class Example:
    available:datetime
    label_end:datetime
    x:tuple
    y:float

def examples(bars,window=14):
    """Features use closed bars. Target is open(t+3)/open(t+2)-1."""
    bars=tuple(bars)
    for i,row in enumerate(features(bars,window)):
        if i+3>=len(bars): break
        if row["sma"] is None or row["volatility_population"] is None: continue
        c=float(row["close"]);x=(float(row["return_1"]),c/float(row["sma"])-1,
            float(row["atr_simple"])/c,float(row["volatility_population"]))
        with localcontext(Context(prec=40)):
            y=float(bars[i+3].open/bars[i+2].open-1)
        if not all(isfinite(v) for v in (*x,y)): raise ValueError("nonfinite predictive sample")
        yield Example(bars[i].end_time,bars[i+3].open_time,x,y)

def split(rows,boundary):
    train=tuple(r for r in rows if r.label_end<boundary)
    test=tuple(r for r in rows if r.available>=boundary)
    # Rows whose labels overlap the boundary are explicitly excluded.
    if len(train)<100 or len(test)<100: raise ValueError("insufficient chronological observations")
    return train,test

def solve(a,b):
    m=[list(row)+[v] for row,v in zip(a,b)];n=len(m)
    for k in range(n):
        pivot=max(range(k,n),key=lambda i:abs(m[i][k]))
        if abs(m[pivot][k])<1e-12: raise ValueError("singular regression")
        m[k],m[pivot]=m[pivot],m[k]
        scale=m[k][k];m[k]=[v/scale for v in m[k]]
        for i in range(n):
            if i!=k:
                v=m[i][k];m[i]=[x-v*y for x,y in zip(m[i],m[k])]
    return tuple(row[-1] for row in m)

def fit(rows,penalty=1.0):
    if len(rows)<100 or penalty!=1.0: raise ValueError("fixed ridge policy required")
    n=len(rows);width=4
    means=tuple(fsum(r.x[j] for r in rows)/n for j in range(width))
    scales=tuple(sqrt(fsum((r.x[j]-means[j])**2 for r in rows)/n) or 1.0 for j in range(width))
    xs=[tuple((v-m)/s for v,m,s in zip(r.x,means,scales)) for r in rows]
    intercept=fsum(r.y for r in rows)/n
    a=[[fsum(x[i]*x[j] for x in xs)+(penalty if i==j else 0) for j in range(width)] for i in range(width)]
    b=[fsum(x[j]*(r.y-intercept) for x,r in zip(xs,rows)) for j in range(width)]
    return {"means":means,"scales":scales,"intercept":intercept,"weights":solve(a,b),"penalty":penalty}

def predict(model,x):
    return model["intercept"]+fsum(w*(v-m)/s for w,v,m,s in zip(model["weights"],x,model["means"],model["scales"]))

def metrics(actual,pred):
    n=len(actual)
    return {"observations":n,"mse":fsum((a-p)**2 for a,p in zip(actual,pred))/n,
            "mae":fsum(abs(a-p) for a,p in zip(actual,pred))/n,
            "direction_accuracy":sum((a>0)==(p>0) for a,p in zip(actual,pred))/n}

def evaluate(bars,boundary):
    return evaluate_rows(tuple(examples(bars)),boundary)

def evaluate_rows(rows,boundary):
    if any(b.available<=a.available for a,b in zip(rows,rows[1:])):
        raise ValueError("unordered predictive examples")
    train,test=split(rows,boundary)
    model=fit(train);ys=[r.y for r in test];pred=[predict(model,r.x) for r in test]
    return {"model":model,"train_rows":len(train),"test_rows":len(test),"purged_rows":len(rows)-len(train)-len(test),
            "train_label_end":train[-1].label_end.isoformat(),"test_first_available":test[0].available.isoformat(),
            "evaluation":metrics(ys,pred),"zero_baseline":metrics(ys,[0.0]*len(ys)),
            "training_mean_baseline":metrics(ys,[model["intercept"]]*len(ys)),
            "status":"PREDICTIVE_DIAGNOSTIC_ONLY","promotion":"BLOCKED"}

def registered(root,symbol,start,end,boundary,holdout_start,holdout_end,registry):
    return registered_segments(root,symbol,((start,end),),(),boundary,holdout_start,holdout_end,registry)

def registered_segments(root,symbol,segments,exclusions,boundary,holdout_start,holdout_end,registry):
    registry.require_admission()
    """Explicit complete-month segments and rejected-month reasons. Never bridge gaps."""
    from .monthly_data import months
    if not isinstance(segments,tuple) or not segments or not isinstance(exclusions,tuple):
        raise ValueError("explicit segment manifest required")
    start,end=segments[0][0],segments[-1][1]
    if not start<boundary<=end<holdout_start<=holdout_end or next_month(end)>holdout_start:
        raise ValueError("invalid chronological scope")
    expected=[s.day.isoformat() for s in months(symbol,"1h",start,end)]
    selected=[];covered=[]
    for a,b in segments:
        p=selection(root,symbol,"1h",a,b)
        selected.append(p);covered.extend(x[0] for x in p)
    if covered!=sorted(set(covered)): raise ValueError("overlapping or unordered segments")
    omitted=[]
    for e in exclusions:
        if type(e) is not dict or set(e)!={"month","reason"} or not isinstance(e["month"],str) or not isinstance(e["reason"],str) or not 1<=len(e["reason"])<=1000:
            raise ValueError("invalid exclusion")
        omitted.append(e["month"])
    if sorted(covered+omitted)!=expected or len(set(omitted))!=len(omitted):
        raise ValueError("unexplained coverage gap")
    if any(next_month(a[1])==b[0] for a,b in zip(segments,segments[1:])):
        raise ValueError("adjacent segments must be merged")
    spec={"kind":"ridge-baseline-v2","segments":selected,"exclusions":exclusions,"symbol":symbol,"boundary":boundary.isoformat(),
          "code_sha256":{p:sha256((Path(__file__).parent/p).read_bytes()).hexdigest() for p in
                         ("predictive.py","monthly_data.py","market_data.py","research_data.py")},
          "fixed_penalty":1.0,"window":14,"target":"open_t3_over_open_t2_minus_one"}
    cid=registry.register(spec,1,scope=(symbol,start,next_month(end)-timedelta(days=1),holdout_start,holdout_end))
    registry.claim(cid);seq=registry.begin(cid,"fixed-ridge",spec)
    try:
        rows=[];candles=0
        for p in selected:
            bars=tuple(replay(root,symbol,"1h",p));candles+=len(bars)
            rows.extend(examples(bars))
        result=evaluate_rows(tuple(rows),datetime.combine(boundary,datetime.min.time(),tzinfo=timezone.utc))
        result.update(campaign_id=cid,source_pins=selected,exclusions=exclusions,verified_candles=candles,
                      coverage="SEGMENTED_WITH_EXCLUSIONS" if exclusions else "CONTIGUOUS",holdout_accessed=False)
    except Exception as exc:
        registry.finish(cid,seq,"FAILED",{"error_type":type(exc).__name__});registry.close(cid,"FAILED",{"error_type":type(exc).__name__});raise
    registry.finish(cid,seq,"OK",result);registry.close(cid,"COMPLETE",result)
    return result
