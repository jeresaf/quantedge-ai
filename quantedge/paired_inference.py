"""Paired block-bootstrap research diagnostics; no confirmatory or trading authority.

One-sided centered circular-block null approximation, fixed predeclared family.
Holm correction across all candidate/block comparisons. Not calibrated for
nonstationarity, data-dependent selection, or incomplete trial history.
"""
from datetime import datetime,timedelta
from decimal import Decimal as D,Context,localcontext
from math import fsum,isfinite
from random import Random
from .experiment_registry import digest

def aligned(times,series):
    times=tuple(times)
    if not 128<=len(times)<=50000:
        raise ValueError("invalid observation count")
    for i,t in enumerate(times):
        if not isinstance(t,datetime) or t.utcoffset()!=timedelta(0) or t.minute or t.second or t.microsecond:
            raise ValueError("aligned UTC hourly observations required")
        if i and t-times[i-1]!=timedelta(hours=1):
            raise ValueError("gapped or unordered observations")
    if type(series) is not dict or not 2<=len(series)<=21 or any(not isinstance(k,str) or not 1<=len(k)<=80 for k in series):
        raise ValueError("named fixed comparison family required")
    data={}
    for key,values in series.items():
        xs=tuple(values)
        if len(xs)!=len(times) or any(not isinstance(x,D) or not x.is_finite() or not -1<x<=1 for x in xs):
            raise ValueError("aligned finite net-return vectors required")
        data[key]=xs
    return times,data

def holm_exact(counts,denominator):
    """Exact integer numerator arithmetic; same denominator for all tests."""
    out={};previous=0;m=len(counts)
    for i,(key,count) in enumerate(sorted(counts.items(),key=lambda x:(x[1],x[0]))):
        previous=max(previous,min(denominator,count*(m-i)))
        out[key]=previous
    return out

def compare(times,series,*,baseline,blocks=(24,168),draws=999,seed=17):
    times,data=aligned(times,series);n=len(times)
    if baseline not in data: raise ValueError("missing named baseline")
    if (type(blocks) is not tuple or not 1<=len(blocks)<=4 or
        any(type(b) is not int or not 2<=b<=n//4 for b in blocks) or tuple(sorted(set(blocks)))!=blocks or
        type(draws) is not int or not 199<=draws<=4999 or type(seed) is not int):
        raise ValueError("invalid prespecified resampling policy")
    names=sorted(k for k in data if k!=baseline)
    if len(names)*draws*sum((n+b-1)//b for b in blocks)>5_000_000:
        raise ValueError("resampling work budget exceeded")
    # Subtract exactly before float conversion to avoid losing tiny paired differences.
    with localcontext(Context(prec=40)):
        diffs={k:tuple(float(a-b) for a,b in zip(data[k],data[baseline])) for k in names}
    means={k:fsum(v)/n for k,v in diffs.items()}
    if any(not isfinite(means[k]) or max(v)==min(v) for k,v in diffs.items()):
        raise ValueError("degenerate paired difference; inference unavailable")
    prefix={}
    for k,v in diffs.items():
        p=[0.0];mu=means[k]
        for x in v+v: p.append(p[-1]+(x-mu))
        prefix[k]=p
    counts={};rows={}
    for block in blocks:
        rng=Random(seed);full,rem=divmod(n,block)
        exceed={k:0 for k in names}
        for _ in range(draws):
            # One set of indices per draw shared by every candidate.
            starts=[rng.randrange(n) for _ in range(full)]
            tail=rng.randrange(n) if rem else None
            for k in names:
                p=prefix[k]
                s=fsum(p[j+block]-p[j] for j in starts)
                if rem: s+=p[tail+rem]-p[tail]
                if s/n>=means[k]: exceed[k]+=1
        for k in names:
            label=(k,block)
            counts[label]=exceed[k]+1
            rows[label]={"candidate":k,"block":block,"mean_paired_return":means[k],
                         "exceedances":exceed[k],"raw_p_approx":counts[label]/(draws+1)}
    adjusted=holm_exact(counts,draws+1)
    for label,row in rows.items(): row["holm_p_approx"]=adjusted[label]/(draws+1)
    result={"classification":"EXPLORATORY_BOOTSTRAP_APPROXIMATION_ONLY",
            "null":"mean candidate-minus-baseline net periodic return <= 0",
            "baseline":baseline,"family":names,"family_size":len(rows),
            "observations":n,"start":times[0].isoformat(),"end":times[-1].isoformat(),
            "blocks":blocks,"draws":draws,"seed":seed,"comparisons":[rows[k] for k in sorted(rows)],
            "input_sha256":digest({"times":[t.isoformat() for t in times],"series":data}),
            "historical_trial_family_complete":False,"confirmatory_inference":False,"promotion":"BLOCKED"}
    return dict(result,report_sha256=digest(result))
