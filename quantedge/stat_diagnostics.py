"""Research diagnostics; never authorize strategy promotion."""
from itertools import combinations
from math import sqrt, log, e, isfinite, fsum
from statistics import NormalDist, mean, stdev
from decimal import Decimal
from random import Random

NORMAL=NormalDist()
GAMMA=0.5772156649015329

def sample(values):
    xs=tuple(values)
    if not 4<=len(xs)<=100000 or any(not isinstance(x,Decimal) or not x.is_finite() for x in xs):
        raise ValueError("finite Decimal series required")
    ys=tuple(float(x) for x in xs)
    if any(not isfinite(x) or abs(x)>1e6 for x in ys):
        raise ValueError("out-of-range diagnostic sample")
    return ys

def sharpe(xs):
    sd=stdev(xs)
    if not sd: raise ValueError("undefined Sharpe: constant returns")
    return mean(xs)/sd

def deflated_sharpe(selected,trial_sharpes,*,effective_trials):
    """Bailey/Lopez de Prado approximation, per-period excess returns.
    Effective independent trial count is externally supplied, not estimated here.
    IID/moment assumptions and complete trial-family provenance are unverified.
    """
    xs=sample(selected)
    ts=tuple(trial_sharpes)
    if len(xs)<30 or not 2<=len(ts)<=2000 or any(type(x) not in (float,int) or not isfinite(x) or abs(x)>1e6 for x in ts):
        raise ValueError("insufficient or invalid trial evidence")
    if type(effective_trials) is not int or not 1<=effective_trials<=len(ts):
        raise ValueError("invalid effective trial count")
    sr=sharpe(xs)
    if not any(abs(t-sr)<=1e-10*max(1,abs(sr)) for t in ts):
        raise ValueError("selected Sharpe not represented in family")
    mu=mean(xs)
    m2=mean((x-mu)**2 for x in xs)
    skew=mean((x-mu)**3 for x in xs)/m2**1.5
    kurt=mean((x-mu)**4 for x in xs)/m2**2
    n=effective_trials
    benchmark=0.0 if n==1 else stdev(ts)*((1-GAMMA)*NORMAL.inv_cdf(1-1/n)+GAMMA*NORMAL.inv_cdf(1-1/(n*e)))
    variance=1-skew*sr+(kurt-1)*sr*sr/4
    if variance<=0 or not isfinite(variance): raise ValueError("invalid Sharpe uncertainty")
    probability=NORMAL.cdf((sr-benchmark)*sqrt(len(xs)-1)/sqrt(variance))
    return {"status":"DIAGNOSTIC_ONLY","observations":len(xs),"trials":len(ts),
            "effective_trials_assumed":n,"sharpe":sr,"benchmark_sharpe":benchmark,
            "skewness":skew,"raw_kurtosis":kurt,"probability":probability}

def pbo(matrix,blocks=8):
    """CSCV diagnostic with equal chronological blocks and mean net-return score.
    Matrix maps candidate IDs to aligned, same-frequency, already net returns.
    Midranks for OOS ties; deterministic lexical IS tie-breaking is reported.
    Not a substitute for chronological out-of-sample validation.
    """
    if not isinstance(matrix,dict) or not 2<=len(matrix)<=50 or any(not isinstance(k,str) or not k for k in matrix):
        raise ValueError("invalid candidate matrix")
    if type(blocks) is not int or blocks not in (4,6,8,10,12):
        raise ValueError("invalid symmetric block count")
    names=sorted(matrix)
    rows=[sample(matrix[k]) for k in names]
    n=len(rows[0])
    if n%blocks or n//blocks<4 or any(len(r)!=n for r in rows):
        raise ValueError("aligned equal blocks required")
    width=n//blocks
    totals=[[fsum(row[i*width:(i+1)*width]) for i in range(blocks)] for row in rows]
    logits=[];ties=0
    for chosen in combinations(range(blocks),blocks//2):
        other=tuple(i for i in range(blocks) if i not in chosen)
        ins=[fsum(r[i] for i in chosen) for r in totals]
        outs=[fsum(r[i] for i in other) for r in totals]
        winner=max(range(len(names)),key=lambda i:(ins[i],-i))
        ties+=sum(v==ins[winner] for v in ins)>1
        score=outs[winner]
        rank=1+sum(v<score for v in outs)+(sum(v==score for v in outs)-1)/2
        omega=rank/(len(names)+1)
        logits.append(log(omega/(1-omega)))
    return {"status":"DIAGNOSTIC_ONLY","score":"mean_net_return","partitions":len(logits),
            "is_ties":ties,"pbo":sum(x<=0 for x in logits)/len(logits),"logits":logits}

def path_stress(values,block,*,draws=500,seed=0):
    """Circular block resampling of net periodic returns; empirical, not a forecast."""
    xs=sample(values);n=len(xs)
    if any(x<=-1 or x>1 for x in xs) or type(block) is not int or not 2<=block<=n//4 or type(draws) is not int or not 200<=draws<=2000 or type(seed) is not int or n*draws>2_000_000:
        raise ValueError("invalid stress sample or budget")
    rng=Random(seed);dds=[];ends=[]
    for _ in range(draws):
        equity=peak=1.0;dd=0.0
        for i in range(0,n,block):
            j=rng.randrange(n)
            for k in range(min(block,n-i)):
                equity*=1+xs[(j+k)%n]
                if not isfinite(equity) or equity<=0: raise ValueError("stress path outside numeric range")
                peak=max(peak,equity);dd=max(dd,1-equity/peak)
        dds.append(dd);ends.append(equity-1)
    dds.sort();ends.sort()
    return {"status":"DIAGNOSTIC_ONLY","drawdown_p95":dds[(draws-1)*95//100],
            "terminal_return_p05":ends[(draws-1)*5//100],"draws":draws,"seed":seed,"block":block}
