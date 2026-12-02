"""Exploratory chronological validation and statistical diagnostics."""
from decimal import Decimal as D, Context, localcontext
from dataclasses import dataclass
from random import Random
from .quant_math import numbers

@dataclass(frozen=True)
class Fold:
    train_start: int
    train_end: int
    test_start: int
    test_end: int

def folds(n,train,test,embargo):
    """Rolling, nonoverlapping test blocks; indices are half-open."""
    if any(type(x) is not int for x in (n,train,test,embargo)) or not (
        1<=n<=2_000_000 and train>=4 and test>=4 and embargo>=2):
        raise ValueError("invalid split")
    start=0;result=[]
    while start+train+embargo+test<=n:
        a=start+train
        result.append(Fold(start,a,a+embargo,a+embargo+test))
        start+=test
    if len(result)<2 or len(result)>100:
        raise ValueError("require 2 to 100 complete evaluation folds")
    return tuple(result)

def block_interval(values,block,*,draws=1000,seed=0):
    """Circular moving-block percentile interval for a mean; exploratory, not a gate.
    Assumes sufficiently stationary observations; overlapping blocks are not independent.
    """
    xs=numbers(values);n=len(xs)
    if (type(block) is not int or not 2<=block<=n//4 or
        type(draws) is not int or not 200<=draws<=10000 or
        type(seed) is not int or n*draws>10_000_000):
        raise ValueError("invalid bootstrap budget or inadequate sample")
    rng=Random(seed)
    with localcontext(Context(prec=40)):
        prefix=[D(0)]
        for x in xs+xs: prefix.append(prefix[-1]+x)
        means=[]
        full,rem=divmod(n,block)
        for _ in range(draws):
            total=D(0)
            for _ in range(full):
                k=rng.randrange(n);total+=prefix[k+block]-prefix[k]
            if rem:
                k=rng.randrange(n);total+=prefix[k+rem]-prefix[k]
            means.append(total/n)
        means.sort()
        return {"mean":sum(xs)/n,"lower_95_one_sided":means[(draws-1)*5//100],
                "upper_95_one_sided":means[(draws-1)*95//100],
                "block":block,"draws":draws,"seed":seed,"observations":n,
                "status":"EXPLORATORY_NOT_ADJUSTED"}

def holm(pvalues):
    """Holm adjusted p-values. Input must be valid prespecified raw p-values.
    This function does not construct p-values or establish their validity.
    """
    if not isinstance(pvalues,dict) or not pvalues or any(not isinstance(k,str) or not k for k in pvalues):
        raise ValueError("named family required")
    xs=numbers(pvalues.values())
    if any(not D(0)<=x<=D(1) for x in xs):
        raise ValueError("invalid p-value")
    with localcontext(Context(prec=40)):
        result={};previous=D(0);m=len(xs)
        for i,(k,p) in enumerate(sorted(pvalues.items(),key=lambda pair:(pair[1],pair[0]))):
            previous=max(previous,min(D(1),p*(m-i)))
            result[k]=previous
        return result
