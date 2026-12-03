"""Cyclic target controls, preserving exact intended exposure counts.

A target is not a filled holding. Costs, delay, affordability and risk can
change realized exposure. Controls are exploratory, not exchangeable null
samples or exact execution-exposure matches.
"""
from collections import Counter
from random import Random
from .experiment_registry import digest

STATES=("CASH","BTCUSDT","ETHUSDT")
def transitions(targets):
    return dict(sorted(Counter(a+"->"+b for a,b in zip(targets,targets[1:]+targets[:1])).items()))

def shifted_controls(segments,*,count=20,seed=17,min_shift=24):
    if type(segments) not in (tuple,list) or not 1<=len(segments)<=60 or type(count) is not int or not 1<=count<=100 or type(seed) is not int or type(min_shift) is not int or min_shift<1:
        raise ValueError("invalid control policy")
    rows=tuple(tuple(s) for s in segments)
    if sum(map(len,rows))>100000 or any(len(s)<2*min_shift+1 or any(x not in STATES for x in s) for s in rows):
        raise ValueError("invalid contiguous target segments")
    if any(len(s)-2*min_shift+1<count for s in rows):
        raise ValueError("insufficient distinct shifts")
    rng=Random(seed)
    offsets=[rng.sample(range(min_shift,len(s)-min_shift+1),count) for s in rows]
    out=[]
    for j in range(count):
        shifts=tuple(o[j] for o in offsets)
        rotated=tuple(s[k:]+s[:k] for s,k in zip(rows,shifts))
        if any(Counter(a)!=Counter(b) or transitions(a)!=transitions(b) for a,b in zip(rows,rotated)):
            raise RuntimeError("target control invariant failure")
        out.append({"offsets":shifts,"segments":rotated,"sha256":digest(rotated)})
    return {"classification":"TARGET_COUNT_MATCHED_ONLY","seed":seed,"count":count,"min_shift":min_shift,
            "original_sha256":digest(rows),"controls":out,
            "realized_exposure_matched":False,"confirmatory_inference":False,"promotion":"BLOCKED"}
