"""Aligned multi-source features; theoretical availability only, no research grants."""
from dataclasses import dataclass
from datetime import timedelta
from decimal import Decimal as D,Context,localcontext
from .multiframe import checked,features as price_features,FEATURE_NAMES
from .funding_data import Funding,features as funding_features
from .positioning import Positioning,features as positioning_features
from .benchmarks import regimes
from .admission import protect_dates
from .experiment_registry import digest

NAMES=(*FEATURE_NAMES,"settled_funding_per_interval_hour","reported_oi_change_1h","regime_return_24h","regime_volatility_24h")
REGIMES=("WARMUP","UPTREND","DOWNTREND","RANGING","HIGH_VOLATILITY")

@dataclass(frozen=True)
class Segment:
    bars:tuple
    funding:tuple
    positioning:tuple

def rows(segment):
    if type(segment) is not Segment: raise ValueError("explicit segment required")
    bars=checked(segment.bars);symbol=bars[0].instrument.split(":")[-1]
    start,end=bars[0].open_time,bars[-1].end_time
    # All events must be local to the segment; no carry across exclusions.
    if type(segment.funding) is not tuple or type(segment.positioning) is not tuple:
        raise ValueError("immutable event sequences required")
    if len(segment.funding)>50000 or len(segment.positioning)>100000:
        raise ValueError("event budget exceeded")
    for r in segment.funding:
        if (type(r) is not Funding or r.symbol!=symbol or r.event_time.utcoffset()!=timedelta(0)
            or not start<=r.event_time<end or type(r.interval_hours) is not int or r.interval_hours not in (1,2,4,8)
            or not isinstance(r.rate,D) or not r.rate.is_finite() or abs(r.rate)>1):
            raise ValueError("invalid segment funding")
        protect_dates(r.event_time.date(),r.event_time.date())
    for r in segment.positioning:
        if type(r) is not Positioning or r.symbol!=symbol or r.label_time.utcoffset()!=timedelta(0) or not start<=r.label_time<end:
            raise ValueError("invalid segment positioning")
        protect_dates(r.label_time.date(),r.label_time.date())
    f={r.event_time.isoformat():r for r in segment.funding}
    ff=funding_features(bars,segment.funding) if segment.funding else ({"available_at":b.end_time.isoformat(),"funding_rate":None,"funding_event_time":None} for b in bars)
    pp=positioning_features(bars,segment.positioning) if segment.positioning else ({"available_at":b.end_time.isoformat(),"reported_quantity_change_1h":None,"label_time":None} for b in bars)
    for b,p,a,o,r in zip(bars,price_features(bars),ff,pp,regimes(bars,window=24),strict=True):
        t=b.end_time;iso=t.isoformat()
        if p["available_at"]!=t or r["available_at"]!=t or a["available_at"]!=iso or o["available_at"]!=iso:
            raise ValueError("feature time mismatch")
        event=f.get(a["funding_event_time"])
        with localcontext(Context(prec=40)):
            rate=None if event is None else a["funding_rate"]/event.interval_hours
        values=(*p["values"],rate,o["reported_quantity_change_1h"],r["return"],r["volatility"])
        if any(v is not None and (not isinstance(v,D) or not v.is_finite()) for v in values): raise ValueError("invalid feature")
        yield {"instrument":b.instrument,"available_at":t,"values":values,"regime":r["label"],
               "sources":{"4h_end":p["source_ends"]["4h"],"1d_end":p["source_ends"]["1d"],
                          "funding_label":a["funding_event_time"],"positioning_label":o["label_time"]},
               "classification":"THEORETICAL_AND_ASSUMED_AVAILABILITY"}

def dataset(segments):
    if type(segments) is not tuple or not 1<=len(segments)<=60: raise ValueError("explicit segments required")
    previous=None;instrument=None;output=[];labels=[];coverage=[]
    for s in segments:
        data=checked(s.bars)
        if (previous is not None and data[0].open_time<=previous) or (instrument is not None and data[0].instrument!=instrument):
            raise ValueError("overlapping, adjacent or mixed segments; merge adjacent segments")
        previous=data[-1].end_time;instrument=data[0].instrument
        rr=tuple(rows(s))
        if len(output)+len(rr)>50000: raise ValueError("dataset size exceeded")
        coverage.append({"start":data[0].open_time.isoformat(),"end_exclusive":previous.isoformat(),
                         "bars":len(rr),"null_counts":{name:sum(r["values"][j] is None for r in rr) for j,name in enumerate(NAMES)}})
        output.extend(rr)
        for i,r in enumerate(rr[:-3]):
            # Strictly within this segment: features at t close, open(t+2) to open(t+3).
            if any(v is None for v in r["values"]): continue
            labels.append({"available":r["available_at"],"label_end":data[i+3].open_time,
                           "x":tuple(float(v) for v in r["values"]),"y":int(data[i+3].open>data[i+2].open),
                           "regime":r["regime"]})
    return {"names":NAMES,"rows":tuple(output),"examples":tuple(labels),"coverage":coverage,
            "classification":"UNQUALIFIED_FEATURE_DATASET","dataset_sha256":digest({"rows":output,"examples":labels,"coverage":coverage}),
            "production_admission":False,"promotion":"BLOCKED"}
