"""Causal UTC aggregation and multi-timeframe features, in-memory only.

Input is a trusted sequence of finalized hourly candles. The theoretical
bar-end timestamp is not evidence of observed historical receipt.
"""
from collections import deque
from datetime import timedelta
from decimal import Decimal as D,Context,localcontext
from .market_data import Candle,ASSETS
from .admission import protect_dates
from .experiment_registry import digest

FEATURE_NAMES=("hourly_return","hourly_range","hourly_taker_imbalance",
               "four_hour_return","four_hour_sma_gap","daily_return","daily_sma_gap")
WIDTHS={"4h":4,"1d":24}

def checked(bars):
    rows=tuple(bars)
    if not 1<=len(rows)<=50000: raise ValueError("bounded hourly sequence required")
    previous=None
    for b in rows:
        if not isinstance(b,Candle) or b.instrument not in {"binance:spot:"+s for s in ASSETS} or b.interval!="1h":
            raise ValueError("unsupported hourly candle")
        t=b.open_time
        if t.utcoffset()!=timedelta(0) or t.minute or t.second or t.microsecond or b.end_time!=t+timedelta(hours=1):
            raise ValueError("invalid UTC candle boundary")
        protect_dates(t.date(),(b.end_time-timedelta(microseconds=1)).date())
        values=(b.open,b.high,b.low,b.close,b.volume,b.quote_volume,b.taker_base_volume,b.taker_quote_volume)
        if any(not isinstance(x,D) or not x.is_finite() or x<0 or (x and not -18<=x.adjusted()<=18) for x in values):
            raise ValueError("invalid candle numbers")
        if not 0<b.low<=min(b.open,b.close)<=max(b.open,b.close)<=b.high or not 0<=b.taker_base_volume<=b.volume or not 0<=b.taker_quote_volume<=b.quote_volume:
            raise ValueError("invalid candle relationships")
        if type(b.trades) is not int or not 0<=b.trades<=10**18 or (not b.trades and (b.volume or b.quote_volume)):
            raise ValueError("invalid trade count")
        if previous is not None and (b.instrument!=previous.instrument or b.open_time!=previous.end_time):
            raise ValueError("mixed or discontinuous segment")
        previous=b
    return rows

def aggregate(bucket,interval):
    width=WIDTHS[interval]
    if len(bucket)!=width or bucket[0].open_time.hour%width:
        raise ValueError("complete UTC bucket required")
    with localcontext(Context(prec=80)):
        return Candle(bucket[0].instrument,interval,bucket[0].open_time,bucket[-1].end_time,
                      bucket[0].open,max(b.high for b in bucket),min(b.low for b in bucket),bucket[-1].close,
                      sum(b.volume for b in bucket),sum(b.quote_volume for b in bucket),sum(b.trades for b in bucket),
                      sum(b.taker_base_volume for b in bucket),sum(b.taker_quote_volume for b in bucket))

def frames(bars,interval):
    if interval not in WIDTHS: raise ValueError("unsupported aggregation")
    width=WIDTHS[interval];bucket=[]
    for b in checked(bars):
        if b.open_time.hour%width==0: bucket=[b]
        elif bucket: bucket.append(b)
        if len(bucket)==width:
            yield aggregate(bucket,interval);bucket=[]

def features(bars):
    """One row per hourly close. Incomplete higher-timeframe bars never appear.
    Use the latest completed 4h/day bar, and only trailing completed closes.
    """
    rows=checked(bars)
    higher={k:iter(frames(rows,k)) for k in WIDTHS}
    pending={k:next(it,None) for k,it in higher.items()}
    hist={k:deque(maxlen=6 if k=="4h" else 3) for k in WIDTHS}
    latest={k:None for k in WIDTHS};previous=None
    for b in rows:
        with localcontext(Context(prec=40)):
            values=[None if previous is None else b.close/previous.close-1,(b.high-b.low)/b.close,
                    (2*b.taker_base_volume/b.volume-1) if b.volume else None]
            for k in WIDTHS:
                while pending[k] is not None and pending[k].end_time<=b.end_time:
                    latest[k]=pending[k];hist[k].append(latest[k].close);pending[k]=next(higher[k],None)
                h=hist[k]
                values.extend((h[-1]/h[-2]-1 if len(h)>=2 else None,
                               h[-1]/(sum(h)/len(h))-1 if len(h)==h.maxlen else None))
            yield {"instrument":b.instrument,"available_at":b.end_time,
                   "source_ends":{k:None if latest[k] is None else latest[k].end_time for k in WIDTHS},
                   "values":tuple(values),"classification":"THEORETICAL_BAR_END_ONLY"}
        previous=b
