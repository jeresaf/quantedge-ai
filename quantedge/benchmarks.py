"""Cost-aware fixed allocation benchmark and causal regime labels."""
from decimal import Decimal as D, Context, localcontext, ROUND_DOWN
from collections import deque
from datetime import timedelta
from .market_data import Candle,INTERVALS
from .quant_math import Costs,equity_summary

def benchmark(candles,costs=Costs(),*,initial=D("10000"),allocation=D(".10")):
    """One buy at first open, mark at final close, no hypothetical liquidation.
    Fixed initial capital allocation, not a matched realized exposure benchmark.
    """
    bars=tuple(candles)
    if not bars or not isinstance(initial,D) or not initial.is_finite() or initial<=0 or not isinstance(allocation,D) or not allocation.is_finite() or not D(0)<=allocation<=1:
        raise ValueError("invalid benchmark inputs")
    prev=None
    for b in bars:
        if not isinstance(b,Candle) or b.interval not in INTERVALS or b.open_time.utcoffset()!=timedelta(0) or b.end_time!=b.open_time+timedelta(seconds=INTERVALS[b.interval]) or any(not isinstance(x,D) or not x.is_finite() or x<=0 for x in (b.open,b.close)):
            raise ValueError("invalid benchmark candle")
        if prev and (prev.end_time!=b.open_time or prev.instrument!=b.instrument or prev.interval!=b.interval):
            raise ValueError("mixed or discontinuous benchmark")
        prev=b
    with localcontext(Context(prec=40)):
        price=costs.execution(bars[0].open,"BUY")
        qty=(initial*allocation/(price*(1+costs.fee_bps/10000))).quantize(D(".00000001"),rounding=ROUND_DOWN)
        fee=costs.fee(qty*price)
        cash=initial-qty*price-fee
        curve=[cash+qty*b.close for b in bars]
        return {"status":"DESCRIPTIVE_ONLY","allocation":allocation,"fees":fee,"cash":cash,
                "open_quantity":qty,"equity_curve":curve,"metrics":equity_summary(initial,curve)}

def regimes(candles,window=14,trend=D(".02"),volatility=D(".02")):
    """Trailing close return and population volatility, with explicit warmup."""
    if type(window) is not int or not 2<=window<=1000 or any(not isinstance(x,D) or not x.is_finite() or not D(0)<x<1 for x in (trend,volatility)):
        raise ValueError("invalid regime parameters")
    prices=deque(maxlen=window+1);prev=None
    for b in candles:
        if not isinstance(b,Candle) or b.interval not in INTERVALS or b.open_time.utcoffset()!=timedelta(0) or b.end_time!=b.open_time+timedelta(seconds=INTERVALS[b.interval]) or not isinstance(b.close,D) or not b.close.is_finite() or b.close<=0:
            raise ValueError("invalid regime candle")
        if prev and (prev.end_time!=b.open_time or prev.instrument!=b.instrument or prev.interval!=b.interval): raise ValueError("noncontiguous regime input")
        prices.append(b.close);prev=b
        label="WARMUP";vol=None;change=None
        if len(prices)==window+1:
            with localcontext(Context(prec=40)):
                ps=list(prices);rs=[y/x-1 for x,y in zip(ps,ps[1:])]
                m=sum(rs)/window;vol=(sum((r-m)**2 for r in rs)/window).sqrt()
                change=ps[-1]/ps[0]-1
                label="HIGH_VOLATILITY" if vol>=volatility else "UPTREND" if change>=trend else "DOWNTREND" if change<=-trend else "RANGING"
        yield {"available_at":b.end_time,"label":label,"return":change,"volatility":vol}
