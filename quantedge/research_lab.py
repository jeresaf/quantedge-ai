"""Exploratory long/cash research. No strategy promotion or order routes."""
from dataclasses import dataclass
from collections import deque
from datetime import date, timedelta
from decimal import Decimal as D, Context, ROUND_DOWN, localcontext
from hashlib import sha256
from pathlib import Path
import argparse
import json

from .market_data import ASSETS, INTERVALS, Candle
from .research_data import pins,replay
from .quant_math import Costs, trade_summary, equity_summary

@dataclass(frozen=True)
class Hypothesis:
    family: str
    window: int
    threshold: D = D("0.02")
    def __post_init__(self):
        if self.family not in ("trend","mean_reversion","breakout","vol_reversion","volume_breakout"):
            raise ValueError("unsupported family")
        if type(self.window) is not int or not 2<=self.window<=1000:
            raise ValueError("invalid lookback")
        if not isinstance(self.threshold,D) or not self.threshold.is_finite() or not D(0)<self.threshold<D(1):
            raise ValueError("invalid threshold")

def decisions(candles,hypothesis):
    """Return target exposure from closed bars only. No future observations."""
    history=deque(maxlen=hypothesis.window)
    volumes=deque(maxlen=hypothesis.window)
    holding=False
    for b in candles:
        with localcontext(Context(prec=40)):
            if len(history)==hypothesis.window:
                average=sum(history)/len(history)
                if hypothesis.family=="trend":
                    holding=b.close>average
                elif hypothesis.family=="mean_reversion":
                    if holding and b.close>=average: holding=False
                    elif not holding and b.close<average*(1-hypothesis.threshold): holding=True
                elif hypothesis.family=="vol_reversion":
                    sd=(sum((p-average)**2 for p in history)/len(history)).sqrt()
                    if holding and b.close>=average: holding=False
                    elif not holding and sd>0 and b.close<average-sd*2: holding=True
                elif hypothesis.family=="volume_breakout":
                    if holding and b.close<average: holding=False
                    elif not holding and b.close>max(history) and sum(volumes)>0 and b.volume>sum(volumes)/len(volumes)*D("1.5"): holding=True
                else:
                    if holding and b.close<average: holding=False
                    elif not holding and b.close>max(history): holding=True
        history.append(b.close)
        if hypothesis.family=="volume_breakout":
            if not isinstance(b.volume,D) or not b.volume.is_finite() or b.volume<0: raise ValueError("invalid volume")
            volumes.append(b.volume)
        yield holding

def evaluate(candles,hypothesis,costs=Costs(),*,initial=D("10000"),allocation=D(".10"),lag=2):
    return _evaluate(candles,hypothesis,costs,initial=initial,allocation=allocation,lag=lag,signal_factory=decisions)

def _evaluate(candles,hypothesis,costs,*,initial=D("10000"),allocation=D(".10"),lag=2,signal_factory):
    """Research-only single-instrument simulation; lag >=2 avoids same-boundary fills.
    Assumes fixed costs, open reference prices, no depth, no protective stops.
    Open holdings marked at close; closed round trips counted separately.
    """
    if type(lag) is not int or not 2<=lag<=100:
        raise ValueError("execution lag must be between 2 and 100 bars")
    if (not isinstance(initial,D) or not initial.is_finite() or initial<=0 or
        not isinstance(allocation,D) or not allocation.is_finite() or not D(0)<allocation<=D(".10")):
        raise ValueError("invalid research capital or allocation")
    bars=tuple(candles)
    if len(bars)<hypothesis.window+lag+1:
        raise ValueError("insufficient bars")
    prev=None
    for b in bars:
        if (not isinstance(b,Candle) or b.interval not in INTERVALS or
            b.open_time.tzinfo is None or b.open_time.utcoffset()!=timedelta(0) or
            b.end_time!=b.open_time+timedelta(seconds=INTERVALS[b.interval]) or
            any(not isinstance(x,D) or not x.is_finite() for x in (b.open,b.high,b.low,b.close)) or
            not D(0)<b.low<=min(b.open,b.close)<=max(b.open,b.close)<=b.high):
            raise ValueError("invalid candle")
        if prev and (prev.end_time!=b.open_time or prev.instrument!=b.instrument or prev.interval!=b.interval):
            raise ValueError("noncontiguous or mixed replay")
        prev=b
    with localcontext(Context(prec=40)):
        signals=list(signal_factory(bars,hypothesis))
        if len(signals)!=len(bars) or any(type(x) is not bool for x in signals): raise ValueError("invalid target series")
        cash=initial;qty=D(0);entry_cost=D(0);fees=D(0);closed=[];fills=[];curve=[]
        for i,b in enumerate(bars):
            target=signals[i-lag] if i>=lag else False
            if target and not qty:
                price=costs.execution(b.open,"BUY")
                budget=min(cash,initial*allocation)
                qty=(budget/(price*(1+costs.fee_bps/10000))).quantize(D(".00000001"),rounding=ROUND_DOWN)
                if qty:
                    fee=costs.fee(qty*price);entry_cost=qty*price+fee;cash-=entry_cost;fees+=fee
                    fills.append((b.open_time.isoformat(),"BUY",str(qty),str(price),str(fee)))
            elif not target and qty:
                price=costs.execution(b.open,"SELL");fee=costs.fee(qty*price)
                proceeds=qty*price-fee;cash+=proceeds;fees+=fee;closed.append(proceeds-entry_cost)
                fills.append((b.open_time.isoformat(),"SELL",str(qty),str(price),str(fee)));qty=D(0)
            curve.append(cash+qty*b.close)
        return {"status":"EXPLORATORY_ONLY","instrument":bars[0].instrument,"interval":bars[0].interval,
                "family":hypothesis.family,"window":hypothesis.window,"threshold":hypothesis.threshold,
                "execution_lag_bars":lag,"initial":initial,"allocation":allocation,
                "cost_assumptions":vars(costs),"fees_paid":fees,"cash":cash,"open_quantity":qty,
                "final_equity":curve[-1],"closed_trades":trade_summary(closed),
                "equity_metrics":equity_summary(initial,curve),"fills":fills,
                "equity_curve":curve,"benchmark_cash_return":D(0),
                "benchmark_unadjusted_asset_return":bars[-1].close/bars[0].close-1}

def run_range(root,symbol,interval,start,end,hypothesis,costs=Costs()):
    from .admission import require_open
    require_open()
    return _run_range(root,symbol,interval,start,end,hypothesis,costs)

def _run_range(root,symbol,interval,start,end,hypothesis,costs=Costs()):
    selection=pins(root,symbol,interval,start,end)
    report=evaluate(replay(root,symbol,interval,selection),hypothesis,costs)
    report["source_pins"]=selection
    report["implementation"]="research-lab-v1"
    # The digest is reproducibility metadata, not signed evidence or a trial ledger.
    encoded=json.dumps(report,sort_keys=True,separators=(",",":"),default=str)
    report["report_sha256"]=sha256(encoded.encode()).hexdigest()
    return report

def main():
    from .admission import require_open
    require_open()
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("symbol",choices=ASSETS);p.add_argument("interval",choices=INTERVALS)
    p.add_argument("start",type=date.fromisoformat);p.add_argument("end",type=date.fromisoformat)
    p.add_argument("family",choices=("trend","mean_reversion","breakout","vol_reversion","volume_breakout"))
    p.add_argument("--window",type=int,default=14);p.add_argument("--threshold",type=D,default=D(".02"))
    p.add_argument("--input",type=Path,default=Path("data/historical"))
    a=p.parse_args()
    print(json.dumps(run_range(a.input,a.symbol,a.interval,a.start,a.end,Hypothesis(a.family,a.window,a.threshold)),
                     sort_keys=True,default=str))
if __name__=="__main__":
    main()
