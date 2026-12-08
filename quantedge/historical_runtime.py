"""Bounded historical strategy-to-portfolio plumbing, not prospective trading."""
from dataclasses import dataclass,asdict
from decimal import Decimal as D,Context,localcontext
from datetime import date
from pathlib import Path
from .portfolio import Portfolio,PortfolioPolicy,SYMBOLS,stop_size
from .portfolio_journal import PortfolioJournal
from .research_lab import Hypothesis,decisions
from .research_data import pins,replay
from .market_data import Candle
from .experiment_registry import digest

@dataclass(frozen=True)
class ReplaySpec:
    hypotheses:tuple=(Hypothesis("trend",8),Hypothesis("trend",8))
    stop_fraction:D=D(".05")
    take_fraction:D=D(".10")
    mode:str="HISTORICAL_ONLY"
    def __post_init__(self):
        if self.mode!="HISTORICAL_ONLY" or type(self.hypotheses) is not tuple or len(self.hypotheses)!=len(SYMBOLS) or any(not isinstance(h,Hypothesis) for h in self.hypotheses):
            raise ValueError("invalid historical mandate")
        for x in (self.stop_fraction,self.take_fraction):
            if not isinstance(x,D) or not x.is_finite() or not D(0)<x<=D(".50"):
                raise ValueError("invalid protective threshold")

def simulate(series,policy,spec):
    """Only closed, synchronized historical frames enter this deterministic runner.

    Protective exit is a close-triggered intent, not a native stop or assured fill.
    A reducing order remains active until filled; no same-close execution.
    """
    if not isinstance(spec,ReplaySpec) or not isinstance(policy,PortfolioPolicy) or type(series) is not dict or set(series)!=set(SYMBOLS):
        raise ValueError("invalid replay input")
    bars={s:tuple(series[s]) for s in SYMBOLS}
    n=len(bars[SYMBOLS[0]])
    if not max(h.window for h in spec.hypotheses)+3<=n<=2000 or any(len(v)!=n for v in bars.values()):
        raise ValueError("invalid replay length")
    signals={s:iter(decisions(bars[s],h)) for s,h in zip(SYMBOLS,spec.hypotheses)}
    book=Portfolio(policy);commands=[];rearm={s:True for s in SYMBOLS}
    counts={"stop":0,"take":0,"signal_exit":0,"buy":0,"cancel":0}
    def emit(cid,cmd):
        result=book.apply(cmd,cid)
        commands.append((cid,cmd))
        return result["result"]
    with localcontext(Context(prec=60)):
        for i in range(n):
            time=bars[SYMBOLS[0]][i].open_time
            markets={}
            for s in SYMBOLS:
                b=bars[s][i]
                if not isinstance(b,Candle) or b.instrument!="binance:spot:"+s or b.interval!=policy.interval or b.open_time!=time:
                    raise ValueError("mixed or unsynchronized candle")
                from datetime import timedelta
                from .market_data import INTERVALS
                if b.end_time!=time+timedelta(seconds=INTERVALS[policy.interval]):
                    raise ValueError("invalid candle end")
                markets[s]={k:format(getattr(b,k),"f") for k in ("open","high","low","close","volume")}
            emit("f-"+str(i),{"type":"frame","interval":policy.interval,"open_time":time.isoformat(),"markets":markets})
            for s in SYMBOLS:
                target=next(signals[s]);p=book.positions[s];label=str(i)+"-"+s
                if not target: rearm[s]=True
                reason=None
                if p.qty:
                    basis=p.basis/p.qty
                    if p.mark<=basis*(1-spec.stop_fraction): reason="stop"
                    elif p.mark>=basis*(1+spec.take_fraction): reason="take"
                    elif not target: reason="signal_exit"
                if reason or not target:
                    if book.active(s) and book.orders[s].side=="BUY":
                        emit("cancel-"+label,{"type":"cancel","symbol":s,"order_id":book.orders[s].order_id})
                        counts["cancel"]+=1
                    if p.qty and not book.active(s):
                        r=emit(reason+"-"+label,{"type":"submit","symbol":s,"side":"SELL",
                            "quantity":format(p.qty,"f"),"limit":None})
                        if r["status"]=="ACCEPTED":
                            counts[reason]+=1
                            if reason in ("stop","take"): rearm[s]=False
                elif not p.qty and not book.active(s) and rearm[s]:
                    q=stop_size(book,s,p.mark*(1-spec.stop_fraction))
                    if q:
                        r=emit("buy-"+label,{"type":"submit","symbol":s,"side":"BUY","quantity":format(q,"f"),"limit":None})
                        if r["status"]=="ACCEPTED": counts["buy"]+=1
    return commands,book.snapshot(),counts

def run_history(root,interval,start,end,path,spec=ReplaySpec()):
    policy=PortfolioPolicy(interval=interval)
    selected={s:pins(root,s,interval,start,end) for s in SYMBOLS}
    # Bound the input before loading a range; do not silently truncate.
    from .market_data import INTERVALS
    if ((end-start).days+1)*86400//INTERVALS[interval]>2000: raise ValueError("replay range exceeds budget")
    series={s:tuple(replay(root,s,interval,selected[s])) for s in SYMBOLS}
    journal=PortfolioJournal(path,policy);initial=journal.inspect()
    if initial["events"]: raise ValueError("fresh historical journal required")
    commands,state,counts=simulate(series,policy,spec)
    receipts=journal.apply_many(commands,expected_head=initial["head"])
    retained=PortfolioJournal(path,policy).inspect()
    if retained["events"]!=len(commands) or retained["state"]!=state or receipts[-1]["state"]!=state:
        raise ValueError("historical portfolio replay mismatch")
    report={"status":"HISTORICAL_PORTFOLIO_PLUMBING_ONLY","source_pins":selected,
            "spec":asdict(spec),"policy":policy.record(),"frames":len(series[SYMBOLS[0]]),
            "commands":len(commands),"fills":len(retained["fills"]),"intents":counts,
            "journal_head":retained["head"],"account_sha256":digest(retained),
            "real_orders":0,"promotion":"BLOCKED"}
    report["report_sha256"]=digest(report)
    return report
