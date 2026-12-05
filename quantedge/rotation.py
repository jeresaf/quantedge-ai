"""Fixed BTC/ETH long-cash rotation research. Not market-neutral arbitrage."""
from collections import deque
from decimal import Decimal as D,Context,localcontext,ROUND_DOWN
from datetime import timedelta
from random import Random
from .market_data import Candle
from .quant_math import Costs,equity_summary,trade_summary
from .benchmarks import regimes,benchmark
from .experiment_registry import digest

SYMBOLS=("BTCUSDT","ETHUSDT")
STATES=("CASH",*SYMBOLS)
FAMILY=(("momentum",24),("momentum",72),("ratio_reversion",24),("ratio_reversion",72))
INITIAL=D(10000)
ALLOCATION=D(".10")
LOT=D(".00000001")

def aligned(series):
    if type(series) is not dict or set(series)!=set(SYMBOLS): raise ValueError("two markets required")
    data={s:tuple(series[s]) for s in SYMBOLS}
    if not 1<=len(data[SYMBOLS[0]])<=50000 or len(data[SYMBOLS[0]])!=len(data[SYMBOLS[1]]):
        raise ValueError("unaligned lengths")
    previous=None
    for x,y in zip(*(data[s] for s in SYMBOLS)):
        for b,s in zip((x,y),SYMBOLS):
            if (not isinstance(b,Candle) or b.instrument!="binance:spot:"+s or b.interval!="1h"
                or b.open_time.utcoffset()!=timedelta(0) or b.end_time!=b.open_time+timedelta(hours=1)
                or any(not isinstance(v,D) or not v.is_finite() for v in (b.open,b.high,b.low,b.close))
                or not 0<b.low<=min(b.open,b.close)<=max(b.open,b.close)<=b.high):
                raise ValueError("invalid rotation candle")
        if x.open_time!=y.open_time or (previous is not None and x.open_time!=previous):
            raise ValueError("mixed or discontinuous rotation frames")
        previous=x.end_time
    return data

def targets(series,family,window):
    if (family,window) not in FAMILY: raise ValueError("unregistered rotation hypothesis")
    data=aligned(series);history=deque(maxlen=window);state="CASH"
    with localcontext(Context(prec=40)):
        for x,y in zip(*(data[s] for s in SYMBOLS)):
            ratio=x.close/y.close
            if len(history)==window:
                if family=="momentum":
                    a=x.close/history[0][0]-1;b=y.close/history[0][1]-1
                    state="CASH" if max(a,b)<=0 or a==b else SYMBOLS[0] if a>b else SYMBOLS[1]
                else:
                    m=sum(v[2] for v in history)/window
                    sd=(sum((v[2]-m)**2 for v in history)/window).sqrt()
                    if state==SYMBOLS[0] and ratio>=m or state==SYMBOLS[1] and ratio<=m:
                        state="CASH"
                    elif state=="CASH" and sd>0:
                        if ratio<m-2*sd: state=SYMBOLS[0]
                        elif ratio>m+2*sd: state=SYMBOLS[1]
            yield state
            history.append((x.close,y.close,ratio))

def transitions(values):
    values=tuple(values)
    if len(values)<2 or any(v not in STATES for v in values): raise ValueError("invalid training states")
    return tuple(tuple(sum(a==s and b==t for a,b in zip(values,values[1:])) for t in STATES) for s in STATES)

def randomized(n,counts,seed,warmup):
    rng=Random(seed);state=0
    for i in range(n):
        if i>=warmup:
            row=counts[state];total=sum(row)
            if total:
                draw=rng.randrange(total)
                for j,count in enumerate(row):
                    if draw<count: state=j;break
                    draw-=count
        yield STATES[state]

def simulate(series,signals,costs=Costs()):
    """At most one position. Signal at close t; execute at open t+2 or later.
    Fixed 10% initial entry allocation, full modeled fills, final marked equity.
    """
    data=aligned(series);signals=tuple(signals);n=len(data[SYMBOLS[0]])
    if len(signals)!=n or any(v not in STATES for v in signals): raise ValueError("invalid target sequence")
    labels=list(regimes(data["BTCUSDT"],window=24))
    with localcontext(Context(prec=40)):
        cash=INITIAL;qty=D(0);basis=D(0);asset="CASH";fees=D(0);trades=[];curve=[];fills=[]
        exposure=D(0);held=0;previous=INITIAL;by={}
        for i in range(n):
            target=signals[i-2] if i>=2 else "CASH"
            if target!=asset:
                if asset!="CASH":
                    price=costs.execution(data[asset][i].open,"SELL");fee=costs.fee(qty*price)
                    proceeds=qty*price-fee;cash+=proceeds;fees+=fee;trades.append(proceeds-basis)
                    fills.append((i,asset,"SELL",qty,price,fee));qty=basis=D(0);asset="CASH"
                if target!="CASH":
                    price=costs.execution(data[target][i].open,"BUY")
                    qty=(min(cash,INITIAL*ALLOCATION)/(price*(1+costs.fee_bps/10000))).quantize(LOT,rounding=ROUND_DOWN)
                    if qty:
                        fee=costs.fee(qty*price);basis=qty*price+fee;cash-=basis;fees+=fee;asset=target
                        fills.append((i,asset,"BUY",qty,price,fee))
            value=qty*data[asset][i].close if qty else D(0)
            equity=cash+value
            if cash<0 or qty<0 or equity<=0: raise ValueError("invalid rotation ledger")
            curve.append(equity);exposure+=value/equity;held+=bool(qty)
            # The label was known at the previous close, not inferred from this bar.
            label=labels[i-1]["label"] if i else "WARMUP"
            row=by.setdefault(label,{"bars":0,"net_pnl":D(0)})
            row["bars"]+=1;row["net_pnl"]+=equity-previous;previous=equity
        return {"metrics":equity_summary(INITIAL,curve),"trades":trade_summary(trades),"fees":fees,
                "holding_fraction":D(held)/n,"mean_marked_exposure":exposure/n,"regime_attribution":by,
                "fills":len(fills),"fills_sha256":digest(fills),"curve_sha256":digest(curve),
                "open_asset":asset,"open_quantity":qty,"promotion":"BLOCKED"}

def basket(series,costs):
    data=aligned(series)
    # Each sleeve starts with half capital; 10% of each sleeve invested = 10% total.
    with localcontext(Context(prec=40)):
        curves=[benchmark(data[s],costs,initial=INITIAL/2,allocation=ALLOCATION)["equity_curve"] for s in SYMBOLS]
        return equity_summary(INITIAL,[a+b for a,b in zip(*curves)])
