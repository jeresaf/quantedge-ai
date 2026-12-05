"""Descriptive statistics only; no inference or qualification authority."""
from decimal import Decimal as D, Context, localcontext
from dataclasses import dataclass

def numbers(values):
    xs = tuple(values)
    if not xs or any(not isinstance(x,D) or not x.is_finite() for x in xs):
        raise ValueError("nonempty finite Decimal sample required")
    return xs

def moments(values):
    xs = numbers(values)
    with localcontext(Context(prec=40)):
        mean = sum(xs)/len(xs)
        var = sum((x-mean)**2 for x in xs)/(len(xs)-1) if len(xs)>1 else None
        return mean,var

def covariance(a,b):
    a,b = numbers(a),numbers(b)
    if len(a)!=len(b) or len(a)<2:
        raise ValueError("paired sample of at least two required")
    with localcontext(Context(prec=40)):
        am,av=moments(a);bm,bv=moments(b)
        cov=sum((x-am)*(y-bm) for x,y in zip(a,b))/(len(a)-1)
        return cov, (cov/(av*bv).sqrt() if av and bv else None)

@dataclass(frozen=True)
class Costs:
    fee_bps: D = D("10")
    spread_bps: D = D("4")  # full quoted spread; half charged on each side
    slippage_bps: D = D("5")

    def __post_init__(self):
        for x in (self.fee_bps,self.spread_bps,self.slippage_bps):
            if not isinstance(x,D) or not x.is_finite() or not D(0)<=x<=D(1000):
                raise ValueError("invalid cost assumption")

    def execution(self,mid,side):
        if side not in ("BUY","SELL") or not isinstance(mid,D) or not mid.is_finite() or mid<=0:
            raise ValueError("invalid reference price or side")
        with localcontext(Context(prec=40)):
            adverse=(self.spread_bps/2+self.slippage_bps)/10000
            return mid*(1+adverse if side=="BUY" else 1-adverse)

    def fee(self,notional):
        if not isinstance(notional,D) or not notional.is_finite() or notional<0:
            raise ValueError("invalid notional")
        with localcontext(Context(prec=40)):
            return notional*self.fee_bps/10000

def trade_summary(net_pnl):
    """Already-net closed round-trip P&L; never subtract costs again."""
    xs=tuple(net_pnl)
    if not xs:
        return {"trades":0,"net_expectancy":None,"win_rate":None,"profit_factor":None,
                "sample_variance":None,"net_pnl":D(0)}
    xs=numbers(xs)
    with localcontext(Context(prec=40)):
        mean,var=moments(xs)
        wins=sum(x>0 for x in xs)
        gains=sum((x for x in xs if x>0),D(0))
        losses=-sum((x for x in xs if x<0),D(0))
        return {"trades":len(xs),"net_expectancy":mean,"win_rate":D(wins)/len(xs),
                "profit_factor":gains/losses if losses else None,
                "sample_variance":var,"net_pnl":sum(xs)}

def equity_summary(initial,curve):
    if not isinstance(initial,D) or not initial.is_finite() or initial<=0:
        raise ValueError("invalid initial equity")
    xs=numbers(curve)
    if any(x<=0 for x in xs):
        raise ValueError("positive equity required")
    with localcontext(Context(prec=40)):
        peak=initial;drawdown=D(0);prev=initial;returns=[]
        for x in xs:
            peak=max(peak,x)
            drawdown=max(drawdown,1-x/peak)
            returns.append(x/prev-1);prev=x
        mean,var=moments(returns)
        downside=(sum(min(r,D(0))**2 for r in returns)/len(returns)).sqrt()
        return {"total_return":xs[-1]/initial-1,"max_drawdown":drawdown,
                "mean_bar_return":mean,"bar_sharpe_zero_rf":mean/var.sqrt() if var else None,
                "bar_sortino_zero_target":mean/downside if downside else None,
                "observations":len(xs)}
