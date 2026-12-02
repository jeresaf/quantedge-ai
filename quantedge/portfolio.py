"""Synchronized two-market offline paper portfolio. No broker or strategy authority."""
from dataclasses import dataclass,field
from datetime import datetime,timedelta
from decimal import Decimal as D,Context,localcontext
import re
from .paper_execution import number,text,keys,utc,lot,Order
from .market_data import INTERVALS
from .quant_math import Costs

SYMBOLS=("BTCUSDT","ETHUSDT")
ACTIVE=("ACCEPTED","PARTIAL")

@dataclass(frozen=True)
class PortfolioPolicy:
    interval:str="1h"
    initial:D=D("10000")
    aggregate:D=D(".10")
    concentration:D=D(".06")
    participation:D=D(".01")
    daily_loss:D=D(".01")
    weekly_loss:D=D(".03")
    max_drawdown:D=D(".10")
    risk_fraction:D=D(".0025")
    costs:Costs=Costs()
    mode:str="PAPER"
    def __post_init__(self):
        if self.mode!="PAPER" or self.interval not in INTERVALS or not isinstance(self.costs,Costs):
            raise ValueError("invalid paper portfolio mode")
        for name,limit in (("initial",D("1000000000")),("aggregate",D(".10")),("concentration",D(".10")),
                           ("participation",D(".10")),("daily_loss",D(".01")),("weekly_loss",D(".03")),
                           ("max_drawdown",D(".10")),("risk_fraction",D(".005"))):
            x=getattr(self,name)
            if not isinstance(x,D) or not x.is_finite() or not 0<x<=limit:
                raise ValueError("invalid portfolio policy: "+name)
        if self.concentration>self.aggregate: raise ValueError("concentration exceeds aggregate")
    def record(self):
        return {"schema":"portfolio-v1","symbols":list(SYMBOLS),"interval":self.interval,
                **{k:text(v) for k,v in vars(self).items() if isinstance(v,D)},
                "costs":{k:text(v) for k,v in vars(self.costs).items()},"mode":self.mode}

@dataclass
class Position:
    qty:D=D(0)
    basis:D=D(0)
    mark:D=D(0)
    volume:D=D(0)

@dataclass
class Portfolio:
    policy:PortfolioPolicy
    cash:D=field(init=False)
    realized:D=D(0)
    fees:D=D(0)
    positions:dict=field(init=False)
    orders:dict=field(default_factory=dict)
    fills:list=field(default_factory=list)
    last_end:datetime|None=None
    peak:D=field(init=False)
    day_basis:D=field(init=False)
    week_basis:D=field(init=False)
    day:object=None
    week:object=None
    daily_blocked:bool=False
    weekly_blocked:bool=False
    suspended:bool=False
    def __post_init__(self):
        self.cash=self.peak=self.day_basis=self.week_basis=self.policy.initial
        self.positions={s:Position() for s in SYMBOLS}
    def marks(self):
        return {s:p.mark for s,p in self.positions.items()}
    def equity(self,marks):
        return self.cash+sum(p.qty*marks[s] for s,p in self.positions.items())
    def active(self,s):
        return s in self.orders and self.orders[s].status in ACTIVE
    def blocked(self):
        return self.suspended or self.daily_blocked or self.weekly_blocked
    def cancel_buys(self):
        for s in SYMBOLS:
            if self.active(s) and self.orders[s].side=="BUY":
                self.orders[s].status="CANCELED"
    def risk(self,marks,extra=None):
        """Conservative reservation includes all pending buys, never pending sale proceeds."""
        spent=D(0);exposure=D(0);individual={}
        for s in SYMBOLS:
            p=self.positions[s];price=self.policy.costs.execution(marks[s],"BUY")
            pending=self.orders[s].remaining if self.active(s) and self.orders[s].side=="BUY" else D(0)
            if extra and extra[0]==s: pending+=extra[1]
            future=p.qty*marks[s]+pending*price
            individual[s]=future;exposure+=future
            spent+=pending*price+self.policy.costs.fee(pending*price)
        return (not self.blocked() and spent<=self.cash and exposure<=self.policy.initial*self.policy.aggregate
                and all(x<=self.policy.initial*self.policy.concentration for x in individual.values()))
    def roll(self,start):
        day=start.date();week=day-timedelta(days=day.weekday())
        prior=self.equity(self.marks())
        if self.day!=day: self.day=day;self.day_basis=prior;self.daily_blocked=False
        if self.week!=week: self.week=week;self.week_basis=prior;self.weekly_blocked=False
    def check_loss(self,marks):
        eq=self.equity(marks);self.peak=max(self.peak,eq)
        if eq<=self.peak*(1-self.policy.max_drawdown): self.suspended=True
        if eq<=self.day_basis*(1-self.policy.daily_loss): self.daily_blocked=True
        if eq<=self.week_basis*(1-self.policy.weekly_loss): self.weekly_blocked=True
        if self.blocked(): self.cancel_buys()
    def submit(self,cmd,cid):
        keys(cmd,("type","symbol","side","quantity","limit"))
        s=cmd["symbol"];side=cmd["side"]
        if s not in SYMBOLS or side not in ("BUY","SELL"): raise ValueError("invalid market or side")
        q=number(cmd["quantity"],positive=True);limit=None if cmd["limit"] is None else number(cmd["limit"],positive=True)
        if q!=lot(q): raise ValueError("invalid lot")
        if not self.last_end: return {"status":"REJECTED","reason":"NO_FRAME"}
        if self.active(s): return {"status":"REJECTED","reason":"ACTIVE_ORDER"}
        if side=="BUY" and not self.risk(self.marks(),(s,q)): return {"status":"REJECTED","reason":"PORTFOLIO_RISK"}
        if side=="SELL" and q>self.positions[s].qty: return {"status":"REJECTED","reason":"INSUFFICIENT_POSITION"}
        self.orders[s]=Order(cid,side,q,q,limit,self.last_end)
        return {"status":"ACCEPTED","order_id":cid}
    def frame(self,cmd):
        keys(cmd,("type","interval","open_time","markets"))
        if cmd["interval"]!=self.policy.interval: raise ValueError("wrong interval")
        start=utc(cmd["open_time"]);step=INTERVALS[self.policy.interval]
        delta=start-datetime(1970,1,1,tzinfo=start.tzinfo)
        if delta.microseconds or (delta.days*86400+delta.seconds)%step or (self.last_end and start!=self.last_end):
            raise ValueError("frame gap, duplicate or off-grid timestamp")
        keys(cmd["markets"],SYMBOLS)
        parsed={}
        # Validate every market before any mutation.
        for s in SYMBOLS:
            row=cmd["markets"][s];keys(row,("open","high","low","close","volume"))
            o,h,l,c=(number(row[k],positive=True) for k in ("open","high","low","close"))
            v=number(row["volume"])
            if not l<=min(o,c)<=max(o,c)<=h: raise ValueError("invalid frame OHLC")
            parsed[s]=(o,c,v)
        opens={s:parsed[s][0] for s in SYMBOLS}
        self.roll(start);self.check_loss(opens)
        # Do not rely on simultaneous exits or choose a favored asset on a gap.
        if any(self.active(s) and self.orders[s].side=="BUY" for s in SYMBOLS) and not self.risk(opens):
            self.cancel_buys()
        fills=[]
        for side in ("SELL","BUY"):
            for s in SYMBOLS:
                if not self.active(s): continue
                order=self.orders[s];p=self.positions[s]
                if order.side!=side or start<=order.after: continue
                if side=="BUY" and not self.risk(opens):
                    self.cancel_buys();continue
                price=self.policy.costs.execution(opens[s],side)
                if order.limit is not None and (price>order.limit if side=="BUY" else price<order.limit): continue
                if side=="SELL" and order.remaining>p.qty:
                    order.status="CANCELED";continue
                q=lot(min(order.remaining,p.volume*self.policy.participation))
                if not q: continue
                fee=self.policy.costs.fee(q*price)
                if side=="BUY":
                    paid=q*price+fee;self.cash-=paid;p.qty+=q;p.basis+=paid
                else:
                    removed=p.basis if q==p.qty else p.basis*q/p.qty
                    proceeds=q*price-fee;self.cash+=proceeds;p.qty-=q;p.basis-=removed;self.realized+=proceeds-removed
                self.fees+=fee;order.remaining-=q
                order.status="FILLED" if not order.remaining else "PARTIAL"
                f={"symbol":s,"order_id":order.order_id,"side":side,"time":start.isoformat(),"quantity":text(q),"price":text(price),"fee":text(fee)}
                fills.append(f);self.fills.append(f)
                self.check_loss(opens)
        self.last_end=start+timedelta(seconds=step)
        for s,p in self.positions.items(): p.mark,p.volume=parsed[s][1:]
        self.check_loss(self.marks())
        return {"status":"FRAME_APPLIED","fills":fills}
    def snapshot(self):
        with localcontext(Context(prec=60)):
            pos={s:{"quantity":text(p.qty),"basis":text(p.basis),"mark":text(p.mark),
                    "value":text(p.qty*p.mark),"unrealized_pnl":text(p.qty*p.mark-p.basis)} for s,p in self.positions.items()}
            orders={s:{"id":o.order_id,"side":o.side,"quantity":text(o.quantity),"remaining":text(o.remaining),
                       "limit":text(o.limit) if o.limit is not None else None,"eligible_after":o.after.isoformat(),"status":o.status}
                    for s,o in self.orders.items()}
            return {"mode":"PAPER","cash":text(self.cash),"equity":text(self.equity(self.marks())),
                    "aggregate_exposure":text(sum(p.qty*p.mark for p in self.positions.values())),
                    "realized_pnl":text(self.realized),"fees_paid":text(self.fees),"peak_equity":text(self.peak),
                    "positions":pos,"orders":orders,"suspended":self.suspended,"daily_blocked":self.daily_blocked,
                    "weekly_blocked":self.weekly_blocked,"day_basis":text(self.day_basis),"week_basis":text(self.week_basis),
                    "last_end":self.last_end.isoformat() if self.last_end else None,"fill_count":len(self.fills)}
    def reconcile(self):
        if self.cash<0 or any(p.qty<0 or p.basis<0 or (not p.qty and p.basis) for p in self.positions.values()):
            raise ValueError("invalid portfolio ledger")
        if abs(self.cash+sum(p.basis for p in self.positions.values())-self.policy.initial-self.realized)>D("1e-40"):
            raise ValueError("portfolio accounting mismatch")
    def apply(self,cmd,cid):
        if type(cmd) is not dict or not isinstance(cid,str) or not re.fullmatch("[A-Za-z0-9_-]{1,80}",cid): raise ValueError("invalid command")
        with localcontext(Context(prec=60)):
            kind=cmd.get("type")
            if kind=="frame": r=self.frame(cmd)
            elif kind=="submit": r=self.submit(cmd,cid)
            elif kind=="cancel":
                keys(cmd,("type","symbol","order_id"));s=cmd["symbol"]
                if s not in SYMBOLS: raise ValueError("unknown symbol")
                if self.active(s) and self.orders[s].order_id==cmd["order_id"]:
                    self.orders[s].status="CANCELED";r={"status":"CANCELED"}
                else: r={"status":"REJECTED","reason":"NOT_ACTIVE"}
            elif kind=="suspend":
                keys(cmd,("type",));self.suspended=True;self.cancel_buys();r={"status":"SUSPENDED"}
            else: raise ValueError("unsupported command")
            self.reconcile()
            return {"result":r,"state":self.snapshot()}

def stop_size(book,symbol,stop):
    """Hypothetical stop-distance sizing, including modeled costs. No stop order or guarantee."""
    if not isinstance(book,Portfolio) or symbol not in SYMBOLS or not isinstance(stop,D) or not stop.is_finite():
        raise ValueError("invalid sizing request")
    if not book.last_end or book.blocked() or book.active(symbol): return D(0)
    with localcontext(Context(prec=60)):
        mark=book.positions[symbol].mark
        if not D(0)<stop<mark: raise ValueError("stop must be below mark")
        cost=book.policy.costs
        entry=cost.execution(mark,"BUY");exit=cost.execution(stop,"SELL")
        unit_cost=entry+cost.fee(entry)
        loss=unit_cost-(exit-cost.fee(exit))
        if loss<=0: raise ValueError("invalid modeled stop loss")
        reserved=D(0);total=D(0);own=book.positions[symbol].qty*mark
        for s,p in book.positions.items():
            total+=p.qty*p.mark
            if book.active(s) and book.orders[s].side=="BUY":
                px=cost.execution(p.mark,"BUY");v=book.orders[s].remaining*px
                total+=v;reserved+=v+cost.fee(v)
        budget=min(book.policy.initial,book.equity(book.marks()))*book.policy.risk_fraction
        q=lot(max(D(0),min(budget/loss,(book.cash-reserved)/unit_cost,
                  (book.policy.initial*book.policy.aggregate-total)/entry,
                  (book.policy.initial*book.policy.concentration-own)/entry)))
        return q if q and book.risk(book.marks(),(symbol,q)) else D(0)
