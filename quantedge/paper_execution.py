"""Deterministic, single-instrument, offline PAPER execution candidate.

A submitted intent becomes eligible only at an open strictly after the last
observed close. Previous-bar volume is an illustrative liquidity cap, not
an estimate of actual depth or queue priority. No exchange/order adapters.
"""
from dataclasses import dataclass,field
from decimal import Decimal as D,Context,localcontext,ROUND_DOWN
from datetime import datetime,timedelta
from .market_data import ASSETS,INTERVALS
from .quant_math import Costs
from .experiment_registry import canonical,digest
import re

LOT=D(".00000001")

def number(value,*,positive=False):
    if not isinstance(value,str) or not re.fullmatch(r"(?:0|[1-9][0-9]{0,17})(?:\.[0-9]{1,12})?",value):
        raise ValueError("bounded decimal string required")
    x=D(value)
    if positive and x<=0: raise ValueError("positive value required")
    return x

def text(x):
    return format(x,"f")

def keys(obj,expected):
    if type(obj) is not dict or set(obj)!=set(expected): raise ValueError("unexpected command fields")

def utc(value):
    if not isinstance(value,str): raise ValueError("UTC timestamp required")
    t=datetime.fromisoformat(value)
    if t.utcoffset()!=timedelta(0): raise ValueError("UTC timestamp required")
    return t

def lot(x):
    return x.quantize(LOT,rounding=ROUND_DOWN)

@dataclass(frozen=True)
class Policy:
    symbol:str="BTCUSDT"
    interval:str="1h"
    initial:D=D("10000")
    allocation:D=D(".10")
    participation:D=D(".01")
    max_drawdown:D=D(".10")
    daily_loss:D=D(".01")
    weekly_loss:D=D(".03")
    costs:Costs=Costs()
    mode:str="PAPER"
    def __post_init__(self):
        if self.mode!="PAPER" or self.symbol not in ASSETS or self.interval not in INTERVALS or not isinstance(self.costs,Costs):
            raise ValueError("unsupported paper configuration")
        for v in (self.initial,self.allocation,self.participation,self.max_drawdown,self.daily_loss,self.weekly_loss):
            if not isinstance(v,D) or not v.is_finite() or v<=0: raise ValueError("invalid policy decimal")
        if not self.initial<=D("1000000000") or not self.allocation<=D(".10") or not self.participation<=D(".10") or not self.max_drawdown<=D(".10") or not self.daily_loss<=D(".01") or not self.weekly_loss<=D(".03"):
            raise ValueError("paper policy exceeds ceilings")
    def record(self):
        return {"symbol":self.symbol,"interval":self.interval,"initial":text(self.initial),
                "allocation":text(self.allocation),"participation":text(self.participation),
                "max_drawdown":text(self.max_drawdown),"daily_loss":text(self.daily_loss),"weekly_loss":text(self.weekly_loss),"costs":{k:text(v) for k,v in vars(self.costs).items()},"mode":self.mode}

@dataclass
class Order:
    order_id:str
    side:str
    quantity:D
    remaining:D
    limit:D|None
    after:datetime
    status:str="ACCEPTED"

@dataclass
class Book:
    policy:Policy
    cash:D=field(init=False)
    qty:D=D(0)
    basis:D=D(0)
    realized:D=D(0)
    fees:D=D(0)
    peak:D=field(init=False)
    last_end:datetime|None=None
    mark:D|None=None
    prior_volume:D=D(0)
    suspended:bool=False
    day_key:object=None
    week_key:object=None
    day_basis:D=field(init=False)
    week_basis:D=field(init=False)
    day_blocked:bool=False
    week_blocked:bool=False
    order:Order|None=None
    fills:list=field(default_factory=list)
    def __post_init__(self):
        self.cash=self.peak=self.day_basis=self.week_basis=self.policy.initial
    def snapshot(self):
        equity=self.cash+self.qty*(self.mark or D(0))
        order=None if self.order is None else {"id":self.order.order_id,"side":self.order.side,
            "quantity":text(self.order.quantity),"remaining":text(self.order.remaining),
            "limit":None if self.order.limit is None else text(self.order.limit),
            "eligible_after":self.order.after.isoformat(),"status":self.order.status}
        return {"mode":"PAPER","cash":text(self.cash),"quantity":text(self.qty),"basis":text(self.basis),
                "realized_pnl":text(self.realized),"unrealized_pnl":text(self.qty*(self.mark or D(0))-self.basis),
                "fees_paid":text(self.fees),"equity":text(equity),"peak_equity":text(self.peak),
                "suspended":self.suspended,"daily_blocked":self.day_blocked,"weekly_blocked":self.week_blocked,
                "utc_day":self.day_key.isoformat() if self.day_key else None,
                "utc_week_start":self.week_key.isoformat() if self.week_key else None,
                "daily_equity_basis":text(self.day_basis),"weekly_equity_basis":text(self.week_basis),"last_end":self.last_end.isoformat() if self.last_end else None,
                "mark":text(self.mark) if self.mark is not None else None,"order":order,"fill_count":len(self.fills)}
    def _active(self):
        return self.order is not None and self.order.status in ("ACCEPTED","PARTIAL")
    def _cancel(self):
        if self._active(): self.order.status="CANCELED"
    def _allowed_buy(self,price,qty,fee):
        return (not (self.suspended or self.day_blocked or self.week_blocked) and qty*price+fee<=self.cash and
                (self.qty+qty)*price<=self.policy.initial*self.policy.allocation)
    def _submit(self,cmd,command_id):
        keys(cmd,("type","side","quantity","limit"))
        side=cmd["side"]
        if side not in ("BUY","SELL"): raise ValueError("unsupported side")
        q=number(cmd["quantity"],positive=True)
        if q!=lot(q): raise ValueError("invalid lot")
        limit=None if cmd["limit"] is None else number(cmd["limit"],positive=True)
        if self.last_end is None: return {"status":"REJECTED","reason":"NO_MARK"}
        if self._active(): return {"status":"REJECTED","reason":"ACTIVE_ORDER"}
        price=self.policy.costs.execution(self.mark,side)
        if side=="BUY":
            if self.suspended: return {"status":"REJECTED","reason":"SUSPENDED"}
            if self.day_blocked or self.week_blocked: return {"status":"REJECTED","reason":"PERIOD_LOSS_LIMIT"}
            if not self._allowed_buy(price,q,self.policy.costs.fee(q*price)): return {"status":"REJECTED","reason":"CASH_OR_EXPOSURE"}
        elif q>self.qty: return {"status":"REJECTED","reason":"INSUFFICIENT_POSITION"}
        self.order=Order(command_id,side,q,q,limit,self.last_end)
        return {"status":"ACCEPTED","order_id":command_id}
    def _roll_periods(self,start):
        # Attribute the boundary gap to the new period: reference previous close,
        # not the current open, so an opening loss cannot evade the period limit.
        day=start.date();week=day-timedelta(days=day.weekday())
        prior=self.cash+self.qty*(self.mark or D(0))
        if day!=self.day_key:
            self.day_key=day;self.day_basis=prior;self.day_blocked=False
        if week!=self.week_key:
            self.week_key=week;self.week_basis=prior;self.week_blocked=False
    def _check_loss(self,equity):
        self.peak=max(self.peak,equity)
        if equity<=self.peak*(1-self.policy.max_drawdown): self.suspended=True
        if equity<=self.day_basis*(1-self.policy.daily_loss): self.day_blocked=True
        if equity<=self.week_basis*(1-self.policy.weekly_loss): self.week_blocked=True
        if (self.suspended or self.day_blocked or self.week_blocked) and self._active() and self.order.side=="BUY":
            self._cancel()
    def _bar(self,cmd):
        keys(cmd,("type","symbol","interval","open_time","open","high","low","close","volume"))
        if cmd["symbol"]!=self.policy.symbol or cmd["interval"]!=self.policy.interval: raise ValueError("wrong market")
        start=utc(cmd["open_time"]);step=INTERVALS[self.policy.interval]
        epoch=datetime(1970,1,1,tzinfo=start.tzinfo)
        delta=start-epoch
        if delta.microseconds or (delta.days*86400+delta.seconds)%step or (self.last_end is not None and start!=self.last_end):
            raise ValueError("unaligned or discontinuous bar")
        o,h,l,c=(number(cmd[k],positive=True) for k in ("open","high","low","close"))
        volume=number(cmd["volume"])
        if not l<=min(o,c)<=max(o,c)<=h: raise ValueError("invalid OHLC")
        fill=None
        # Before any new buy, recheck drawdown at the opening mark.
        self._roll_periods(start)
        equity_open=self.cash+self.qty*o
        self._check_loss(equity_open)
        order=self.order
        if self._active() and start>order.after:
            price=self.policy.costs.execution(o,order.side)
            eligible=order.limit is None or (price<=order.limit if order.side=="BUY" else price>=order.limit)
            if eligible:
                q=lot(min(order.remaining,self.prior_volume*self.policy.participation))
                if order.side=="BUY":
                    # Cancel rather than silently changing an intent when risk fails.
                    if not self._allowed_buy(price,order.remaining,self.policy.costs.fee(order.remaining*price)):
                        self._cancel();q=D(0)
                elif order.remaining>self.qty:
                    self._cancel();q=D(0)
                if q>0:
                    fee=self.policy.costs.fee(q*price)
                    if order.side=="BUY":
                        spend=q*price+fee;self.cash-=spend;self.qty+=q;self.basis+=spend
                    else:
                        removed=self.basis if q==self.qty else self.basis*q/self.qty
                        proceeds=q*price-fee;self.cash+=proceeds;self.qty-=q;self.basis-=removed;self.realized+=proceeds-removed
                    self.fees+=fee;order.remaining-=q
                    order.status="FILLED" if order.remaining==0 else "PARTIAL"
                    fill={"order_id":order.order_id,"time":start.isoformat(),"side":order.side,
                          "quantity":text(q),"price":text(price),"fee":text(fee)}
                    self.fills.append(fill)
        self.last_end=start+timedelta(seconds=step);self.mark=c;self.prior_volume=volume
        equity=self.cash+self.qty*c
        self._check_loss(equity)
        return {"status":"BAR_APPLIED","fill":fill,"order_status":self.order.status if self.order else None}
    def apply(self,cmd,command_id):
        if type(cmd) is not dict or not isinstance(command_id,str) or not re.fullmatch("[A-Za-z0-9_-]{1,80}",command_id):
            raise ValueError("invalid command")
        with localcontext(Context(prec=60)):
            kind=cmd.get("type")
            if kind=="submit": result=self._submit(cmd,command_id)
            elif kind=="bar": result=self._bar(cmd)
            elif kind=="cancel":
                keys(cmd,("type","order_id"))
                if not self._active() or cmd["order_id"]!=self.order.order_id: result={"status":"REJECTED","reason":"NOT_ACTIVE"}
                else: self._cancel();result={"status":"CANCELED"}
            elif kind=="suspend":
                keys(cmd,("type",));self.suspended=True
                if self._active() and self.order.side=="BUY": self._cancel()
                result={"status":"SUSPENDED"}
            else: raise ValueError("unsupported command")
            self.reconcile()
            return {"result":result,"state":self.snapshot()}
    def reconcile(self):
        if self.cash<0 or self.qty<0 or self.basis<0 or (not self.qty and self.basis):
            raise ValueError("invalid ledger state")
        # Weighted-average basis includes buy fees. Cash + basis equals initial + realized.
        if abs(self.cash+self.basis-self.policy.initial-self.realized)>D("1e-40"):
            raise ValueError("accounting reconciliation failure")
