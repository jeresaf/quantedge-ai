"""Reference batch engine. Signals precomputed from closed bars only."""
from decimal import localcontext, ROUND_DOWN
from .core import D, UNIT, Fill, Result, validate_bars

def run(bars, spec):
    validate_bars(bars, spec)
    with localcontext() as ctx:
        ctx.prec = 40
        signals = [False] * (spec.slow-1)
        closes = [b.close for b in bars]
        for i in range(spec.slow-1,len(bars)):
            signals.append(sum(closes[i-spec.fast+1:i+1])*spec.slow > sum(closes[i-spec.slow+1:i+1])*spec.fast)
        cash, quantity = spec.cash, D(0)
        fills, curve = [], []
        fee_rate, slip = spec.fee_bps/D(10000), spec.slippage_bps/D(10000)
        for i, b in enumerate(bars):
            if i and signals[i-1] and not quantity:
                price = b.open*(1+slip)
                budget = min(cash, spec.cash*spec.allocation)
                q = (budget/(price*(1+fee_rate))).quantize(UNIT, rounding=ROUND_DOWN)
                if q:
                    fee = q*price*fee_rate
                    cash -= q*price+fee
                    quantity = q
                    fills.append(Fill(b.time,'BUY',q,price,fee,cash))
            elif i and not signals[i-1] and quantity:
                price = b.open*(1-slip)
                fee = quantity*price*fee_rate
                cash += quantity*price-fee
                fills.append(Fill(b.time,'SELL',quantity,price,fee,cash))
                quantity = D(0)
            curve.append(cash+quantity*b.close)
        return Result(tuple(fills),cash,quantity,curve[-1],tuple(curve))
