"""Independent streaming state machine for the same restricted prototype."""
from collections import deque
from decimal import localcontext, ROUND_DOWN
from .core import D, UNIT, Fill, Result, validate_bars

def run(bars, spec):
    validate_bars(bars, spec)
    with localcontext() as ctx:
        ctx.prec = 40
        short, long = deque(maxlen=spec.fast), deque(maxlen=spec.slow)
        pending = None
        balance, holding = spec.cash, D(0)
        journal, valuations = [], []
        fee, slip = spec.fee_bps/D('10000'), spec.slippage_bps/D('10000')
        for bar in bars:
            # Execute previous closed-bar intent at current opening price.
            if pending == 'ENTER' and holding == 0:
                execution_price = bar.open+bar.open*slip
                max_spend = min(balance, spec.allocation*spec.cash)
                units = (max_spend/(execution_price+execution_price*fee)).quantize(UNIT,rounding=ROUND_DOWN)
                if units > 0:
                    commission = units*execution_price*fee
                    balance -= units*execution_price+commission
                    holding = units
                    journal.append(Fill(bar.time,'BUY',units,execution_price,commission,balance))
            elif pending == 'EXIT' and holding > 0:
                execution_price = bar.open-bar.open*slip
                commission = holding*execution_price*fee
                balance += holding*execution_price-commission
                journal.append(Fill(bar.time,'SELL',holding,execution_price,commission,balance))
                holding = D(0)
            valuations.append(balance+holding*bar.close)
            short.append(bar.close)
            long.append(bar.close)
            if len(long) == spec.slow:
                pending = 'ENTER' if sum(short)*len(long) > sum(long)*len(short) else 'EXIT'
        return Result(tuple(journal),balance,holding,valuations[-1],tuple(valuations))
