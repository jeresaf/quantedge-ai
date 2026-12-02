from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal, ROUND_DOWN, localcontext
import json

D = Decimal
UNIT = D('0.00000001')

@dataclass(frozen=True)
class Bar:
    time: datetime
    open: D
    close: D

@dataclass(frozen=True)
class Spec:
    fast: int = 2
    slow: int = 4
    cash: D = D('10000')
    allocation: D = D('0.10')
    fee_bps: D = D('10')
    slippage_bps: D = D('5')
    mode: str = 'PAPER'

    def validate(self):
        if self.mode != 'PAPER':
            raise ValueError('Only PAPER mode is permitted')
        if type(self.fast) is not int or type(self.slow) is not int or not 1 <= self.fast < self.slow <= 1000:
            raise ValueError('Invalid windows')
        for v in (self.cash, self.allocation, self.fee_bps, self.slippage_bps):
            if not isinstance(v, D) or not v.is_finite():
                raise ValueError('Invalid numeric value')
        if not (self.cash > 0 and 0 < self.allocation <= D('.10') and 0 <= self.fee_bps <= 1000 and 0 <= self.slippage_bps <= 1000):
            raise ValueError('Invalid paper configuration')

    @classmethod
    def load(cls, path):
        with open(path, encoding='utf-8') as f:
            raw = json.load(f, parse_constant=lambda x: (_ for _ in ()).throw(ValueError(x)))
        if set(raw) != {'fast','slow','cash','allocation','fee_bps','slippage_bps','mode'}:
            raise ValueError('Unknown or missing configuration fields')
        for key in ('cash','allocation','fee_bps','slippage_bps'):
            if not isinstance(raw[key], str):
                raise ValueError('Decimal values must be strings')
            raw[key] = D(raw[key])
        result = cls(**raw)
        result.validate()
        return result

def validate_bars(bars, spec):
    spec.validate()
    if len(bars) <= spec.slow:
        raise ValueError('Insufficient bars for next-bar simulation')
    previous = None
    for b in bars:
        if not isinstance(b.time, datetime) or b.time.tzinfo is None or b.time.utcoffset() != timedelta(0):
            raise ValueError('UTC timestamp required')
        if previous is not None and b.time - previous != timedelta(hours=1):
            raise ValueError('Duplicate, unordered or missing hourly bar')
        for p in (b.open,b.close):
            if not isinstance(p,D) or not p.is_finite() or p <= 0:
                raise ValueError('Invalid price')
        previous = b.time

@dataclass(frozen=True)
class Fill:
    time: datetime
    side: str
    quantity: D
    price: D
    fee: D
    cash_after: D

@dataclass(frozen=True)
class Result:
    fills: tuple
    cash: D
    quantity: D
    equity: D
    equity_curve: tuple


def fixture():
    closes = [100,101,103,106,109,108,105,102,99,97,100,104,109,112,108,103,99,95,98,102,106,110]
    start = datetime(2020,1,1,tzinfo=timezone.utc)
    return [Bar(start+timedelta(hours=i), D(closes[i-1] if i else 100), D(c)) for i,c in enumerate(closes)]
