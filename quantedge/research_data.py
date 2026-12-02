"""Offline, verified chronological replay and causal baseline feature export.

Bar end is theoretical availability, not proof of actual historical receipt.
No orders, exchange access, or strategy promotion.
"""
import argparse
from collections import deque
from contextlib import closing
from datetime import date, datetime, timedelta
from decimal import Context, Decimal, ROUND_HALF_EVEN, localcontext
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import tempfile
import os

from .bulk_data import MAX_DAYS, verified_snapshot
from .market_data import ArchiveSpec, ASSETS, INTERVALS, UTC, Candle

D = Decimal


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'))


def pins(root, symbol, interval, start, end):
    if type(start) is not date or type(end) is not date or not 0 <= (end-start).days < MAX_DAYS:
        raise ValueError('Invalid replay range')
    ArchiveSpec(symbol, interval, start)
    if end >= datetime.now(UTC).date():
        raise ValueError('Only completed UTC days may be replayed')
    from .admission import protect_dates
    protect_dates(start,end)
    catalog = Path(root) / 'catalog.sqlite3'
    if catalog.is_symlink() or not catalog.is_file():
        raise ValueError('Missing or unsafe catalog')
    with closing(sqlite3.connect(catalog.resolve().as_uri() + '?mode=ro', uri=True)) as db:
        rows = db.execute('SELECT day,dataset_id FROM archive_pin WHERE symbol=? AND interval=? AND day BETWEEN ? AND ? ORDER BY day',
                          (symbol, interval, start.isoformat(), end.isoformat())).fetchall()
    expected = [(start+timedelta(days=i)).isoformat() for i in range((end-start).days+1)]
    if [r[0] for r in rows] != expected:
        raise ValueError('Incomplete pinned range; no silent gap filling')
    return tuple(rows)


def replay(root, symbol, interval, selection):
    """Read pinned versions only; verify all custody bytes before yielding each day."""
    previous = None
    for day, identity in selection:
        spec = ArchiveSpec(symbol, interval, date.fromisoformat(day))
        _, candles = verified_snapshot(Path(root), spec, identity)
        for candle in candles:
            if previous is not None and candle.open_time != previous:
                raise ValueError('Replay is not contiguous')
            previous = candle.end_time
            yield candle


def features(candles, window=14):
    """Trailing simple-window SMA, return volatility, ATR and RSI (not Wilder smoothing).

    Missing warm-up values are null; flat RSI is null, not a fabricated signal.
    All features use only candles ending at or before available_at.
    """
    if type(window) is not int or not 2 <= window <= 1000:
        raise ValueError('Window must be an integer in [2, 1000]')
    closes, returns, ranges, gains, losses = (deque(maxlen=window) for _ in range(5))
    previous = None
    for b in candles:
        if not isinstance(b, Candle) or b.interval not in INTERVALS:
            raise ValueError('Invalid candle')
        if (b.open_time.tzinfo is None or b.open_time.utcoffset() != timedelta(0)
                or b.end_time != b.open_time + timedelta(seconds=INTERVALS[b.interval])
                or not all(isinstance(x,D) and x.is_finite() for x in (b.open,b.high,b.low,b.close))
                or not 0 < b.low <= min(b.open,b.close) <= max(b.open,b.close) <= b.high):
            raise ValueError('Invalid candle semantics')
        if previous is not None and (previous.end_time != b.open_time or previous.instrument != b.instrument or previous.interval != b.interval):
            raise ValueError('Mixed instrument, timeframe or noncontiguous replay')
        with localcontext(Context(prec=40, rounding=ROUND_HALF_EVEN)):
            ret = None
            true_range = b.high-b.low
            if previous is not None:
                diff = b.close-previous.close
                ret = b.close/previous.close-1
                returns.append(ret)
                gains.append(max(diff,D(0)))
                losses.append(max(-diff,D(0)))
                true_range = max(true_range,abs(b.high-previous.close),abs(b.low-previous.close))
            closes.append(b.close)
            ranges.append(true_range)
            sma = sum(closes)/window if len(closes)==window else None
            atr = sum(ranges)/window if len(ranges)==window else None
            vol = None
            if len(returns)==window:
                mean = sum(returns)/window
                vol = (sum((r-mean)**2 for r in returns)/window).sqrt()
            rsi = None
            if len(gains)==window and sum(gains)+sum(losses)>0:
                rsi = 100*sum(gains)/(sum(gains)+sum(losses))
            values = {'return_1':ret,'sma':sma,'atr_simple':atr,'volatility_population':vol,'rsi_simple':rsi}
            row = {'instrument':b.instrument,'interval':b.interval,'open_time':b.open_time.isoformat(),
                   'available_at':b.end_time.isoformat(), 'close':str(b.close),
                   **{k:None if v is None else str(v) for k,v in values.items()}}
        previous = b
        yield row


def export(root, symbol, interval, start, end, output, window=14):
    """Atomic non-overwriting feature artifact; failed ranges publish nothing."""
    selection = pins(root,symbol,interval,start,end)
    output = Path(output)
    output.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output,prefix='.stage-') as tmp:
        stage = Path(tmp)/'artifact'
        stage.mkdir()
        digest = sha256()
        count = 0
        with (stage/'features.jsonl').open('wb') as out:
            for row in features(replay(root,symbol,interval,selection),window):
                encoded = (_json(row)+'\n').encode()
                out.write(encoded)
                digest.update(encoded)
                count += 1
        if count != len(selection)*86400//INTERVALS[interval]:
            raise ValueError('Incomplete feature replay')
        manifest = {'schema_version':1,'feature_version':'trailing-simple-v1','window':window,
                    'instrument':symbol,'interval':interval,'source_pins':selection,'rows':count,
                    'features_sha256':digest.hexdigest(),'availability':'theoretical_bar_end_only',
                    'qualification':'STRUCTURAL_ONLY'}
        identity = sha256(_json(manifest).encode()).hexdigest()
        (stage/'manifest.json').write_text(_json(dict(manifest,artifact_id=identity))+'\n',encoding='utf-8')
        target = output/identity
        try:
            os.rename(stage,target)
        except OSError:
            if target.is_symlink() or not target.is_dir():
                raise ValueError('Unsafe feature artifact')
            for name in ('manifest.json','features.jsonl'):
                p = target/name
                if p.is_symlink() or not p.is_file() or p.stat().st_size != (stage/name).stat().st_size:
                    raise ValueError('Feature custody mismatch')
                with p.open('rb') as a, (stage/name).open('rb') as b:
                    while True:
                        x,y=a.read(65536),b.read(65536)
                        if x!=y: raise ValueError('Feature custody mismatch')
                        if not x: break
    return target


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('symbol',choices=ASSETS)
    p.add_argument('interval',choices=INTERVALS)
    p.add_argument('start',type=date.fromisoformat)
    p.add_argument('end',type=date.fromisoformat)
    p.add_argument('--input',type=Path,default=Path('data/historical'))
    p.add_argument('--output',type=Path,default=Path('data/features'))
    p.add_argument('--window',type=int,default=14)
    a=p.parse_args()
    print(export(a.input,a.symbol,a.interval,a.start,a.end,a.output,a.window))


if __name__=='__main__':
    main()
