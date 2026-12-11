"""Separate public archive maintenance; never admits research or orders."""
import argparse
from collections import Counter
from datetime import date, datetime, timedelta, timezone
import json
import os
from pathlib import Path
import signal
from threading import Event
from .admission import protect_dates
from .bulk_data import _collect_owned
from .market_data import ASSETS, INTERVALS, ArchiveSpec
from .supervisor_lock import ownership
from .maintenance_history import History, require_space, DEFAULT_FREE_BYTES

def bounds(symbol, interval, floor, today, lookback, lag):
    ArchiveSpec(symbol, interval, floor)
    if type(today) is not date or type(lookback) is not int or not 1 <= lookback <= 31:
        raise ValueError("invalid rolling window")
    if type(lag) is not int or not 1 <= lag <= 7:
        raise ValueError("invalid archive publication lag")
    end = today - timedelta(days=lag)
    if floor > end:
        raise ValueError("no eligible completed dates")
    start = max(floor, end-timedelta(days=lookback-1))
    protect_dates(start,end)
    return start,end

def run(symbol, interval, floor, root, *, lookback=7, lag=2,
        cycles=1, poll_seconds=3600, stop=None, collector=_collect_owned,
        minimum_free_bytes=DEFAULT_FREE_BYTES,
        today=lambda:datetime.now(timezone.utc).date()):
    if type(cycles) is not int or not 1 <= cycles <= 168:
        raise ValueError("invalid cycle count")
    if type(poll_seconds) is not int or not 300 <= poll_seconds <= 86400:
        raise ValueError("invalid polling interval")
    bounds(symbol,interval,floor,today(),lookback,lag)
    stop = Event() if stop is None else stop
    root = Path(root)
    marker = root / 'backup-manifest.json'
    if marker.exists() or marker.is_symlink():
        raise PermissionError('offline archive snapshot cannot run maintenance')
    if root.is_symlink():
        raise ValueError("unsafe archive root")
    root.mkdir(parents=True,exist_ok=True)
    root = root.resolve()
    counts = Counter()
    last = None
    complete = True
    cycles_completed = 0
    with ownership(root):
        history = History(root)
        history.recover()
        for i in range(cycles):
            if stop.is_set():
                break
            start,end = bounds(symbol,interval,floor,today(),lookback,lag)
            catalog = root/"catalog.sqlite3"
            if catalog.is_symlink() or (catalog.exists() and not catalog.is_file()):
                raise ValueError("unsafe archive catalog")
            cid = history.start(symbol,interval,start,end)
            cycle_counts = Counter()
            outcome = "ERROR"
            try:
                require_space(root,(end-start).days+1,minimum_free_bytes)
                last = collector(symbol,interval,start,end,root)
                cycle_counts.update(r["status"] for r in last["days"])
                outcome = "COMPLETE" if last["complete"] else "INCOMPLETE"
            finally:
                history.finish(cid,outcome,cycle_counts)
            counts.update(cycle_counts)
            cycles_completed += 1
            # Stop on any incomplete range, including rate limiting or custody
            # failure. A later operator invocation may recover missing pins.
            if not last["complete"]:
                complete = False
                break
            if i+1 < cycles and stop.wait(poll_seconds):
                break
    return {"classification":"STRUCTURAL_ARCHIVE_MAINTENANCE_ONLY",
            "complete":complete and cycles_completed == cycles,
            "cycles_requested":cycles,"cycles_completed":cycles_completed,
            "stopped":stop.is_set(),"counts":dict(counts),
            "last_cycle":last,"production_admission":False,"promotion":"BLOCKED",
            "real_orders":0}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("symbol",choices=ASSETS)
    p.add_argument("interval",choices=INTERVALS)
    p.add_argument("--floor",required=True,type=date.fromisoformat)
    p.add_argument("--root",required=True,type=Path)
    p.add_argument("--download",required=True,action="store_true")
    p.add_argument("--lookback",type=int,default=7)
    p.add_argument("--lag",type=int,default=2)
    p.add_argument("--cycles",type=int,default=1)
    p.add_argument("--poll-seconds",type=int,default=3600)
    p.add_argument("--minimum-free-bytes",type=int,default=DEFAULT_FREE_BYTES)
    a=p.parse_args(argv)
    os.umask(0o077)
    stop=Event()
    def shutdown(signum,frame):
        stop.set()
    old={sig:signal.signal(sig,shutdown) for sig in (signal.SIGINT,signal.SIGTERM)}
    try:
        result=run(a.symbol,a.interval,a.floor,a.root,lookback=a.lookback,
                   lag=a.lag,cycles=a.cycles,poll_seconds=a.poll_seconds,stop=stop,
                   minimum_free_bytes=a.minimum_free_bytes)
        print(json.dumps(result,sort_keys=True),flush=True)
        return 0 if result["complete"] else 1
    finally:
        for sig,handler in old.items():
            signal.signal(sig,handler)

if __name__=="__main__":
    raise SystemExit(main())
