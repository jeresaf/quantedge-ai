"""Read-only stream journal freshness diagnostics. Not an execution authorization."""
from datetime import datetime,timedelta
from pathlib import Path
from contextlib import closing
from hashlib import sha256
import sqlite3
import json
from .market_data import INTERVALS
from .portfolio import SYMBOLS
from .stream_data import timestamp
from .paper_execution import utc

def feed_health(path,interval,now,*,grace_seconds=15):
    if interval not in INTERVALS or not isinstance(now,datetime) or now.utcoffset()!=timedelta(0) or type(grace_seconds) is not int or not 0<=grace_seconds<=300:
        raise ValueError("invalid health policy")
    path=Path(path);result={}
    if path.is_symlink() or not path.is_file():
        return {"status":"BLOCKED","reason":"JOURNAL_MISSING","markets":{},"execution_authorized":False}
    step=INTERVALS[interval]
    try:
        with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True,timeout=2)) as db,db:
            db.execute("BEGIN")
            for s in SYMBOLS:
                key=(s,interval)
                anchor=db.execute("SELECT first_ms FROM stream_anchor WHERE symbol=? AND interval=?",key).fetchone()
                count,first,last=db.execute("SELECT count(*),min(open_ms),max(open_ms) FROM closed_bar WHERE symbol=? AND interval=?",key).fetchone()
                if not anchor or not count:
                    result[s]={"status":"MISSING"};continue
                if first!=anchor[0] or last<first or first%(step*1000) or last%(step*1000) or count!=(last-first)//(step*1000)+1:
                    result[s]={"status":"GAP_OR_ANCHOR_ERROR"};continue
                raw,h,receipt,source,event=db.execute("SELECT candle,digest,received_at,source,event_at FROM closed_bar WHERE symbol=? AND interval=? AND open_ms=?",(*key,last)).fetchone()
                if sha256(raw.encode()).hexdigest()!=h:
                    result[s]={"status":"INTEGRITY_ERROR"};continue
                b=json.loads(raw);end=timestamp(last)+timedelta(seconds=step);received=utc(receipt)
                if b["instrument"]!="binance:spot:"+s or b["interval"]!=interval or utc(b["open_time"])!=timestamp(last) or utc(b["end_time"])!=end or received<end or received>now:
                    result[s]={"status":"CLOCK_OR_IDENTITY_ERROR"};continue
                if source=="WEBSOCKET":
                    evt=utc(event)
                    if not end-timedelta(milliseconds=1)<=evt<=received:
                        result[s]={"status":"CLOCK_OR_IDENTITY_ERROR"};continue
                elif source!="REST_BACKFILL" or event is not None:
                    result[s]={"status":"INTEGRITY_ERROR"};continue
                age=(now-end).total_seconds()
                status="STALE" if age>step+grace_seconds else "BACKFILL_ONLY" if source!="WEBSOCKET" else "LATE_RECEIPT" if (received-end).total_seconds()>grace_seconds else "FRESH"
                result[s]={"status":status,"end":end.isoformat(),"receipt":received.isoformat(),"age_seconds":age,"rows":count}
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,OverflowError):
        return {"status":"BLOCKED","reason":"JOURNAL_INVALID","markets":result,"execution_authorized":False}
    aligned=all(v["status"]=="FRESH" for v in result.values()) and len(result)==len(SYMBOLS) and len({v["end"] for v in result.values()})==1
    return {"status":"FRESH_ALIGNED" if aligned else "BLOCKED","markets":result,"execution_authorized":False,
            "scope":"LATEST_ROW_AND_RANGE_COUNTS_ONLY"}
