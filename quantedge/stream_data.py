"""Public market-data capture only. Finalized candles, never account or order routes."""
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
import argparse
import json
import sqlite3
import time
from urllib.parse import urlencode

from .market_data import ASSETS, INTERVALS, Candle, EPOCH, _decimal, _get

DUTC=timezone.utc
MAX_GAP=1000
MAX_MESSAGE=65536

def utc_now():
    return datetime.now(DUTC)

def ms(value):
    if not isinstance(value,datetime) or value.utcoffset()!=timedelta(0):
        raise ValueError("UTC datetime required")
    delta=value-EPOCH
    return (delta.days*86400+delta.seconds)*1000+delta.microseconds//1000

def timestamp(value):
    if type(value) is not int or not 0<=value<=4102444800000:
        raise ValueError("invalid millisecond timestamp")
    return EPOCH+timedelta(milliseconds=value)

def _market(symbol,interval):
    if symbol not in ASSETS or interval not in INTERVALS:
        raise ValueError("unsupported stream")
    return INTERVALS[interval]*1000

def _parse(symbol,interval,row):
    step=_market(symbol,interval)
    if not isinstance(row,list) or len(row)!=12:
        raise ValueError("invalid kline row")
    t,T,n=row[0],row[6],row[8]
    start=timestamp(t);timestamp(T)
    if t%step or T!=t+step-1 or type(n) is not int or n<0:
        raise ValueError("invalid kline time or trades")
    try:
        o,h,l,c,v,q,tb,tq=(_decimal(row[i]) for i in (1,2,3,4,5,7,9,10))
    except (TypeError,ValueError) as exc:
        raise ValueError("invalid kline decimals") from exc
    if not (0<l<=min(o,c)<=max(o,c)<=h and tb<=v and tq<=q):
        raise ValueError("invalid OHLCV")
    if n==0 and (v or q):
        raise ValueError("volume without trades")
    return Candle("binance:spot:"+symbol,interval,start,start+timedelta(milliseconds=step),o,h,l,c,v,q,n,tb,tq)

@dataclass(frozen=True)
class Observation:
    candle: Candle
    received_at: datetime
    source: str
    event_at: datetime|None

def parse_message(symbol,interval,message,received_at):
    """Default WebSocket wire timestamps are milliseconds, unlike newer archive files."""
    _market(symbol,interval)
    if not isinstance(message,(str,bytes)) or len(message)>MAX_MESSAGE:
        raise ValueError("invalid message size")
    if received_at.utcoffset()!=timedelta(0):
        raise ValueError("UTC receipt required")
    obj=json.loads(message)
    if not isinstance(obj,dict) or obj.get("e")!="kline" or obj.get("s")!=symbol:
        raise ValueError("unexpected message")
    k=obj.get("k")
    if not isinstance(k,dict) or k.get("s")!=symbol or k.get("i")!=interval or type(k.get("x")) is not bool:
        raise ValueError("unexpected candle identity")
    if not k["x"]:
        return None
    try:
        row=[k[key] for key in ("t","o","h","l","c","v","T","q","n","V","Q")]+["0"]
        candle=_parse(symbol,interval,row)
        event=timestamp(obj["E"])
    except KeyError as exc:
        raise ValueError("missing finalized candle fields") from exc
    if event<candle.end_time-timedelta(milliseconds=1) or received_at<max(event,candle.end_time):
        raise ValueError("inconsistent event/receipt clock")
    return Observation(candle,received_at,"WEBSOCKET",event)

def backfill(symbol,interval,start,end,*,fetch=_get,clock=utc_now):
    """Half-open range; REST observations retain actual retrieval time, not bar-end time."""
    step=_market(symbol,interval)
    first,last=ms(start),ms(end)
    if timestamp(first)!=start or timestamp(last)!=end or first%step or last%step or not 0<last-first<=step*MAX_GAP:
        raise ValueError("invalid or excessive gap")
    if end>clock():
        raise ValueError("gap includes incomplete candles")
    count=(last-first)//step
    query=urlencode({"symbol":symbol,"interval":interval,"startTime":first,"endTime":last-1,"limit":count})
    raw=fetch("https://data-api.binance.vision/api/v3/klines?"+query,4*1024*1024)
    observed=clock()
    rows=json.loads(raw)
    if not isinstance(rows,list) or len(rows)!=count:
        raise ValueError("incomplete REST backfill")
    result=[]
    for i,row in enumerate(rows):
        b=_parse(symbol,interval,row)
        if ms(b.open_time)!=first+i*step or observed<b.end_time:
            raise ValueError("REST gap, duplicate, or incomplete bar")
        result.append(Observation(b,observed,"REST_BACKFILL",None))
    return tuple(result)

def _canonical(b):
    record=b.record()
    for key in ("open","high","low","close","volume","quote_volume","taker_base_volume","taker_quote_volume"):
        s=format(getattr(b,key),"f")
        record[key]=s.rstrip("0").rstrip(".") if "." in s else s
    return json.dumps(record,sort_keys=True,separators=(",",":"))

class Journal:
    """Single logical stream per key; anchor and finalized bars retained transactionally."""
    def __init__(self,path,symbol,interval,anchor):
        self.symbol,self.interval=symbol,interval
        self.step=_market(symbol,interval)
        self.anchor=ms(anchor)
        if timestamp(self.anchor)!=anchor or self.anchor%self.step:
            raise ValueError("anchor must be aligned UTC bar open")
        self.path=Path(path)
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS stream_anchor(symbol TEXT, interval TEXT, first_ms INTEGER NOT NULL, PRIMARY KEY(symbol,interval))")
            db.execute("CREATE TABLE IF NOT EXISTS closed_bar(symbol TEXT, interval TEXT, open_ms INTEGER, candle TEXT NOT NULL, digest TEXT NOT NULL, received_at TEXT NOT NULL, source TEXT NOT NULL, event_at TEXT, PRIMARY KEY(symbol,interval,open_ms))")
            db.execute("INSERT OR IGNORE INTO stream_anchor VALUES (?,?,?)",(symbol,interval,self.anchor))
            if db.execute("SELECT first_ms FROM stream_anchor WHERE symbol=? AND interval=?",(symbol,interval)).fetchone()!=(self.anchor,):
                raise ValueError("stream anchor conflict")

    def _record(self,obs):
        b=obs.candle
        if (b.instrument!="binance:spot:"+self.symbol or b.interval!=self.interval or
            obs.source not in ("WEBSOCKET","REST_BACKFILL") or obs.received_at.utcoffset()!=timedelta(0) or
            obs.received_at<b.end_time or (obs.source=="WEBSOCKET")!=(obs.event_at is not None) or
            (obs.event_at is not None and (obs.event_at.utcoffset()!=timedelta(0) or
             obs.event_at<b.end_time-timedelta(milliseconds=1) or obs.event_at>obs.received_at))):
            raise ValueError("invalid observation")
        t=ms(b.open_time)
        row=[t,format(b.open,"f"),format(b.high,"f"),format(b.low,"f"),format(b.close,"f"),format(b.volume,"f"),ms(b.end_time)-1,
             format(b.quote_volume,"f"),b.trades,format(b.taker_base_volume,"f"),format(b.taker_quote_volume,"f"),"0"]
        if _parse(self.symbol,self.interval,row)!=b:
            raise ValueError("invalid candle")
        data=_canonical(b)
        return (self.symbol,self.interval,t,data,sha256(data.encode()).hexdigest(),obs.received_at.isoformat(),
                obs.source,obs.event_at.isoformat() if obs.event_at else None)

    def ingest(self,obs,recover=backfill):
        if obs is None:
            return 0
        record=self._record(obs);t=record[2];key=(self.symbol,self.interval)
        with closing(sqlite3.connect(self.path,timeout=30)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            existing=db.execute("SELECT candle,digest FROM closed_bar WHERE symbol=? AND interval=? AND open_ms=?",(*key,t)).fetchone()
            if existing:
                if existing!=(record[3],record[4]):
                    raise ValueError("conflicting finalized candle")
                return 0
            last=db.execute("SELECT MAX(open_ms),COUNT(*) FROM closed_bar WHERE symbol=? AND interval=?",key).fetchone()
            expected=self.anchor if last[0] is None else last[0]+self.step
            if last[1]!=(expected-self.anchor)//self.step:
                raise ValueError("journal discontinuity")
            if t<expected or (t-expected)%self.step or t-expected>self.step*MAX_GAP:
                raise ValueError("out-of-order or excessive gap")
            rows=[]
            if t>expected:
                recovered=tuple(recover(*key,timestamp(expected),timestamp(t)))
                if len(recovered)!=(t-expected)//self.step:
                    raise ValueError("incomplete recovery")
                for i,item in enumerate(recovered):
                    row=self._record(item)
                    if row[2]!=expected+i*self.step or row[6]!="REST_BACKFILL":
                        raise ValueError("invalid recovery sequence")
                    rows.append(row)
            rows.append(record)
            db.executemany("INSERT INTO closed_bar VALUES (?,?,?,?,?,?,?,?)",rows)
            return len(rows)

def capture(journal,*,seconds=120,max_messages=1000,attempts=3,connect=None,clock=utc_now):
    """Bounded collector. Reconnect on transport loss only; integrity failures stop."""
    if type(seconds) is not int or not 1<=seconds<=3600 or type(max_messages) is not int or not 1<=max_messages<=100000 or type(attempts) is not int or not 1<=attempts<=5:
        raise ValueError("invalid capture budget")
    if connect is None:
        from websockets.sync.client import connect
    from websockets.exceptions import ConnectionClosed
    uri="wss://data-stream.binance.vision:443/ws/"+journal.symbol.lower()+"@kline_"+journal.interval
    deadline=time.monotonic()+seconds;messages=0;inserted=0;connections=0
    for attempt in range(attempts):
        remaining=deadline-time.monotonic()
        if remaining<=0 or messages>=max_messages:
            break
        try:
            with connect(uri,open_timeout=min(10,remaining),close_timeout=2,max_size=MAX_MESSAGE,proxy=None) as ws:
                connections+=1
                while messages<max_messages:
                    remaining=deadline-time.monotonic()
                    if remaining<=0:
                        return {"messages":messages,"inserted":inserted,"connections":connections,"status":"BUDGET_COMPLETE"}
                    try:
                        raw=ws.recv(timeout=min(remaining,15))
                    except TimeoutError:
                        if time.monotonic()>=deadline:
                            return {"messages":messages,"inserted":inserted,"connections":connections,"status":"BUDGET_COMPLETE"}
                        raise
                    received=clock()
                    messages+=1
                    inserted+=journal.ingest(parse_message(journal.symbol,journal.interval,raw,received))
                return {"messages":messages,"inserted":inserted,"connections":connections,"status":"BUDGET_COMPLETE"}
        except (OSError,TimeoutError,ConnectionClosed):
            if attempt+1==attempts:
                raise
            time.sleep(min(2**attempt,max(0,deadline-time.monotonic())))
    return {"messages":messages,"inserted":inserted,"connections":connections,"status":"BUDGET_EXHAUSTED"}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("symbol",choices=ASSETS);p.add_argument("interval",choices=INTERVALS)
    p.add_argument("anchor",type=datetime.fromisoformat)
    p.add_argument("--seconds",type=int,default=120)
    p.add_argument("--output",type=Path,default=Path("data/streams/journal.sqlite3"))
    a=p.parse_args()
    print(json.dumps(capture(Journal(a.output,a.symbol,a.interval,a.anchor),seconds=a.seconds),sort_keys=True))
if __name__=="__main__":
    main()
