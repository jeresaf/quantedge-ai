from contextlib import closing
from dataclasses import replace
from datetime import datetime,timedelta,timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import sqlite3
import unittest

from quantedge.stream_data import Journal,Observation,parse_message,backfill,ms,timestamp

UTC=timezone.utc
START=datetime(2025,1,1,tzinfo=UTC)
STEP=timedelta(minutes=1)
NOW=START+STEP*10

def event(i,closed=True):
    t=ms(START+STEP*i);end=t+59999
    return {"e":"kline","E":end,"s":"BTCUSDT","k":{"s":"BTCUSDT","i":"1m","t":t,"T":end,
        "o":"10","h":"12","l":"9","c":"11","v":"3","q":"33","n":2,"V":"1","Q":"11","x":closed}}
def obs(i):
    return parse_message("BTCUSDT","1m",json.dumps(event(i)),NOW)
def recovered(i):
    return replace(obs(i),source="REST_BACKFILL",event_at=None)
def rest(i):
    k=event(i)["k"]
    return [k[x] for x in ("t","o","h","l","c","v","T","q","n","V","Q")]+["0"]

class StreamTests(unittest.TestCase):
    def test_partial_and_final(self):
        self.assertIsNone(parse_message("BTCUSDT","1m",json.dumps(event(0,False)),NOW))
        o=obs(0)
        self.assertEqual(o.candle.open_time,START)
        self.assertEqual(o.candle.end_time,START+STEP)
        self.assertEqual(o.received_at,NOW)
    def test_wrong_unit_or_future(self):
        e=event(0);e["k"]["t"]*=1000
        with self.assertRaises(ValueError): parse_message("BTCUSDT","1m",json.dumps(e),NOW)
        with self.assertRaises(ValueError): parse_message("BTCUSDT","1m",json.dumps(event(0)),START)
    def test_rest_recovery(self):
        calls=[]
        def fetch(url,limit):
            calls.append(url)
            return json.dumps([rest(0),rest(1)]).encode()
        rows=backfill("BTCUSDT","1m",START,START+2*STEP,fetch=fetch,clock=lambda:NOW)
        self.assertEqual(rows,(recovered(0),recovered(1)))
        self.assertIn("data-api.binance.vision/api/v3/klines?",calls[0])
        self.assertIn("limit=2",calls[0])
    def test_rest_missing_or_duplicate(self):
        for rows in ([rest(0)],[rest(0),rest(0)]):
            with self.assertRaises(ValueError):
                backfill("BTCUSDT","1m",START,START+2*STEP,fetch=lambda *_:json.dumps(rows).encode(),clock=lambda:NOW)
    def test_journal_resume_and_duplicate(self):
        with TemporaryDirectory() as root:
            path=Path(root)/"test.sqlite3"
            j=Journal(path,"BTCUSDT","1m",START)
            self.assertEqual(j.ingest(obs(0)),1)
            self.assertEqual(j.ingest(replace(obs(0),received_at=NOW+STEP)),0)
            j=Journal(path,"BTCUSDT","1m",START)
            self.assertEqual(j.ingest(obs(2),lambda *args:[recovered(1)]),2)
            self.assertEqual(j.ingest(obs(1)),0)
            with closing(sqlite3.connect(path)) as db, db:
                self.assertEqual(db.execute("SELECT source FROM closed_bar ORDER BY open_ms").fetchall(),[("WEBSOCKET",),("REST_BACKFILL",),("WEBSOCKET",)])
            with self.assertRaises(ValueError): Journal(path,"BTCUSDT","1m",START+STEP)
    def test_conflict_and_atomic_gap_failure(self):
        with TemporaryDirectory() as root:
            path=Path(root)/"test.sqlite3";j=Journal(path,"BTCUSDT","1m",START)
            j.ingest(obs(0))
            bad=replace(obs(0),candle=replace(obs(0).candle,close=obs(0).candle.open))
            with self.assertRaises(ValueError): j.ingest(bad)
            with self.assertRaises(ValueError): j.ingest(obs(3),lambda *args:[recovered(1)])
            with self.assertRaises(ValueError): j.ingest(obs(3),lambda *args:[recovered(1),recovered(1)])
            with closing(sqlite3.connect(path)) as db, db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM closed_bar").fetchone(),(1,))
            self.assertEqual(j.ingest(obs(3),lambda *args:[recovered(1),recovered(2)]),3)
    def test_excessive_gap(self):
        with TemporaryDirectory() as root:
            j=Journal(Path(root)/"test.sqlite3","BTCUSDT","1m",START)
            b=event(1001)
            future=START+STEP*1003
            o=parse_message("BTCUSDT","1m",json.dumps(b),future)
            with self.assertRaises(ValueError): j.ingest(o,lambda *args:self.fail("unexpected network"))
