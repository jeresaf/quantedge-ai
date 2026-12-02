from datetime import date,datetime,timedelta,timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import closing
from dataclasses import replace
import sqlite3
import unittest
from quantedge.lifecycle import Strategies
from quantedge.feed_health import feed_health
from quantedge.campaign import Plan,run
from quantedge.research_lab import Hypothesis
from quantedge.quant_math import Costs
from quantedge.experiment_registry import Registry
from quantedge.bulk_data import collect
from quantedge.stream_data import Journal
from test_market_data import fixture
from test_stream_data import obs,START,STEP

class LifecycleTests(unittest.TestCase):
    def test_lifecycle_and_evidence(self):
        with TemporaryDirectory() as t:
            root=Path(t);a=date(2024,12,31);b=date(2025,1,1)
            h=Hypothesis("trend",3)
            p=Plan("BTCUSDT","1h",a,b,date(2025,1,2),date(2025,1,3),
                   (h,),12,12,2,2,200,7,Costs(),6)
            self.assertTrue(collect(p.symbol,p.interval,a,b,root/"data",fetch=fixture)["complete"])
            reg=Registry(root/"r.sqlite3");c=run(p,root/"data",reg)
            s=Strategies(root/"s.sqlite3")
            with self.assertRaises(ValueError): s.register("bad",Hypothesis("breakout",3),c["campaign_id"],reg)
            i=s.register("trend",h,c["campaign_id"],reg)
            first=s.inspect(i);self.assertEqual(first["state"],"REGISTERED")
            self.assertEqual(i,s.register("trend",h,c["campaign_id"],reg))
            with self.assertRaises(PermissionError): s.transition(i,"LIVE","bad",expected_head=first["head"])
            v=s.transition(i,"SUSPENDED","review",expected_head=first["head"])
            with self.assertRaises(ValueError): s.transition(i,"RETIRED","stale",expected_head=first["head"])
            v=s.transition(i,"RETIRED","done",expected_head=v["head"])
            self.assertEqual(v["promotion"],"BLOCKED")
            with self.assertRaises(PermissionError): s.transition(i,"REGISTERED","bad",expected_head=v["head"])
            with closing(s.connect()) as db,db: db.execute("UPDATE strategy_event SET payload='{}' WHERE seq=1")
            with self.assertRaises((ValueError,KeyError)): s.inspect(i)

class FeedTests(unittest.TestCase):
    def test_fresh_stale_backfill_and_missing(self):
        with TemporaryDirectory() as t:
            path=Path(t)/"stream.sqlite3";now=START+STEP+timedelta(seconds=2)
            self.assertEqual(feed_health(path,"1m",now)["status"],"BLOCKED")
            for symbol in ("BTCUSDT","ETHUSDT"):
                o=obs(0);o=replace(o,candle=replace(o.candle,instrument="binance:spot:"+symbol),received_at=now)
                Journal(path,symbol,"1m",START).ingest(o)
            r=feed_health(path,"1m",now)
            self.assertEqual(r["status"],"FRESH_ALIGNED");self.assertFalse(r["execution_authorized"])
            self.assertEqual(feed_health(path,"1m",now+STEP*2)["markets"]["BTCUSDT"]["status"],"STALE")
            with closing(sqlite3.connect(path)) as db,db:
                db.execute("UPDATE closed_bar SET source='REST_BACKFILL',event_at=NULL WHERE symbol='ETHUSDT'")
            self.assertEqual(feed_health(path,"1m",now)["markets"]["ETHUSDT"]["status"],"BACKFILL_ONLY")
            with closing(sqlite3.connect(path)) as db,db: db.execute("UPDATE closed_bar SET digest='bad' WHERE symbol='BTCUSDT'")
            self.assertEqual(feed_health(path,"1m",now)["markets"]["BTCUSDT"]["status"],"INTEGRITY_ERROR")
