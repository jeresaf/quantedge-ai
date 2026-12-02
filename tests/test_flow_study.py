from datetime import date,datetime,timedelta,timezone
from dataclasses import replace
from decimal import Decimal as D
from tempfile import TemporaryDirectory
from pathlib import Path
from unittest.mock import patch
import unittest
from quantedge.flow_study import signals,paired,compare,BUDGET,FAMILY
from quantedge.funding_data import Funding,FundingMonth,acquire
from quantedge.market_data import ArchiveSpec,parse_archive
from quantedge.monthly_data import collect
from quantedge.experiment_registry import Registry
from quantedge.coverage_segments import segments
from test_market_data import fixture
from test_monthly_predictive import fixture as monthly_fixture
from test_funding_data import source

class FlowTests(unittest.TestCase):
    def test_signal_prefix_missing_and_delay(self):
        start=datetime(2024,12,1,tzinfo=timezone.utc)
        spec=ArchiveSpec("BTCUSDT","1h",start.date())
        sample=parse_archive(spec,*fixture(spec))
        bars=tuple(replace(sample[i%24],open_time=start+timedelta(hours=i),end_time=start+timedelta(hours=i+1),
                           close=D(100+i),volume=D(10),taker_base_volume=D(8)) for i in range(48))
        ev=(Funding("BTCUSDT",start+timedelta(hours=24,minutes=1),8,D("-.0001")),)
        base=list(signals(bars,ev,"price_only"))
        both=list(signals(bars,ev,"price_flow_funding"))
        self.assertTrue(base[24]);self.assertFalse(both[24]);self.assertTrue(both[25]);self.assertFalse(both[34])
        self.assertEqual(both[:30],list(signals(bars[:30],ev,"price_flow_funding")))
        changed=(*ev,Funding("BTCUSDT",start+timedelta(hours=32,minutes=1),8,D(".01")))
        self.assertEqual(both[:32],list(signals(bars,changed,"price_flow_funding"))[:32])
    def test_paired_known_answer(self):
        a=[D(".001")]*672;b=[D(".002")]*672
        r=paired(a,b)
        self.assertEqual([x["mean"] for x in r["blocks"]],[D("-.001")]*2)
        with self.assertRaises(ValueError): paired(a,b[:-1])
    def test_segments(self):
        def row(m,n,status="VERIFIED"):
            return {"month":m,"candles":n,"status":status,"dataset_id":"a"*64,"reason":"gap"}
        report={"months":[row("2024-01-01",744),row("2024-02-01",0,"REJECTED"),row("2024-03-01",744)]}
        r=segments(report);self.assertEqual(len(r["segments"]),2);self.assertEqual(len(r["exclusions"]),1)
        with self.assertRaises(ValueError): segments({"months":[report["months"][0],report["months"][2]]})
    def test_registered_ablation(self):
        with TemporaryDirectory() as t:
            root=Path(t);spot=root/"spot";fund=root/"fund";a=date(2024,11,1);b=date(2024,12,1)
            collect(spot,"BTCUSDT","1h",a,b,fetch=monthly_fixture)
            pins=[]
            for day in (a,b):
                spec=FundingMonth("BTCUSDT",day)
                dt=datetime.combine(day,datetime.min.time(),tzinfo=timezone.utc)
                raw,check=source(spec,[(int((dt+timedelta(hours=i)).timestamp()*1000),8,"-0.0001") for i in range(0,24*28,8)])
                ident,_=acquire(fund,spec,lambda url,limit:check if url.endswith(".CHECKSUM") else raw)
                pins.append((day.isoformat(),ident))
            reg=Registry(root/"r.sqlite3")
            r=compare(spot,fund,reg,"BTCUSDT",a,a,b,b,date(2025,2,1),date(2025,12,31),tuple(pins))
            self.assertEqual(r["attempts"],BUDGET);self.assertEqual(len(r["candidates"]),len(FAMILY))
            self.assertFalse(r["holdout_accessed"]);self.assertEqual(r["promotion"],"BLOCKED")
            saved=reg.inspect(r["campaign_id"]);self.assertEqual(len(saved["trials"]),BUDGET)
            self.assertIn("bar_returns",saved["trials"][0]["payload"])
            self.assertNotIn("bar_returns",r["candidates"][0]["training"])
