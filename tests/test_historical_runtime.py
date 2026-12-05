from datetime import date
from dataclasses import replace
from decimal import Decimal as D
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from quantedge.market_data import ArchiveSpec,parse_archive
from quantedge.portfolio import PortfolioPolicy,SYMBOLS
from quantedge.portfolio_journal import PortfolioJournal
from quantedge.historical_runtime import ReplaySpec,simulate,run_history
from quantedge.research_lab import Hypothesis
from quantedge.quant_math import Costs
from quantedge.bulk_data import collect
from test_market_data import fixture
from test_portfolio import frame,policy

def series():
    prices=[100,100,100,110,111,112,112,90,90,90,90,90,100,102,104,106,108,110,112,114,116,118,120,122]
    out={}
    for s in SYMBOLS:
        spec=ArchiveSpec(s,"1h",date(2025,1,1))
        bars=parse_archive(spec,*fixture(spec))
        out[s]=tuple(replace(b,open=D(p),close=D(p),high=D(p),low=D(p),volume=D(10000)) for b,p in zip(bars,prices))
    return out

class RuntimeTests(unittest.TestCase):
    def test_protective_intent_and_causality(self):
        data=series();spec=ReplaySpec((Hypothesis("trend",2),Hypothesis("trend",2)))
        # Keep spare aggregate headroom so the rising opening price does not
        # cancel both buys before this protective-exit path can be exercised.
        p=policy(risk_fraction=D(".001"))
        commands,state,counts=simulate(data,p,spec)
        self.assertGreater(counts["buy"],0)
        self.assertGreater(counts["stop"],0)
        stop_ids=[cid for cid,c in commands if cid.startswith("stop-")]
        self.assertIn("stop-7-BTCUSDT",stop_ids)
        truncated={s:v[:10] for s,v in data.items()}
        prefix,_,_=simulate(truncated,p,spec)
        self.assertEqual(commands[:len(prefix)],prefix)
        with TemporaryDirectory() as t:
            j=PortfolioJournal(Path(t)/"p.sqlite3",p)
            j.apply_many(commands)
            fills=j.inspect()["fills"]
            sell=next(f for f in fills if f["order_id"]=="stop-7-BTCUSDT")
            self.assertEqual(sell["time"],data["BTCUSDT"][9].open_time.isoformat())
            self.assertEqual(j.inspect()["state"],state)
    def test_mixed_data_rejects(self):
        data=series();spec=ReplaySpec((Hypothesis("trend",2),Hypothesis("trend",2)))
        data["ETHUSDT"]=data["BTCUSDT"]
        with self.assertRaises(ValueError): simulate(data,policy(),spec)
        with self.assertRaises(ValueError): ReplaySpec(mode="LIVE")
    def test_real_range_adapter_on_synthetic(self):
        with TemporaryDirectory() as t:
            root=Path(t)/"history";day=date(2025,1,1)
            for s in SYMBOLS:
                self.assertTrue(collect(s,"1h",day,day,root,fetch=fixture)["complete"])
            a=run_history(root,"1h",day,day,Path(t)/"a.sqlite3")
            b=run_history(root,"1h",day,day,Path(t)/"b.sqlite3")
            self.assertEqual(a,b)
            self.assertEqual(a["frames"],24)
            self.assertEqual(a["promotion"],"BLOCKED")
            with self.assertRaises(ValueError): run_history(root,"1h",day,day,Path(t)/"a.sqlite3")

class BatchJournalTests(unittest.TestCase):
    def test_batch_atomic_and_expected_head(self):
        with TemporaryDirectory() as t:
            j=PortfolioJournal(Path(t)/"p.sqlite3",policy());empty=j.inspect()
            with self.assertRaises(ValueError): j.apply_many([("f0",frame(0)),("gap",frame(2))])
            self.assertEqual(j.inspect(),empty)
            r=j.apply_many([("f0",frame(0)),("f1",frame(1)),("f0",frame(0))],expected_head=empty["head"])
            self.assertEqual(r[0],r[2]);self.assertEqual(j.inspect()["events"],2)
            saved=j.inspect()
            with self.assertRaisesRegex(ValueError,"head conflict"): j.apply_many([("f2",frame(2))],expected_head=empty["head"])
            with self.assertRaises(ValueError): j.apply_many([("f2",frame(2)),("f1",frame(1,"99"))])
            self.assertEqual(j.inspect(),saved)
