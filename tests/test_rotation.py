from datetime import date
from decimal import Decimal as D
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import closing
import unittest
from quantedge.rotation import SYMBOLS,targets,simulate,transitions,randomized,basket
from quantedge.rotation_study import compare,BUDGET
from quantedge.market_data import ArchiveSpec,parse_archive
from quantedge.quant_math import Costs
from quantedge.experiment_registry import Registry
from quantedge.monthly_data import collect
from test_market_data import fixture
from test_monthly_predictive import fixture as monthly_fixture

def data():
    result={}
    for s in SYMBOLS:
        spec=ArchiveSpec(s,"1h",date(2025,1,1))
        result[s]=tuple(replace(b,open=D(100+i if s=="BTCUSDT" else 100),high=D(100+i if s=="BTCUSDT" else 100),
                                 low=D(100+i if s=="BTCUSDT" else 100),close=D(100+i if s=="BTCUSDT" else 100))
                        for i,b in enumerate(parse_archive(spec,*fixture(spec))))
    return result

class RotationTests(unittest.TestCase):
    def test_accounting_delay(self):
        d=data();c=Costs(D(0),D(0),D(0))
        r=simulate(d,["BTCUSDT"]*3+["ETHUSDT"]*21,c)
        # BTC bought at 102 (bar 2) then sold at 105 (bar 5); ETH remains flat.
        self.assertEqual(r["trades"]["trades"],1)
        self.assertEqual(r["fills"],3)
        self.assertAlmostEqual(float(r["trades"]["net_pnl"]),1000*3/102,places=5)
        self.assertEqual(sum(v["bars"] for v in r["regime_attribution"].values()),24)
        self.assertAlmostEqual(float(sum(v["net_pnl"] for v in r["regime_attribution"].values())),float(r["metrics"]["total_return"]*10000))
        self.assertLess(simulate(d,["BTCUSDT"]*3+["ETHUSDT"]*21)["metrics"]["total_return"],r["metrics"]["total_return"])
    def test_alignment_and_random_prefix(self):
        d=data();d["ETHUSDT"]=d["ETHUSDT"][1:]
        with self.assertRaises(ValueError): simulate(d,["CASH"]*24)
        counts=transitions(["CASH","BTCUSDT","ETHUSDT","CASH","CASH"])
        self.assertEqual(counts,((1,1,0),(0,0,1),(1,0,0)))
        self.assertEqual(list(randomized(100,counts,17,3))[:20],list(randomized(20,counts,17,3)))
    def test_target_causality(self):
        a=date(2024,11,1)
        with TemporaryDirectory() as t:
            from quantedge.monthly_data import selection,replay
            for s in SYMBOLS: collect(t,s,"1h",a,a,fetch=monthly_fixture)
            d={s:tuple(replay(t,s,"1h",selection(t,s,"1h",a,a))) for s in SYMBOLS}
            # Equal series must stay in cash for momentum ties and flat ratio.
            for f in ("momentum","ratio_reversion"):
                x=list(targets(d,f,24))
                self.assertEqual(x,["CASH"]*len(x))
                self.assertEqual(x[:100],list(targets({s:v[:100] for s,v in d.items()},f,24)))
    def test_joint_reservation_conflicts(self):
        d=date.fromisoformat
        with TemporaryDirectory() as t:
            r=Registry(Path(t)/"r.sqlite3")
            scope=("BTCUSDT",d("2024-01-01"),d("2024-12-31"),d("2025-02-01"),d("2025-12-31"))
            i=r.register({"joint":1},1,scopes=(scope,("ETHUSDT",*scope[1:])))
            self.assertEqual(r.inspect(i)["status"],"NOT_FINALIZED")
            bad=("ETHUSDT",d("2025-02-01"),d("2025-12-31"),d("2026-01-01"),d("2026-02-01"))
            with self.assertRaises(ValueError): r.register({"bad":1},1,scope=bad)
            # Failed joint registration must leave no partial campaign.
            with self.assertRaises(ValueError): r.register({"bad":2},1,scopes=(("BTCUSDT",*bad[1:]),bad))
            with closing(r.connect()) as db:
                self.assertEqual(db.execute("SELECT count(*) FROM campaign").fetchone()[0],1)
    def test_registered_comparison(self):
        a=date(2024,11,1);b=date(2024,12,1)
        with TemporaryDirectory() as t:
            root=Path(t);r=Registry(root/"r.sqlite3")
            for s in SYMBOLS: collect(root,s,"1h",a,b,fetch=monthly_fixture)
            report=compare(root,r,a,a,b,b,date(2025,2,1),date(2025,12,31))
            self.assertEqual(report["attempts"],BUDGET)
            self.assertEqual(len(r.inspect(report["campaign_id"])["trials"]),BUDGET)
            self.assertFalse(report["holdout_accessed"])
            self.assertEqual(report["promotion"],"BLOCKED")
