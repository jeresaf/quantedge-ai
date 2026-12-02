from decimal import Decimal as D, localcontext
from dataclasses import replace
from datetime import date
import unittest
from tempfile import TemporaryDirectory

from quantedge.quant_math import moments,covariance,Costs,trade_summary,equity_summary
from quantedge.market_data import ArchiveSpec,parse_archive
from quantedge.bulk_data import collect
from quantedge.research_lab import Hypothesis,decisions,evaluate,_run_range as run_range
from test_market_data import fixture

class QuantMathTests(unittest.TestCase):
    def test_moments(self):
        self.assertEqual(moments([D(1),D(2),D(3)]),(D(2),D(1)))
        self.assertEqual(moments([D(1)]),(D(1),None))
    def test_covariance(self):
        self.assertEqual(covariance([D(1),D(2),D(3)],[D(3),D(2),D(1)]),(D(-1),D(-1)))
        self.assertEqual(covariance([D(1),D(1)],[D(2),D(3)]),(D(0),None))
    def test_invalid_inputs(self):
        for xs in ([],[D("NaN")],[1]):
            with self.assertRaises(ValueError): moments(xs)
        with self.assertRaises(ValueError): covariance([D(1)],[D(2)])
        with self.assertRaises(ValueError): Costs(D(-1))
        with self.assertRaises(ValueError): Costs(D("NaN"))
    def test_costs(self):
        c=Costs(D(10),D(20),D(5))
        self.assertEqual(c.execution(D(100),"BUY"),D("100.15"))
        self.assertEqual(c.execution(D(100),"SELL"),D("99.85"))
        self.assertEqual(c.fee(D(1000)),D(1))
    def test_net_summary(self):
        r=trade_summary([D(4),D(-2),D(0)])
        self.assertEqual(r["net_pnl"],D(2))
        self.assertEqual(r["profit_factor"],D(2))
        self.assertIsNone(trade_summary([])["net_expectancy"])
        self.assertIsNone(trade_summary([D(1)])["profit_factor"])
    def test_drawdown_includes_initial(self):
        r=equity_summary(D(100),[D(90),D(120),D(96)])
        self.assertEqual(r["max_drawdown"],D(".2"))
        self.assertEqual(r["total_return"],D("-.04"))
        self.assertIsNone(equity_summary(D(100),[D(100)]*3)["bar_sharpe_zero_rf"])

class ResearchLabTests(unittest.TestCase):
    def bars(self):
        spec=ArchiveSpec("BTCUSDT","1h",date(2025,1,1))
        xs=parse_archive(spec,*fixture(spec))
        prices=[10,11,12,13,14,12,10,8,7,10,13,15,16,14,12,10,9,8,11,12,15,16,17,15]
        return [replace(b,open=D(p),high=D(p+1),low=D(p-1),close=D(p)) for b,p in zip(xs,prices)]
    def test_prefix_and_families(self):
        b=self.bars()
        for family in ("trend","mean_reversion","breakout"):
            h=Hypothesis(family,3)
            all_signals=list(decisions(b,h))
            self.assertEqual(all_signals[:10],list(decisions(b[:10],h)))
            self.assertIn(True,all_signals)
            changed=b[:10]+[replace(b[10],close=D(99),high=D(100))]+b[11:]
            self.assertEqual(all_signals[:10],list(decisions(changed,h))[:10])
    def test_delayed_fills_and_accounting(self):
        bars=self.bars();r=evaluate(bars,Hypothesis("trend",2),Costs(D(0),D(0),D(0)))
        self.assertEqual(r["fills"][0][0],bars[4].open_time.isoformat())
        self.assertEqual(r["fills"][0][1],"BUY")
        self.assertEqual(r["fees_paid"],0)
        self.assertEqual(r["final_equity"],r["cash"]+r["open_quantity"]*bars[-1].close)
        self.assertGreaterEqual(r["cash"],0)
        self.assertEqual(r["status"],"EXPLORATORY_ONLY")
    def test_cost_stress_and_determinism(self):
        b=self.bars();h=Hypothesis("trend",3)
        low=evaluate(b,h,Costs(D(0),D(0),D(0)))
        high=evaluate(b,h,Costs(D(100),D(100),D(100)))
        self.assertLess(high["final_equity"],low["final_equity"])
        with localcontext() as c:
            c.prec=7
            self.assertEqual(high,evaluate(b,h,Costs(D(100),D(100),D(100))))
    def test_reject_unsafe(self):
        b=self.bars();h=Hypothesis("trend",3)
        for bad in (b[:5]+b[6:],b[:5]+b[4:],b[:5]+[replace(b[5],instrument="other")]+b[6:]):
            with self.assertRaises(ValueError): evaluate(bad,h)
        with self.assertRaises(ValueError): evaluate(b,h,lag=1)
        with self.assertRaises(ValueError): evaluate(b,h,allocation=D(".2"))
    def test_pinned_range(self):
        day=date(2025,1,1)
        with TemporaryDirectory() as root:
            self.assertTrue(collect("BTCUSDT","1h",day,day,root,fetch=fixture)["complete"])
            h=Hypothesis("breakout",3)
            a=run_range(root,"BTCUSDT","1h",day,day,h)
            self.assertEqual(a,run_range(root,"BTCUSDT","1h",day,day,h))
            self.assertEqual(len(a["source_pins"]),1)
            self.assertEqual(len(a["report_sha256"]),64)
