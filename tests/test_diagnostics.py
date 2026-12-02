from decimal import Decimal as D
from dataclasses import replace
from datetime import date
from statistics import mean,stdev
import unittest
from quantedge.stat_diagnostics import deflated_sharpe,pbo,path_stress
from quantedge.benchmarks import benchmark,regimes
from quantedge.qualification import Evidence,assess,GATES
from quantedge.quant_math import Costs
from quantedge.market_data import ArchiveSpec,parse_archive
from test_market_data import fixture

class DiagnosticsTests(unittest.TestCase):
    def test_deflation(self):
        xs=[D(x) for x in ("-.01",".02",".01","-.005")]*20
        floats=list(map(float,xs));sr=mean(floats)/stdev(floats)
        family=[sr,-.3,.1,.5]
        one=deflated_sharpe(xs,family,effective_trials=1)
        many=deflated_sharpe(xs,family,effective_trials=4)
        self.assertEqual(one["benchmark_sharpe"],0)
        self.assertGreater(many["benchmark_sharpe"],0)
        self.assertLess(many["probability"],one["probability"])
        self.assertTrue(0<=many["probability"]<=1)
    def test_dsr_reject(self):
        for xs in ([D(".01")]*40,[D("NaN")]*40,[D(".1")]*4):
            with self.assertRaises(ValueError): deflated_sharpe(xs,[.1,.2],effective_trials=2)
        with self.assertRaises(ValueError): deflated_sharpe([D(0),D(1)]*20,[.1,.2],effective_trials=3)
    def test_pbo_stable_and_overfit(self):
        a=[D(".02")]*16;b=[D(".01")]*16
        self.assertEqual(pbo({"a":a,"b":b},4)["pbo"],0)
        a=[D(".02")]*8+[D("-.02")]*8
        b=[-x for x in a]
        r=pbo({"a":a,"b":b},4)
        self.assertEqual(r["partitions"],6)
        self.assertEqual(r["is_ties"],4)
        self.assertEqual(r["pbo"],1)
    def test_pbo_alignment(self):
        with self.assertRaises(ValueError): pbo({"a":[D(1)]*16,"b":[D(2)]*15},4)
    def test_stress(self):
        xs=[D("-.01")]*16
        r=path_stress(xs,4,draws=200,seed=2)
        self.assertAlmostEqual(r["drawdown_p95"],1-.99**16)
        self.assertEqual(r,path_stress(xs,4,draws=200,seed=2))
        with self.assertRaises(ValueError): path_stress([D(-1)]*16,4,draws=200)

class BenchmarkTests(unittest.TestCase):
    def bars(self):
        s=ArchiveSpec("BTCUSDT","1h",date(2025,1,1))
        return parse_archive(s,*fixture(s))
    def test_manual_benchmark(self):
        r=benchmark(self.bars(),Costs(D(0),D(0),D(0)))
        self.assertEqual(r["cash"],D(9000))
        self.assertEqual(r["open_quantity"],D(100))
        self.assertEqual(r["equity_curve"][-1],D(10100))
        self.assertEqual(r["metrics"]["total_return"],D(".01"))
        self.assertLess(benchmark(self.bars())["equity_curve"][-1],D(10100))
    def test_cash_and_gap(self):
        self.assertEqual(benchmark(self.bars(),allocation=D(0))["metrics"]["total_return"],D(0))
        with self.assertRaises(ValueError): benchmark(self.bars()[::2])
    def test_regime_causality(self):
        b=self.bars();rows=list(regimes(b,3))
        self.assertEqual([r["label"] for r in rows[:3]],["WARMUP"]*3)
        self.assertEqual(rows[3]["label"],"RANGING")
        self.assertEqual(rows[:10],list(regimes(b[:10],3)))
        changed=list(b);changed[10]=replace(b[10],close=D(100),high=D(100))
        self.assertEqual(rows[:10],list(regimes(changed,3))[:10])

class GateTests(unittest.TestCase):
    def test_gate_fail_closed(self):
        self.assertEqual(assess([])["missing"],list(GATES))
        allpass=[Evidence(g,"PASS","a"*64,"asserted") for g in GATES]
        self.assertEqual(assess(allpass)["promotion"],"BLOCKED")
        self.assertEqual(assess([Evidence("G02","FAIL",None,"gap")])["status"],"REJECTED")
    def test_bad_evidence(self):
        with self.assertRaises(ValueError): Evidence("G01","PASS",None,"missing")
        x=Evidence("G01","BLOCKED",None,"pending")
        with self.assertRaises(ValueError): assess([x,x])
