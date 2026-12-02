from datetime import date
from decimal import Decimal as D
from dataclasses import replace
from tempfile import TemporaryDirectory
from pathlib import Path
import unittest
from quantedge.edge_study import compare,CANDIDATES,SEEDS,BUDGET,random_targets,markov_parameters
from quantedge.research_lab import Hypothesis,decisions,evaluate
from quantedge.market_data import ArchiveSpec,parse_archive
from quantedge.monthly_data import collect
from quantedge.experiment_registry import Registry
from test_market_data import fixture
from test_monthly_predictive import fixture as monthly_fixture

class EdgeStudyTests(unittest.TestCase):
    def test_new_families_causal(self):
        spec=ArchiveSpec("BTCUSDT","1h",date(2025,1,1))
        bars=list(parse_archive(spec,*fixture(spec)))
        prices=[D(10)]*6+[D(20)]*5+[D(21)]+[D(5)]*6+[D(20)]*6
        bars=[replace(b,open=p,close=p,high=p,low=p,volume=D(100) if i in (6,18) else D(1)) for i,(b,p) in enumerate(zip(bars,prices))]
        for family in ("vol_reversion","volume_breakout"):
            h=Hypothesis(family,4)
            full=list(decisions(bars,h))
            self.assertIn(True,full)
            self.assertEqual(full[:12],list(decisions(bars[:12],h)))
            self.assertEqual(evaluate(bars,h)["status"],"EXPLORATORY_ONLY")
    def test_controls_prefix_and_parameters(self):
        params=markov_parameters([False,False,True,True,False])
        self.assertEqual(params,((1,2),(1,2)))
        a=list(random_targets(100,params,17,4))
        self.assertEqual(a[:20],list(random_targets(20,params,17,4)))
        self.assertEqual(a[:4],[False]*4)
        self.assertNotEqual(a,list(random_targets(100,params,43,4)))
    def test_registered_comparison(self):
        with TemporaryDirectory() as t:
            root=Path(t);a=date(2024,11,1);b=date(2024,12,1)
            collect(root,"BTCUSDT","1h",a,b,fetch=monthly_fixture)
            reg=Registry(root/"r.sqlite3")
            args=(root,"BTCUSDT",a,a,b,b,date(2025,1,1),date(2025,2,1),reg)
            with self.assertRaises(ValueError): compare(*args,candidates=CANDIDATES[:1])
            r=compare(*args)
            self.assertEqual(r["attempts"],BUDGET)
            self.assertEqual(len(r["candidates"]),8)
            self.assertEqual(len(r["random_controls"]),3)
            self.assertEqual(r["promotion"],"BLOCKED")
            self.assertEqual(len(reg.inspect(r["campaign_id"])["trials"]),BUDGET)
            self.assertFalse(r["holdout_accessed"])
            with self.assertRaises(ValueError): compare(*args)
