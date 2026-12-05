from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
from dataclasses import replace
from contextlib import closing
import unittest

from fixture_registry import Registry
from quantedge.experiment_registry import digest
from quantedge.research_report import describe
from quantedge.campaign import Plan,run
from quantedge.research_lab import Hypothesis
from quantedge.quant_math import Costs
from quantedge.bulk_data import collect
from test_market_data import fixture

class GovernanceTests(unittest.TestCase):
    def test_shared_budget_counts_unresolved_attempts(self):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"r.sqlite3";r=Registry(path,total_budget=2)
            a=r.register({"plan":"a"},10);b=r.register({"plan":"b"},10)
            r.claim(a);r.claim(b)
            r.begin(a,"first",{});n=r.begin(b,"second",{})
            r.finish(b,n,"FAILED",{"reason":"test"})
            with self.assertRaisesRegex(ValueError,"lifetime"): r.begin(a,"third",{})
            with self.assertRaises(ValueError): Registry(path,total_budget=3)
            with self.assertRaisesRegex(ValueError,"lifetime"): Registry(path,total_budget=2).begin(b,"third",{})
    def test_report_and_no_new_trials(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)/"data";reg=Registry(Path(tmp)/"reg.sqlite3")
            start=date(2024,12,31);end=date(2025,1,2)
            plan=Plan("BTCUSDT","1h",start,end,date(2025,1,3),date(2025,1,4),
                      (Hypothesis("trend",3),Hypothesis("trend",4),Hypothesis("breakout",3)),
                      16,16,2,2,200,5,Costs(),15)
            self.assertTrue(collect(plan.symbol,plan.interval,start,end,root,fetch=fixture)["complete"])
            c=run(plan,root,reg);identity=c["campaign_id"]
            before=reg.inspect(identity)
            report=describe(reg,identity)
            self.assertEqual(report["attempts_reused"],15)
            self.assertEqual(report["additional_backtests"],0)
            self.assertEqual(report["promotion"],"BLOCKED")
            self.assertEqual(len(report["folds"]),3)
            self.assertEqual(report["folds"][0]["training_parameter_neighbors"]["status"],"DESCRIPTIVE_TRAINING_ONLY")
            self.assertEqual(report,describe(reg,identity))
            self.assertEqual(before,reg.inspect(identity))
            h=report.pop("report_sha256");self.assertEqual(h,digest(report))
    def test_unfinished_report_rejected(self):
        with TemporaryDirectory() as tmp:
            r=Registry(Path(tmp)/"r.sqlite3");i=r.register({},1);r.claim(i)
            r.begin(i,"started",{})
            with self.assertRaises(ValueError): describe(r,i)
