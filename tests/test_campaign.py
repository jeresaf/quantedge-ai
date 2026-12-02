from contextlib import closing
from datetime import date
from decimal import Decimal as D
from pathlib import Path
from tempfile import TemporaryDirectory
from dataclasses import replace
from unittest.mock import patch
import json
import unittest

from quantedge.validation import folds,block_interval,holm
from quantedge.experiment_registry import Registry
from quantedge.campaign import Plan,run
from quantedge.research_lab import Hypothesis
from quantedge.quant_math import Costs
from quantedge.bulk_data import collect
from test_market_data import fixture

class ValidationTests(unittest.TestCase):
    def test_rolling_split(self):
        fs=folds(48,12,12,2)
        self.assertEqual([(f.train_start,f.train_end,f.test_start,f.test_end) for f in fs],[(0,12,14,26),(12,24,26,38)])
        with self.assertRaises(ValueError): folds(20,12,12,2)
        with self.assertRaises(ValueError): folds(48,12,12,0)
    def test_bootstrap_constant_and_seed(self):
        b=block_interval([D(".01")]*16,4,draws=200,seed=7)
        self.assertEqual(b["lower_95_one_sided"],D(".01"))
        self.assertEqual(b["upper_95_one_sided"],D(".01"))
        x=[D(i) for i in range(16)]
        self.assertEqual(block_interval(x,4,draws=200),block_interval(x,4,draws=200))
        with self.assertRaises(ValueError): block_interval(x,5,draws=200)
    def test_holm(self):
        self.assertEqual(holm({"a":D(".01"),"b":D(".04"),"c":D(".03")}),{"a":D(".03"),"c":D(".06"),"b":D(".06")})
        with self.assertRaises(ValueError): holm({"a":D("1.1")})

class RegistryTests(unittest.TestCase):
    def test_budget_failure_and_no_rerun(self):
        with TemporaryDirectory() as t:
            r=Registry(Path(t)/"registry.sqlite3")
            i=r.register({"plan":"test"},1)
            self.assertEqual(i,r.register({"plan":"test"},1))
            r.claim(i)
            with self.assertRaises(ValueError): r.claim(i)
            seq=r.begin(i,"trial",{"x":1})
            self.assertEqual(r.inspect(i)["trials"][0]["status"],"STARTED_UNRESOLVED")
            with self.assertRaises(ValueError): r.begin(i,"trial2",{})
            with self.assertRaises(ValueError): r.close(i,"COMPLETE",{})
            r.finish(i,seq,"FAILED",{"error":"synthetic"})
            r.close(i,"FAILED",{})
            self.assertEqual(r.inspect(i)["trials"][0]["status"],"FAILED")
            with self.assertRaises(ValueError): r.begin(i,"extra",{})

    def test_reservation_conflicts(self):
        d=date.fromisoformat
        with TemporaryDirectory() as t:
            r=Registry(Path(t)/"registry.sqlite3")
            scope=("BTCUSDT",d("2024-12-01"),d("2024-12-31"),d("2025-01-01"),d("2025-01-31"))
            i=r.register({"plan":"one"},2,scope=scope)
            self.assertEqual(r.register({"plan":"one"},2,scope=scope),i)
            for other in (
                ("BTCUSDT",d("2025-01-01"),d("2025-01-31"),d("2025-02-01"),d("2025-02-28")),
                ("BTCUSDT",d("2024-11-01"),d("2024-11-30"),d("2024-12-01"),d("2024-12-31")),
                ("BTCUSDT",d("2024-11-01"),d("2024-11-30"),d("2025-01-15"),d("2025-02-01"))):
                with self.assertRaisesRegex(ValueError,"reservation conflict"):
                    r.register({"plan":"two"},2,scope=other)
            self.assertNotEqual(r.register({"plan":"two"},2,scope=("ETHUSDT",*scope[1:])),i)
    def test_finalization_and_tamper(self):
        with TemporaryDirectory() as t:
            r=Registry(Path(t)/"registry.sqlite3")
            i=r.register({"plan":"one"},2);r.claim(i)
            n=r.begin(i,"trial",{});r.close(i,"FAILED",{})
            with self.assertRaises(ValueError): r.finish(i,n,"OK",{})
            with closing(r.connect()) as db,db:
                db.execute("UPDATE campaign SET budget=9 WHERE id=?",(i,))
            with self.assertRaisesRegex(ValueError,"specification digest"):
                r.inspect(i)

class CampaignTests(unittest.TestCase):
    def plan(self):
        return Plan("BTCUSDT","1h",date(2024,12,31),date(2025,1,1),date(2025,1,2),date(2025,1,3),
                    (Hypothesis("trend",3),Hypothesis("breakout",3)),12,12,2,2,200,7,Costs(),8)
    def prepare(self,t):
        root=Path(t)/"historical";p=self.plan()
        self.assertTrue(collect(p.symbol,p.interval,p.start,p.end,root,fetch=fixture)["complete"])
        return root,Registry(Path(t)/"registry.sqlite3")
    def test_campaign_and_reuse_denied(self):
        with TemporaryDirectory() as t:
            root,reg=self.prepare(t);p=self.plan()
            result=run(p,root,reg)
            self.assertEqual(result["attempts"],8)
            self.assertFalse(result["holdout_accessed"])
            self.assertEqual(result["promotion"],"BLOCKED")
            self.assertEqual([f["winner_index"] for f in result["folds"]],[0,0])
            saved=reg.inspect(result["campaign_id"])
            self.assertEqual(saved["status"],"COMPLETE")
            self.assertEqual(len(saved["trials"]),8)
            self.assertTrue(all(x["status"]=="OK" for x in saved["trials"]))
            with self.assertRaises(ValueError): run(p,root,reg)
    def test_failed_trial_retained(self):
        with TemporaryDirectory() as t:
            root,reg=self.prepare(t)
            with patch("quantedge.campaign.evaluate",side_effect=ValueError("synthetic error")):
                with self.assertRaisesRegex(ValueError,"synthetic error"): run(self.plan(),root,reg)
            with closing(reg.connect()) as db:
                identity=db.execute("SELECT id FROM campaign").fetchone()[0]
            saved=reg.inspect(identity)
            self.assertEqual(saved["status"],"FAILED")
            self.assertEqual(saved["trials"][0]["status"],"FAILED")
    def test_insufficient_budget_and_holdout(self):
        p=self.plan()
        with self.assertRaises(ValueError): replace(p,holdout_start=p.end)
        with self.assertRaises(ValueError): replace(p,candidates=(Hypothesis("trend",3),Hypothesis("trend",3,D(".1"))))
        with TemporaryDirectory() as t:
            root,reg=self.prepare(t)
            with self.assertRaisesRegex(ValueError,"budget"): run(replace(p,budget=7),root,reg)
    def test_strict_plan(self):
        with TemporaryDirectory() as t:
            path=Path(t)/"plan.json"
            path.write_text('{"symbol":"BTCUSDT","symbol":"ETHUSDT"}')
            with self.assertRaises(ValueError): Plan.load(path)
