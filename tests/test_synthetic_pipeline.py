from datetime import timedelta
from decimal import Decimal as D
from pathlib import Path
from tempfile import TemporaryDirectory
from dataclasses import replace
import unittest
from quantedge.calibration import fit,estimate
from quantedge.quant_math import Costs
from quantedge.synthetic_pipeline import fixture,plan,execute,run,CAL_END
from quantedge.portfolio import PortfolioPolicy
from quantedge.admin import load

class CalibrationTests(unittest.TestCase):
    def test_calibration_and_cost_gate(self):
        model=fit([.9]*50+[.1]*50,[D(".01")]*45+[D("-.01")]*5+[D(".01")]*5+[D("-.01")]*45)
        self.assertEqual(model["bins"][4]["count"],50)
        self.assertTrue(estimate(model,.9)["target"])
        self.assertFalse(estimate(model,.1)["target"])
        self.assertIsNone(estimate(model,.5)["probability"])
        self.assertFalse(estimate(model,.9,Costs(D(100),D(100),D(100)))["target"])
        with self.assertRaises(ValueError):fit([.9]*100,[D(".01")]*100)
    def test_gateway_delayed_fill_and_reduction(self):
        _,series=fixture();series={s:v[:40] for s,v in series.items()}
        targets=("BTCUSDT",)*12+("CASH",)*28
        commands,r=execute(series,targets,PortfolioPolicy())
        self.assertGreaterEqual(r["fills"],2)
        self.assertGreater(r["mean_marked_exposure"],0)
        self.assertEqual(r["state"]["positions"]["BTCUSDT"]["quantity"],"0.00000000")
        self.assertTrue(any(cid=="buy-0" for cid,_ in commands))
        self.assertTrue(any(cid.startswith("sell-") for cid,_ in commands))
    def test_end_to_end_and_dashboard(self):
        with TemporaryDirectory() as t:
            p=Path(t)/"result";r=run(p)
            self.assertFalse(r["production_admission"]);self.assertEqual(r["real_orders"],0)
            self.assertGreater(r["analysis"]["long_targets"],0)
            self.assertGreater(r["execution"]["fills"],0)
            self.assertEqual(len(r["controls"]),5)
            self.assertFalse(r["exact_exposure_match"])
            self.assertLess(r["analysis"]["last_train_label"],r["analysis"]["first_cal_feature"])
            self.assertLess(r["analysis"]["last_cal_label"],r["analysis"]["first_test_feature"])
            dash=load(p/"dashboard.json")
            self.assertFalse(dash["execution_authorized"])
            self.assertEqual(dash["research"][0]["report_sha256"],r["report_sha256"])
            self.assertEqual(dash["journal_head"],r["journal_head"])
            from datetime import datetime
            from quantedge.portfolio_journal import PortfolioJournal
            retained=PortfolioJournal.read_existing(p/"paper.sqlite3",PortfolioPolicy()).inspect()
            self.assertTrue(all(datetime.fromisoformat(f["time"])>=CAL_END+timedelta(hours=2) for f in retained["fills"]))
            self.assertEqual(retained["events"],r["journal_events"])
            with self.assertRaises(ValueError):run(p)
    def test_test_prices_do_not_refit_model_or_calibration(self):
        s,_=fixture();policy=PortfolioPolicy();_,a=plan(s,policy)
        changed=tuple(replace(b,open=b.open*2,high=b.high*2,low=b.low*2,close=b.close*2) if b.open_time>=CAL_END else b for b in s.bars)
        _,b=plan(replace(s,bars=changed),policy)
        self.assertEqual(a["model_sha256"],b["model_sha256"])
        self.assertEqual(a["calibration_sha256"],b["calibration_sha256"])
