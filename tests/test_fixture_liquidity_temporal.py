from copy import deepcopy
import unittest
from quantedge import fixture_liquidity as l,fixture_temporal_validation as t
from quantedge.admission import require_open,AdmissionBlocked

class LiquidityTests(unittest.TestCase):
    def setUp(self):
        self.base={"side":"BUY","cash":1000,"held":0,"requested":8,"levels":((100,4),(105,6)),
                   "participation_bps":10000,"cost_bps":40,"decision_hour":5,"due_hour":6,
                   "observed_hour":6,"mode":"ALL_OR_NONE"}
    def review(self,**changes):return l.review(**(self.base|changes))
    def test_depth_cost_once_and_conservation(self):
        r=self.review()
        self.assertEqual((r["accepted_units"],r["abstract_notional"],r["abstract_cost"]),(8,820,4))
        self.assertEqual(r["after"],{"cash":176,"held":8})
        self.assertEqual(len(r["parts"]),2)
        self.assertFalse(r["fill_created"])
    def test_partial_and_full_depth_policy(self):
        r=self.review(participation_bps=5000,mode="PARTIAL")
        self.assertEqual((r["status"],r["accepted_units"],r["cancelled_units"]),("PARTIAL",4,4))
        r=self.review(participation_bps=5000)
        self.assertEqual(r["status"],"BLOCKED")
        self.assertEqual(r["before"],r["after"])
    def test_affordability_including_rounded_cost(self):
        self.assertEqual(self.review(cash=402,mode="PARTIAL")["accepted_units"],4)
        self.assertEqual(self.review(cash=401,mode="PARTIAL")["accepted_units"],2)
        self.assertEqual(self.review(cash=0)["accepted_units"],0)
    def test_sell_and_oversell(self):
        changes={"side":"SELL","cash":0,"held":8,"levels":((105,4),(100,6))}
        r=self.review(**changes)
        self.assertEqual(r["after"],{"cash":816,"held":0})
        changes["held"]=2
        self.assertEqual(self.review(**changes)["status"],"BLOCKED")
        r=self.review(**changes,mode="PARTIAL")
        self.assertEqual(r["accepted_units"],2)
    def test_timing_precision_and_minimum(self):
        for changes in ({"observed_hour":5},{"observed_hour":7},{"due_hour":5,"observed_hour":5},
                        {"requested":7},{"requested":2,"levels":((5,2),)}):
            r=self.review(**changes)
            self.assertEqual(r["status"],"BLOCKED")
            self.assertEqual(r["before"],r["after"])
        for levels in (((101,4),),((100,3),),((105,4),(100,6)),((100,2),(100,4))):
            with self.assertRaises(ValueError):self.review(levels=levels)
    def test_cost_levels_monotonic_and_no_evaluation(self):
        self.assertEqual([self.review(cost_bps=b)["abstract_cost"] for b in (10,20,40)],[1,2,4])
        with self.assertRaises(ValueError):self.review(cost_bps=True)
        self.assertEqual(l.qualification()["economic_evaluations"],0)
        with self.assertRaises(AdmissionBlocked):require_open()

class TemporalTests(unittest.TestCase):
    def setUp(self):
        self.rows=t.fixture();self.pin=t.manifest(self.rows)["sha256"]
    def test_fold_integrity_and_alignment(self):
        r=t.plan(self.rows,self.pin)
        self.assertEqual(r["fold_count"],5)
        self.assertEqual(r["test_decisions"],30)
        self.assertGreater(r["purged_decisions"],0)
        bysha={x["sha256"]:x for x in self.rows}
        seen=set()
        for f in r["folds"]:
            self.assertFalse(seen.intersection(f["test_decisions"]));seen.update(f["test_decisions"])
            self.assertEqual(len(f["train_sample_sha256"]),2*len(f["train_decisions"]))
            self.assertEqual(len(f["test_sample_sha256"]),2*len(f["test_decisions"]))
            self.assertEqual(len(f["embargo_decisions"]),2)
            self.assertFalse(set(f["train_sample_sha256"])&set(f["test_sample_sha256"]))
            for sha in f["train_sample_sha256"]:
                x=bysha[sha]
                self.assertLessEqual(x["label_observed"],f["fit_boundary"])
                self.assertLessEqual(x["label_end"],f["first_test_feature_start"])
        self.assertFalse(r["training_performed"])
    def test_future_features_and_label_availability_rejected(self):
        for changes in ({"feature_observed":5},{"label_observed":6}):
            bad=deepcopy(self.rows)
            bad[0]=t.seal({k:v for k,v in bad[0].items() if k!="sha256"}|changes)
            with self.assertRaises(ValueError):t.validate(bad)
    def test_resealed_change_wrong_pin_and_missing_series(self):
        bad=deepcopy(self.rows)
        bad[0]=t.seal({k:v for k,v in bad[0].items() if k!="sha256"}|{"label_observed":9})
        with self.assertRaisesRegex(ValueError,"exact fixed"):t.plan(bad,self.pin)
        with self.assertRaises(ValueError):t.plan(self.rows,"0"*64)
        with self.assertRaises(ValueError):t.validate(self.rows[:-1])
        with self.assertRaises(ValueError):t.validate(self.rows[1:2]+self.rows[:1]+self.rows[2:])
    def test_deterministic_no_statistical_or_research_admission(self):
        r=t.qualification()
        self.assertEqual(r,t.qualification())
        self.assertFalse(r["confirmatory_inference"])
        self.assertFalse(r["actual_windows_approved"])
        self.assertFalse(r["research_admission"])
        self.assertEqual(r["new_attempts_authorized"],0)
