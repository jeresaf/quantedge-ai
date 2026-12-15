from copy import deepcopy
import unittest
from quantedge import point_in_time_fixture as p
from quantedge.admission import require_open,AdmissionBlocked

class PointInTimeTests(unittest.TestCase):
    def setUp(self):
        self.rows=p.fixture()
        self.pin=p.manifest(self.rows)["sha256"]

    def feature(self,decision,series="fixture-a",window=2):
        return next(r for r in p.project(self.rows,decision) if r["series"]==series and r["window"]==window)

    def test_fixed_pinned_inventory_and_prefix_invariance(self):
        self.assertEqual(p.pinned(self.rows,self.pin)["rows"],26)
        r=p.report()
        self.assertEqual(r["feature_count"],52)
        self.assertEqual(r["prefix_checks"],13)
        self.assertEqual(r["available_count"]+r["warmup_count"]+r["missing_count"],52)
        self.assertEqual(r["economic_evaluations"],0)
        self.assertFalse(r["research_admission"])
        with self.assertRaises(AdmissionBlocked):require_open()

    def test_late_observation_not_imputed(self):
        self.assertEqual(self.feature(5)["status"],"MISSING_OBSERVATION")
        self.assertIsNone(self.feature(6)["mean"])
        self.assertEqual(self.feature(7,window=4)["status"],"AVAILABLE")

    def test_revision_as_of_not_retroactive(self):
        self.assertEqual(p.as_of(self.rows,7)[("fixture-a",2)]["revision"],1)
        self.assertEqual(p.as_of(self.rows,8)[("fixture-a",2)]["revision"],2)
        self.assertEqual(self.feature(4)["mean"],{"numerator":25,"denominator":2})
        self.assertEqual(self.feature(1)["status"],"WARMUP")

    def test_future_suffix_invariance(self):
        for t in p.DECISIONS:
            prefix=[r for r in self.rows if r["observed_hour"]<=t]
            self.assertEqual(p.project(prefix,t),p.project(self.rows,t))

    def test_resealed_mutation_not_a_reviewed_fixture(self):
        bad=deepcopy(self.rows)
        bad[0]=p.seal(dict({k:v for k,v in bad[0].items() if k!="sha256"},value=99))
        with self.assertRaisesRegex(ValueError,"pinned"):p.pinned(bad,self.pin)

    def test_wrong_pin_and_truncation(self):
        with self.assertRaises(ValueError):p.pinned(self.rows,"0"*64)
        with self.assertRaises(ValueError):p.pinned(self.rows[:-1],self.pin)

    def test_bad_revision_and_early_availability(self):
        bad=deepcopy(self.rows)
        i=next(i for i,r in enumerate(bad) if r["revision"]==2)
        bad[i]=p.seal(dict({k:v for k,v in bad[i].items() if k!="sha256"},previous_sha256="0"*64))
        with self.assertRaisesRegex(ValueError,"lineage"):p.validate(bad)
        bad=deepcopy(self.rows)
        bad[0]=p.seal(dict({k:v for k,v in bad[0].items() if k!="sha256"},observed_hour=0))
        with self.assertRaises(ValueError):p.validate(bad)

    def test_duplicate_order_and_unreviewed_series(self):
        with self.assertRaises(ValueError):p.validate(self.rows[:1]+self.rows)
        with self.assertRaises(ValueError):p.validate(list(reversed(self.rows)))
        bad=deepcopy(self.rows)
        bad[0]=p.seal(dict({k:v for k,v in bad[0].items() if k!="sha256"},series="BTCUSDT"))
        with self.assertRaises(ValueError):p.validate(bad)
