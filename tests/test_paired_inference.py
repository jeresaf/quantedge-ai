from datetime import datetime,timedelta,timezone
from decimal import Decimal as D
from collections import Counter
from random import Random
import unittest
from quantedge.paired_inference import compare,holm_exact
from quantedge.target_controls import shifted_controls,transitions

class PairedTests(unittest.TestCase):
    def fixture(self):
        rng=Random(17);n=672
        ts=[datetime(2024,1,1,tzinfo=timezone.utc)+timedelta(hours=i) for i in range(n)]
        base=[D(rng.randrange(-30,31))/10000 for _ in ts]
        # Strong positive/negative synthetic differences, with within-block dependence.
        noise=[D((i//12)%5-2)/10000 for i in range(n)]
        data={"baseline":base,"positive":[x+D(".002")+y for x,y in zip(base,noise)],
              "negative":[x-D(".002")+y for x,y in zip(base,noise)]}
        return ts,data
    def test_known_synthetic_direction_and_reproducibility(self):
        ts,data=self.fixture()
        r=compare(ts,data,baseline="baseline",blocks=(12,24),draws=199)
        self.assertEqual(r,compare(ts,dict(reversed(list(data.items()))),baseline="baseline",blocks=(12,24),draws=199))
        self.assertEqual(r["family_size"],4)
        for x in r["comparisons"]:
            if x["candidate"]=="positive":
                self.assertEqual(x["raw_p_approx"],1/200)
                self.assertEqual(x["holm_p_approx"],4/200)
            else: self.assertEqual(x["raw_p_approx"],1.0)
        self.assertFalse(r["confirmatory_inference"]);self.assertEqual(r["promotion"],"BLOCKED")
    def test_alignment_and_degeneracy(self):
        ts,data=self.fixture()
        with self.assertRaises(ValueError): compare(ts[1:],data,baseline="baseline")
        bad=list(ts);bad[10]+=timedelta(minutes=1)
        with self.assertRaises(ValueError): compare(bad,data,baseline="baseline")
        with self.assertRaises(ValueError): compare(ts,{"baseline":data["baseline"],"same":data["baseline"]},baseline="baseline")
        with self.assertRaises(ValueError): compare(ts,data,baseline="baseline",blocks=(24,24))
        with self.assertRaises(ValueError): compare(ts,data,baseline="baseline",blocks=(169,))
    def test_holm_known_answer(self):
        self.assertEqual(holm_exact({"a":1,"b":3,"c":2,"d":99},100),{"a":4,"c":6,"b":6,"d":99})
    def test_target_controls_preserve_counts_and_transitions(self):
        a=("CASH",)*30+("BTCUSDT",)*40+("ETHUSDT",)*50
        b=("CASH",)*50+("BTCUSDT",)*70
        r=shifted_controls((a,b),count=10,min_shift=12)
        self.assertEqual(r,shifted_controls((a,b),count=10,min_shift=12))
        for control in r["controls"]:
            for original,shifted in zip((a,b),control["segments"]):
                self.assertEqual(Counter(original),Counter(shifted))
                self.assertEqual(transitions(original),transitions(shifted))
        self.assertEqual(len({x["offsets"][0] for x in r["controls"]}),10)
        self.assertFalse(r["realized_exposure_matched"])
        with self.assertRaises(ValueError): shifted_controls((a[:20],),count=10,min_shift=12)
        with self.assertRaises(ValueError): shifted_controls((a+("SHORT",),),count=10,min_shift=12)
